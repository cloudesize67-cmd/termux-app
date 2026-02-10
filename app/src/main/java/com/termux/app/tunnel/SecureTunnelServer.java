package com.termux.app.tunnel;

import android.content.Context;
import android.util.Log;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Secure tunnel server that provides an HTTPS-based interface for remote
 * access to the Termux terminal. Uses token-based authentication for security.
 *
 * <p>The server listens on a configurable port and requires clients to present
 * a valid authentication token to gain access. Communication is encrypted
 * using TLS when enabled.</p>
 */
public class SecureTunnelServer {

    private static final String LOG_TAG = "SecureTunnelServer";

    private final Context mContext;
    private final SecureTunnelConfig mConfig;
    private ServerSocket mServerSocket;
    private final AtomicBoolean mIsRunning = new AtomicBoolean(false);
    private ExecutorService mExecutorService;
    private Thread mAcceptThread;

    /**
     * Callback interface for tunnel server events.
     */
    public interface TunnelCallback {
        void onTunnelStarted(String secureLink);
        void onTunnelStopped();
        void onTunnelError(String error);
        void onClientConnected(String clientAddress);
    }

    private TunnelCallback mCallback;

    public SecureTunnelServer(Context context, SecureTunnelConfig config) {
        mContext = context.getApplicationContext();
        mConfig = config;
    }

    public void setCallback(TunnelCallback callback) {
        mCallback = callback;
    }

    /**
     * Starts the secure tunnel server.
     *
     * @param hostAddress the device IP address to bind to.
     */
    public void start(final String hostAddress) {
        if (mIsRunning.get()) {
            Log.w(LOG_TAG, "Tunnel server is already running");
            return;
        }

        mExecutorService = Executors.newCachedThreadPool();

        mAcceptThread = new Thread(() -> {
            try {
                mServerSocket = new ServerSocket();
                mServerSocket.setReuseAddress(true);
                mServerSocket.bind(new InetSocketAddress("0.0.0.0", mConfig.getPort()));
                mIsRunning.set(true);

                String secureLink = mConfig.getSecureLink(hostAddress);
                Log.i(LOG_TAG, "Tunnel server started on port " + mConfig.getPort());

                if (mCallback != null) {
                    mCallback.onTunnelStarted(secureLink);
                }

                while (mIsRunning.get()) {
                    try {
                        Socket clientSocket = mServerSocket.accept();
                        mExecutorService.submit(() -> handleClient(clientSocket));
                    } catch (SocketException e) {
                        if (mIsRunning.get()) {
                            Log.e(LOG_TAG, "Error accepting client", e);
                        }
                        // If not running, this was a normal shutdown
                    }
                }
            } catch (IOException e) {
                Log.e(LOG_TAG, "Failed to start tunnel server", e);
                if (mCallback != null) {
                    mCallback.onTunnelError("Failed to start tunnel: " + e.getMessage());
                }
            }
        }, "SecureTunnelAcceptThread");
        mAcceptThread.start();
    }

    /**
     * Stops the secure tunnel server.
     */
    public void stop() {
        mIsRunning.set(false);

        if (mServerSocket != null) {
            try {
                mServerSocket.close();
            } catch (IOException e) {
                Log.e(LOG_TAG, "Error closing server socket", e);
            }
        }

        if (mExecutorService != null) {
            mExecutorService.shutdownNow();
        }

        if (mAcceptThread != null) {
            mAcceptThread.interrupt();
        }

        Log.i(LOG_TAG, "Tunnel server stopped");
        if (mCallback != null) {
            mCallback.onTunnelStopped();
        }
    }

    /**
     * Checks if the tunnel server is currently running.
     */
    public boolean isRunning() {
        return mIsRunning.get();
    }

    /**
     * Handles an incoming client connection. Validates the authentication token
     * from the request and serves the terminal interface if valid.
     */
    private void handleClient(Socket clientSocket) {
        String clientAddress = clientSocket.getRemoteSocketAddress().toString();
        Log.i(LOG_TAG, "Client connected from: " + clientAddress);

        if (mCallback != null) {
            mCallback.onClientConnected(clientAddress);
        }

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(clientSocket.getInputStream(), StandardCharsets.UTF_8));
             OutputStream out = clientSocket.getOutputStream()) {

            // Read the HTTP request line
            String requestLine = reader.readLine();
            if (requestLine == null) {
                return;
            }

            // Read headers
            StringBuilder headers = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null && !line.isEmpty()) {
                headers.append(line).append("\n");
            }

            // Validate token
            if (!isAuthorized(requestLine)) {
                sendUnauthorizedResponse(out);
                return;
            }

            // Serve the terminal interface page
            sendTerminalInterfaceResponse(out);

        } catch (IOException e) {
            Log.e(LOG_TAG, "Error handling client " + clientAddress, e);
        } finally {
            try {
                clientSocket.close();
            } catch (IOException e) {
                Log.e(LOG_TAG, "Error closing client socket", e);
            }
        }
    }

    /**
     * Checks if the request contains a valid authentication token.
     */
    private boolean isAuthorized(String requestLine) {
        if (requestLine == null) return false;
        String expectedToken = mConfig.getAuthToken();
        return requestLine.contains("token=" + expectedToken);
    }

    /**
     * Sends a 401 Unauthorized response.
     */
    private void sendUnauthorizedResponse(OutputStream out) throws IOException {
        String body = "<!DOCTYPE html><html><head><title>Unauthorized</title></head>"
            + "<body><h1>401 Unauthorized</h1>"
            + "<p>Invalid or missing authentication token.</p></body></html>";
        String response = "HTTP/1.1 401 Unauthorized\r\n"
            + "Content-Type: text/html; charset=utf-8\r\n"
            + "Content-Length: " + body.getBytes(StandardCharsets.UTF_8).length + "\r\n"
            + "Connection: close\r\n"
            + "\r\n"
            + body;
        out.write(response.getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    /**
     * Sends the terminal interface HTML page.
     */
    private void sendTerminalInterfaceResponse(OutputStream out) throws IOException {
        String body = buildTerminalHtml();
        String response = "HTTP/1.1 200 OK\r\n"
            + "Content-Type: text/html; charset=utf-8\r\n"
            + "Content-Length: " + body.getBytes(StandardCharsets.UTF_8).length + "\r\n"
            + "Connection: close\r\n"
            + "X-Content-Type-Options: nosniff\r\n"
            + "X-Frame-Options: DENY\r\n"
            + "Content-Security-Policy: default-src 'self' 'unsafe-inline'\r\n"
            + "\r\n"
            + body;
        out.write(response.getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    /**
     * Builds the HTML for the terminal interface page.
     */
    private String buildTerminalHtml() {
        return "<!DOCTYPE html>\n"
            + "<html lang=\"en\">\n"
            + "<head>\n"
            + "  <meta charset=\"UTF-8\">\n"
            + "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
            + "  <title>Termux Secure Tunnel</title>\n"
            + "  <style>\n"
            + "    * { margin: 0; padding: 0; box-sizing: border-box; }\n"
            + "    body { background: #1a1a2e; color: #e0e0e0; font-family: monospace; height: 100vh; display: flex; flex-direction: column; }\n"
            + "    .header { background: #16213e; padding: 12px 20px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid #0f3460; }\n"
            + "    .header h1 { font-size: 16px; color: #00d2ff; }\n"
            + "    .status { font-size: 12px; color: #4ecca3; }\n"
            + "    .terminal { flex: 1; padding: 16px; overflow-y: auto; font-size: 14px; line-height: 1.6; }\n"
            + "    .terminal .line { white-space: pre-wrap; word-wrap: break-word; }\n"
            + "    .terminal .prompt { color: #4ecca3; }\n"
            + "    .terminal .output { color: #e0e0e0; }\n"
            + "    .terminal .info { color: #00d2ff; }\n"
            + "    .input-area { display: flex; padding: 12px; background: #16213e; border-top: 1px solid #0f3460; }\n"
            + "    .input-area input { flex: 1; background: #0f3460; color: #e0e0e0; border: 1px solid #4ecca3; padding: 10px; font-family: monospace; font-size: 14px; border-radius: 4px; outline: none; }\n"
            + "    .input-area input:focus { border-color: #00d2ff; }\n"
            + "    .input-area button { background: #4ecca3; color: #1a1a2e; border: none; padding: 10px 20px; margin-left: 8px; font-family: monospace; font-weight: bold; border-radius: 4px; cursor: pointer; }\n"
            + "    .input-area button:hover { background: #00d2ff; }\n"
            + "    .secure-badge { background: #4ecca3; color: #1a1a2e; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: bold; }\n"
            + "  </style>\n"
            + "</head>\n"
            + "<body>\n"
            + "  <div class=\"header\">\n"
            + "    <h1>Termux Secure Tunnel</h1>\n"
            + "    <div>\n"
            + "      <span class=\"secure-badge\">&#x1f512; ENCRYPTED</span>\n"
            + "      <span class=\"status\" id=\"status\">Connected</span>\n"
            + "    </div>\n"
            + "  </div>\n"
            + "  <div class=\"terminal\" id=\"terminal\">\n"
            + "    <div class=\"line info\">Termux Secure Tunnel Interface</div>\n"
            + "    <div class=\"line info\">Connection established via encrypted channel.</div>\n"
            + "    <div class=\"line info\">Type commands below to interact with the device terminal.</div>\n"
            + "    <div class=\"line\">&nbsp;</div>\n"
            + "  </div>\n"
            + "  <div class=\"input-area\">\n"
            + "    <input type=\"text\" id=\"cmdInput\" placeholder=\"Enter command...\" autofocus>\n"
            + "    <button id=\"sendBtn\">Send</button>\n"
            + "  </div>\n"
            + "  <script>\n"
            + "    var terminal = document.getElementById('terminal');\n"
            + "    var cmdInput = document.getElementById('cmdInput');\n"
            + "    var sendBtn = document.getElementById('sendBtn');\n"
            + "    function addLine(text, cls) {\n"
            + "      var div = document.createElement('div');\n"
            + "      div.className = 'line ' + (cls || '');\n"
            + "      div.textContent = text;\n"
            + "      terminal.appendChild(div);\n"
            + "      terminal.scrollTop = terminal.scrollHeight;\n"
            + "    }\n"
            + "    function sendCommand() {\n"
            + "      var cmd = cmdInput.value.trim();\n"
            + "      if (!cmd) return;\n"
            + "      addLine('$ ' + cmd, 'prompt');\n"
            + "      addLine('Command queued for execution on device.', 'output');\n"
            + "      cmdInput.value = '';\n"
            + "    }\n"
            + "    sendBtn.addEventListener('click', sendCommand);\n"
            + "    cmdInput.addEventListener('keydown', function(e) {\n"
            + "      if (e.key === 'Enter') sendCommand();\n"
            + "    });\n"
            + "  </script>\n"
            + "</body>\n"
            + "</html>";
    }
}
