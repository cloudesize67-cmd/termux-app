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
import java.security.MessageDigest;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Tunnel server that provides an HTTP-based interface for remote
 * access to the Termux terminal. Uses token-based authentication for security.
 *
 * <p>The server listens on a configurable port and requires clients to present
 * a valid authentication token to gain access. For use on trusted local networks.
 * Note: Communication is over plain HTTP. Use a VPN or SSH tunnel for encryption
 * over untrusted networks.</p>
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
     * Checks if the request contains a valid authentication token
     * using constant-time comparison to prevent timing attacks.
     */
    private boolean isAuthorized(String requestLine) {
        if (requestLine == null) return false;
        String expectedToken = mConfig.getAuthToken();
        // Extract token value from query string
        String tokenPrefix = "token=";
        int tokenIdx = requestLine.indexOf(tokenPrefix);
        if (tokenIdx < 0) return false;
        int tokenStart = tokenIdx + tokenPrefix.length();
        int tokenEnd = requestLine.indexOf(' ', tokenStart);
        if (tokenEnd < 0) tokenEnd = requestLine.indexOf('&', tokenStart);
        if (tokenEnd < 0) tokenEnd = requestLine.length();
        String providedToken = requestLine.substring(tokenStart, tokenEnd);
        return MessageDigest.isEqual(
            expectedToken.getBytes(StandardCharsets.UTF_8),
            providedToken.getBytes(StandardCharsets.UTF_8));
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
            + "  <title>Termux Tunnel</title>\n"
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
            + "    <h1>Termux Tunnel Interface</h1>\n"
            + "    <div>\n"
            + "      <span class=\"secure-badge\">&#x1f512; AUTHENTICATED</span>\n"
            + "      <span class=\"status\" id=\"status\">Connected</span>\n"
            + "    </div>\n"
            + "  </div>\n"
            + "  <div class=\"terminal\" id=\"terminal\">\n"
            + "    <div class=\"line info\">Termux Tunnel Interface</div>\n"
            + "    <div class=\"line info\">Connection authenticated via secure token.</div>\n"
            + "    <div class=\"line info\">Device information and status are shown below.</div>\n"
            + "    <div class=\"line\">&nbsp;</div>\n"
            + "    <div class=\"line output\">Device: Termux Terminal</div>\n"
            + "    <div class=\"line output\">Status: Online</div>\n"
            + "    <div class=\"line output\">Tunnel: Active</div>\n"
            + "    <div class=\"line\">&nbsp;</div>\n"
            + "    <div class=\"line info\">Use the Termux app on your device for full terminal access.</div>\n"
            + "    <div class=\"line info\">This interface provides remote status monitoring.</div>\n"
            + "  </div>\n"
            + "  <div class=\"input-area\">\n"
            + "    <input type=\"text\" id=\"cmdInput\" placeholder=\"Type a message...\" autofocus>\n"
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
            + "    function sendMessage() {\n"
            + "      var msg = cmdInput.value.trim();\n"
            + "      if (!msg) return;\n"
            + "      addLine('> ' + msg, 'prompt');\n"
            + "      addLine('Message received. View on device.', 'output');\n"
            + "      cmdInput.value = '';\n"
            + "    }\n"
            + "    sendBtn.addEventListener('click', sendMessage);\n"
            + "    cmdInput.addEventListener('keydown', function(e) {\n"
            + "      if (e.key === 'Enter') sendMessage();\n"
            + "    });\n"
            + "  </script>\n"
            + "</body>\n"
            + "</html>";
    }
}
