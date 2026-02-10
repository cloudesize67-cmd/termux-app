package com.termux.app.activities;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.termux.R;
import com.termux.app.tunnel.SecureTunnelConfig;
import com.termux.app.tunnel.SecureTunnelServer;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Collections;
import java.util.Enumeration;

/**
 * Activity providing the UI for managing the secure tunnel.
 * Users can start/stop the tunnel and view the secure access link.
 */
public class SecureTunnelActivity extends AppCompatActivity implements SecureTunnelServer.TunnelCallback {

    private SecureTunnelConfig mConfig;
    private SecureTunnelServer mServer;
    private final Handler mHandler = new Handler(Looper.getMainLooper());

    private Button mToggleButton;
    private Button mCopyLinkButton;
    private Button mRegenerateTokenButton;
    private TextView mStatusText;
    private TextView mLinkText;
    private TextView mInfoText;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_secure_tunnel);

        if (getSupportActionBar() != null) {
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
            getSupportActionBar().setTitle(R.string.tunnel_activity_title);
        }

        mToggleButton = findViewById(R.id.tunnel_toggle_button);
        mCopyLinkButton = findViewById(R.id.tunnel_copy_link_button);
        mRegenerateTokenButton = findViewById(R.id.tunnel_regenerate_token_button);
        mStatusText = findViewById(R.id.tunnel_status_text);
        mLinkText = findViewById(R.id.tunnel_link_text);
        mInfoText = findViewById(R.id.tunnel_info_text);

        mConfig = new SecureTunnelConfig();
        mServer = new SecureTunnelServer(this, mConfig);
        mServer.setCallback(this);

        updateUi(false, null);

        mToggleButton.setOnClickListener(v -> {
            if (mServer.isRunning()) {
                mServer.stop();
            } else {
                String hostAddress = getDeviceIpAddress();
                if (hostAddress != null) {
                    mServer.start(hostAddress);
                } else {
                    Toast.makeText(this, R.string.tunnel_error_no_network, Toast.LENGTH_LONG).show();
                }
            }
        });

        mCopyLinkButton.setOnClickListener(v -> {
            CharSequence linkText = mLinkText.getText();
            if (linkText != null && linkText.length() > 0) {
                ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (clipboard != null) {
                    clipboard.setPrimaryClip(ClipData.newPlainText("Secure Tunnel Link", linkText));
                    Toast.makeText(this, R.string.tunnel_link_copied, Toast.LENGTH_SHORT).show();
                }
            }
        });

        mRegenerateTokenButton.setOnClickListener(v -> {
            if (mServer.isRunning()) {
                Toast.makeText(this, R.string.tunnel_error_stop_first, Toast.LENGTH_SHORT).show();
                return;
            }
            mConfig.regenerateToken();
            Toast.makeText(this, R.string.tunnel_token_regenerated, Toast.LENGTH_SHORT).show();
        });
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (mServer != null && mServer.isRunning()) {
            mServer.stop();
        }
    }

    @Override
    public boolean onSupportNavigateUp() {
        finish();
        return true;
    }

    private void updateUi(boolean isRunning, String secureLink) {
        mToggleButton.setText(isRunning ? R.string.tunnel_stop : R.string.tunnel_start);
        mStatusText.setText(isRunning ? R.string.tunnel_status_running : R.string.tunnel_status_stopped);
        mCopyLinkButton.setEnabled(isRunning);
        mRegenerateTokenButton.setEnabled(!isRunning);

        if (secureLink != null) {
            mLinkText.setText(secureLink);
        } else {
            mLinkText.setText(R.string.tunnel_link_placeholder);
        }

        mInfoText.setText(isRunning ? R.string.tunnel_info_running : R.string.tunnel_info_stopped);
    }

    /**
     * Returns the device's local IP address, or null if not available.
     */
    private String getDeviceIpAddress() {
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            if (interfaces == null) return null;

            for (NetworkInterface intf : Collections.list(interfaces)) {
                if (intf.isLoopback() || !intf.isUp()) continue;

                Enumeration<InetAddress> addrs = intf.getInetAddresses();
                for (InetAddress addr : Collections.list(addrs)) {
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                        return addr.getHostAddress();
                    }
                }
            }
        } catch (Exception e) {
            // Fall through
        }
        return null;
    }

    // --- TunnelCallback implementation ---

    @Override
    public void onTunnelStarted(String secureLink) {
        mHandler.post(() -> updateUi(true, secureLink));
    }

    @Override
    public void onTunnelStopped() {
        mHandler.post(() -> updateUi(false, null));
    }

    @Override
    public void onTunnelError(String error) {
        mHandler.post(() -> Toast.makeText(SecureTunnelActivity.this, error, Toast.LENGTH_LONG).show());
    }

    @Override
    public void onClientConnected(String clientAddress) {
        mHandler.post(() -> Toast.makeText(SecureTunnelActivity.this,
            getString(R.string.tunnel_client_connected, clientAddress), Toast.LENGTH_SHORT).show());
    }
}
