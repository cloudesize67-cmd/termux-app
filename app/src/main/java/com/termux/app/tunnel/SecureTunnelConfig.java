package com.termux.app.tunnel;

import java.security.SecureRandom;
import java.util.Locale;

/**
 * Configuration for the secure tunnel server.
 * Holds port, authentication token, and TLS settings.
 */
public class SecureTunnelConfig {

    /** Default port for the tunnel server. */
    public static final int DEFAULT_PORT = 8765;

    /** Length of the generated authentication token. */
    private static final int TOKEN_LENGTH = 32;

    private int mPort;
    private String mAuthToken;
    private boolean mTlsEnabled;

    public SecureTunnelConfig() {
        this(DEFAULT_PORT, generateToken(), true);
    }

    public SecureTunnelConfig(int port, String authToken, boolean tlsEnabled) {
        mPort = port;
        mAuthToken = authToken;
        mTlsEnabled = tlsEnabled;
    }

    public int getPort() {
        return mPort;
    }

    public void setPort(int port) {
        mPort = port;
    }

    public String getAuthToken() {
        return mAuthToken;
    }

    public void setAuthToken(String authToken) {
        mAuthToken = authToken;
    }

    public boolean isTlsEnabled() {
        return mTlsEnabled;
    }

    public void setTlsEnabled(boolean tlsEnabled) {
        mTlsEnabled = tlsEnabled;
    }

    /**
     * Regenerates the authentication token.
     */
    public void regenerateToken() {
        mAuthToken = generateToken();
    }

    /**
     * Generate the secure access link URL.
     *
     * @param hostAddress the IP address or hostname of the device.
     * @return the full secure link URL including the token.
     */
    public String getSecureLink(String hostAddress) {
        String scheme = mTlsEnabled ? "https" : "http";
        return String.format(Locale.US, "%s://%s:%d/?token=%s", scheme, hostAddress, mPort, mAuthToken);
    }

    /**
     * Generates a cryptographically secure random token.
     */
    private static String generateToken() {
        SecureRandom random = new SecureRandom();
        StringBuilder sb = new StringBuilder(TOKEN_LENGTH);
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        for (int i = 0; i < TOKEN_LENGTH; i++) {
            sb.append(chars.charAt(random.nextInt(chars.length())));
        }
        return sb.toString();
    }
}
