package com.termux.app.tunnel;

import java.security.SecureRandom;
import java.util.Locale;

/**
 * Configuration for the tunnel server.
 * Holds port and authentication token settings.
 */
public class SecureTunnelConfig {

    /** Default port for the tunnel server. */
    public static final int DEFAULT_PORT = 8765;

    /** Length of the generated authentication token. */
    private static final int TOKEN_LENGTH = 32;

    private int mPort;
    private String mAuthToken;

    public SecureTunnelConfig() {
        this(DEFAULT_PORT, generateToken());
    }

    public SecureTunnelConfig(int port, String authToken) {
        mPort = port;
        mAuthToken = authToken;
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

    /**
     * Regenerates the authentication token.
     */
    public void regenerateToken() {
        mAuthToken = generateToken();
    }

    /**
     * Generate the access link URL with authentication token.
     *
     * @param hostAddress the IP address or hostname of the device.
     * @return the full link URL including the token.
     */
    public String getSecureLink(String hostAddress) {
        return String.format(Locale.US, "http://%s:%d/?token=%s", hostAddress, mPort, mAuthToken);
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
