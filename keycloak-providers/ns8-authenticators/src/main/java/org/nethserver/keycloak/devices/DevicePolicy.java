package org.nethserver.keycloak.devices;

import java.net.URI;
import java.util.Set;

/** No browser-controlled destination; validate independently of registration. */
final class DevicePolicy {
    static final String ATTRIBUTE = "ns8.app_devices_url";
    static URI endpoint(String value, Set<String> redirects) {
        try {
            URI uri = URI.create(value);
            String host = uri.getHost();
            if (value.length() > 2048 || !"https".equals(uri.getScheme()) || host == null || host.length() > 253 || !host.matches("(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
                || !host.matches(".*[a-zA-Z].*") || host.matches("(?i).*(?:^|\\.)(?:localhost|local|internal|localdomain)$")
                || host.endsWith(".") || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
                || (uri.getPort() != -1 && uri.getPort() != 443) || !"/identity/ns8/devices".equals(uri.getRawPath()))
                throw new IllegalArgumentException("Invalid device endpoint");
            boolean registered = redirects != null && redirects.stream().anyMatch(value2 -> {
                try {
                    URI redirect = URI.create(value2);
                    return "https".equals(redirect.getScheme()) && host.equalsIgnoreCase(redirect.getHost())
                        && redirect.getRawUserInfo() == null && (redirect.getPort() == -1 || redirect.getPort() == 443);
                } catch (IllegalArgumentException ex) { return false; }
            });
            if (!registered) throw new IllegalArgumentException("Unregistered device origin");
            return uri;
        } catch (NullPointerException ex) { throw new IllegalArgumentException("Invalid device endpoint"); }
    }
    static String credential(String secret) {
        if (secret == null || secret.isBlank()) throw new IllegalArgumentException("Missing client secret");
        try {
            var mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(secret.getBytes(java.nio.charset.StandardCharsets.UTF_8), "HmacSHA256"));
            return java.util.HexFormat.of().formatHex(mac.doFinal("ns8-app-devices-v1".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException ex) { throw new IllegalStateException("HMAC unavailable", ex); }
    }
    private DevicePolicy() { }
}
