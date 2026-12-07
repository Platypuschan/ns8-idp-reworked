package org.nethserver.keycloak.devices;

import org.junit.jupiter.api.Test;
import java.util.Set;
import static org.junit.jupiter.api.Assertions.*;

class DevicePolicyTest {
    @Test void bridgeCredentialIsDomainSeparatedHmac() {
        assertEquals("87264849a53476b2c30dc17a68b179ebb8e3c464ebbbad6b29a931f4c2950346", DevicePolicy.credential("test-secret"));
    }

    @Test void fixedEndpointRequiresExactRegisteredHttpsOrigin() {
        assertEquals("https://vault.example.org/identity/ns8/devices", DevicePolicy.endpoint(
            "https://vault.example.org/identity/ns8/devices", Set.of("https://vault.example.org/*")).toString());
        for (String endpoint : new String[]{"http://vault.example.org/identity/ns8/devices",
            "https://127.0.0.1/identity/ns8/devices", "https://localhost/identity/ns8/devices",
            "https://vault.local/identity/ns8/devices", "https://vault.example.org:444/identity/ns8/devices",
            "https://u@vault.example.org/identity/ns8/devices", "https://vault.example.org/identity/ns8/devices?q=1",
            "https://vault.example.org/identity/ns8/devices#x", "https://evil.example.org/identity/ns8/devices",
            "https://vault.example.org/other", "https://2130706433/identity/ns8/devices",
            "https://[::1]/identity/ns8/devices", "https://vault.example.org./identity/ns8/devices",
            "https://" + "a".repeat(64) + ".example.org/identity/ns8/devices",
            "https://0x7f.0x0.0x0.0x1/identity/ns8/devices"}) {
            var redirects = endpoint.contains("evil.example.org") ? Set.of("https://vault.example.org/*")
                : Set.of("https://" + java.net.URI.create(endpoint).getRawAuthority() + "/*");
            assertThrows(IllegalArgumentException.class, () -> DevicePolicy.endpoint(endpoint, redirects), endpoint);
        }
        assertThrows(IllegalArgumentException.class, () -> DevicePolicy.endpoint("https://vault.example.org/identity/ns8/devices", Set.of("https://*.example.org/*")));
    }
}
