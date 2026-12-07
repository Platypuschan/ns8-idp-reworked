package org.nethserver.keycloak.devices;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
class DeviceBridgeTest {
    @Test void completeOutboundJsonMustFitTransportBudget() throws Exception {
        var session = DeviceAuthorizationTest.model(org.keycloak.models.KeycloakSession.class, Map.of());
        try (var bridge = new DeviceBridge(session)) {
            assertThrows(IllegalArgumentException.class, () -> bridge.request(
                java.net.URI.create("https://127.0.0.1:1/identity/ns8/devices"), "synthetic",
                Map.of("device_id", "x".repeat(DeviceBridge.MAX_BYTES)),
                System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(3)));
        }
    }
    @Test void identifiersRoundTripWithoutDisplayNormalization() throws Exception {
        for (String id : List.of("x".repeat(129), "x".repeat(257), " x\n\u0000😀 ", "", "😀".repeat(2000))) {
            var device = Map.<String,Object>of("id",id, "name","ok", "type",14,
                "status","registered", "createdAt","", "lastActiveAt","");
            var json = org.keycloak.util.JsonSerialization.writeValueAsBytes(Map.of("devices",List.of(device)));
            var decoded = org.keycloak.util.JsonSerialization.readValue(json, Map.class);
            assertEquals(id, DeviceBridge.devices(decoded).getFirst().get("id"));
        }
        var tooLarge = Map.<String,Object>of("id","😀".repeat(65537), "name","ok", "type",14,
            "status","registered", "createdAt","", "lastActiveAt","");
        assertThrows(IllegalArgumentException.class, () -> DeviceBridge.devices(Map.of("devices",List.of(tooLarge))));
    }
    @Test void hostileDisplayNamesDoNotHideDevices() {
        for (String name : List.of("x".repeat(513), "before\n\u007f\u0085after", "😀".repeat(513))) {
            var device = Map.<String,Object>of("id","exact-id", "name",name, "type",14,
                "status","registered", "createdAt","", "lastActiveAt","");
            var clean = DeviceBridge.devices(Map.of("devices",List.of(device,
                Map.of("id","other", "name","Other", "type",14, "status","registered", "createdAt","", "lastActiveAt",""))));
            String expected = name.codePoints().map(c -> Character.isISOControl(c) ? ' ' : c)
                .limit(512).collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString();
            assertEquals(expected, clean.getFirst().get("name"));
            assertEquals("exact-id", clean.getFirst().get("id"));
            assertEquals(2, clean.size());
        }
    }
    @Test void onlyRegisteredWhitelistedMetadataLeavesBridge() {
        var device = new HashMap<String,Object>(Map.of("id","one","name","<b>untrusted</b>","type",14,"status","registered","createdAt","2026-01-01T00:00:00Z","lastActiveAt","2026-01-02T00:00:00Z","secret","must-not-leak"));
        var clean = DeviceBridge.devices(Map.of("devices",List.of(device),"private","must-not-leak"));
        assertEquals(Set.of("id","name","type","status","createdAt","lastActiveAt"),clean.getFirst().keySet());
        assertEquals("<b>untrusted</b>",clean.getFirst().get("name"));
        device.put("status","active");
        assertThrows(IllegalArgumentException.class, () -> DeviceBridge.devices(Map.of("devices",List.of(device))));
        assertThrows(IllegalArgumentException.class, () -> DeviceBridge.devices(Map.of("devices","wrong")));
        assertThrows(IllegalArgumentException.class, () -> DeviceBridge.devices(Map.of("devices",Collections.nCopies(513,Map.of()))));
    }
}
