package org.nethserver.keycloak.devices;

import org.junit.jupiter.api.Test;
import org.keycloak.util.JsonSerialization;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class DeviceResourceTest {
    private String parse(String json) throws Exception {
        return DeviceResource.parseDeviceId(json);
    }
    @Test void revokeAcceptsExactIdentifiersWithinWholeJsonByteBudget() throws Exception {
        for (String id : java.util.List.of("x".repeat(129), "x".repeat(257), " x\n\u0000😀 ", "", "😀".repeat(2000))) {
            String json = JsonSerialization.writeValueAsString(Map.of("device_id",id));
            assertEquals(id, parse(json));
        }
        String boundary = JsonSerialization.writeValueAsString(Map.of("device_id","x".repeat(DeviceBridge.MAX_BYTES - 16)));
        assertEquals(DeviceBridge.MAX_BYTES, boundary.getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
        assertEquals("x".repeat(DeviceBridge.MAX_BYTES - 16), parse(boundary));
        for (String json : java.util.List.of(boundary + " ",
                JsonSerialization.writeValueAsString(Map.of("device_id","😀".repeat(65536))),
                "{}", "{\"device_id\":null}", "{\"device_id\":5}", "{\"device_id\":\"x\",\"subject\":\"foreign\"}")) {
            assertThrows(Exception.class, () -> parse(json));
        }
    }
    @Test void endSsoIsAnOptionalStrictBoolean() throws Exception {
        assertFalse(DeviceResource.parseRequest("{\"device_id\":\"a\"}").endSso());
        assertFalse(DeviceResource.parseRequest("{\"device_id\":\"a\",\"end_sso\":false}").endSso());
        var request = DeviceResource.parseRequest("{\"device_id\":\"a\",\"end_sso\":true}");
        assertTrue(request.endSso());
        assertEquals("a", request.device());
        for (String json : java.util.List.of("{\"device_id\":\"a\",\"end_sso\":\"true\"}", "{\"device_id\":\"a\",\"end_sso\":1}",
                "{\"device_id\":\"a\",\"end_sso\":null}", "{\"end_sso\":true}", "{\"device_id\":\"a\",\"end_sso\":true,\"x\":1}")) {
            assertThrows(Exception.class, () -> DeviceResource.parseRequest(json));
        }
    }
}
