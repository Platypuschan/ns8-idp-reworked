package org.nethserver.keycloak.devices;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.ProxySelector;
import java.net.Proxy;
import java.net.SocketAddress;
import java.net.http.*;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.Flow;
import javax.net.ssl.*;
import org.keycloak.models.KeycloakSession;
import org.keycloak.truststore.TruststoreProvider;
import org.keycloak.util.JsonSerialization;

/** Dedicated TLS transport: no redirects, ambient proxies, cookies or OIDC tokens. */
final class DeviceBridge implements AutoCloseable {
    static final int MAX_BYTES = 262144;
    private final HttpClient http;
    DeviceBridge(KeycloakSession session) throws Exception {
        var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        var trust = session.getProvider(TruststoreProvider.class);
        managers.init(trust == null ? null : trust.getHttpsTruststore());
        var ssl = SSLContext.getInstance("TLS");
        ssl.init(null, managers.getTrustManagers(), null);
        http = HttpClient.newBuilder().sslContext(ssl).connectTimeout(Duration.ofSeconds(2))
            .followRedirects(HttpClient.Redirect.NEVER).proxy(new ProxySelector() {
                public List<Proxy> select(URI uri) { return List.of(Proxy.NO_PROXY); }
                public void connectFailed(URI uri, SocketAddress address, IOException error) { }
            }).build();
    }
    record Reply(int status, Map<?,?> body) { }
    Reply request(URI endpoint, String secret, Map<String,Object> body, long deadline) throws Exception {
        long remaining = Math.min(TimeUnit.SECONDS.toNanos(3), deadline - System.nanoTime());
        if (remaining <= 0) throw new TimeoutException();
        byte[] payload = JsonSerialization.writeValueAsBytes(body);
        if (payload.length > MAX_BYTES) throw new IllegalArgumentException("Bridge request too large");
        var request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofNanos(remaining))
            .header("Content-Type", "application/json").header("Accept", "application/json")
            .header("X-NS8-Devices", DevicePolicy.credential(secret))
            .POST(HttpRequest.BodyPublishers.ofByteArray(payload)).build();
        var future = http.sendAsync(request, info -> new LimitedBody(info.headers().firstValueAsLong("Content-Length").orElse(-1)));
        try {
            var response = future.get(remaining, TimeUnit.NANOSECONDS);
            if (response.statusCode() != 200 && response.statusCode() != 404) throw new IOException("Bridge unavailable");
            // Reject incomplete declared bodies, including apparently complete JSON.
            long length = response.headers().firstValueAsLong("Content-Length").orElse(-1);
            if (length >= 0 && length != response.body().length) throw new IOException("Incomplete bridge reply");
            if (response.statusCode() == 404) return new Reply(404,Map.of());
            return new Reply(200, JsonSerialization.readValue(response.body(), Map.class));
        } finally { future.cancel(true); }
    }
    static List<Map<String,Object>> devices(Map<?,?> body) {
        if (!(body.get("devices") instanceof List<?> source) || source.size() > 512) throw new IllegalArgumentException("Invalid device list");
        List<Map<String,Object>> result = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        for (Object value : source) {
            if (!(value instanceof Map<?,?> device) || !"registered".equals(device.get("status"))) throw new IllegalArgumentException("Invalid device");
            Map<String,Object> clean = new LinkedHashMap<>();
            String id = identifier(device.get("id"));
            if (!ids.add(id)) throw new IllegalArgumentException("Duplicate device");
            clean.put("id",id); clean.put("name",displayName(device.get("name")));
            Object type = device.get("type");
            if (!(type instanceof Integer) && !(type instanceof String)) throw new IllegalArgumentException("Invalid device type");
            clean.put("type",type instanceof String ? text(type,64,true) : type);
            clean.put("createdAt",text(device.get("createdAt"),64,true));
            clean.put("lastActiveAt",text(device.get("lastActiveAt"),64,true));
            clean.put("status","registered"); result.add(clean);
        }
        return result;
    }
    static String identifier(Object value) {
        if (!(value instanceof String string)
                || string.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_BYTES)
            throw new IllegalArgumentException("Invalid device identifier");
        return string;
    }
    static String displayName(Object value) {
        if (!(value instanceof String string)) throw new IllegalArgumentException("Invalid device name");
        return string.codePoints().map(c -> Character.isISOControl(c) ? ' ' : c).limit(512)
            .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString();
    }
    static String text(Object value, int limit, boolean empty) {
        if (!(value instanceof String string) || string.length() > limit || (!empty && string.isBlank()) || string.chars().anyMatch(c -> c < 32 || c == 127))
            throw new IllegalArgumentException("Invalid device field");
        return string;
    }
    /** Cancels subscription before buffering an oversized body. */
    private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        final CompletableFuture<byte[]> result = new CompletableFuture<>();
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final long declared;
        Flow.Subscription subscription;
        LimitedBody(long declared) { this.declared=declared; }
        public CompletionStage<byte[]> getBody() { return result; }
        public void onSubscribe(Flow.Subscription value) {
            subscription=value;
            if (declared > MAX_BYTES) { value.cancel(); result.completeExceptionally(new IOException("Bridge reply too large")); }
            else value.request(1);
        }
        public void onNext(List<ByteBuffer> buffers) {
            for (var buffer : buffers) {
                if (buffer.remaining() > MAX_BYTES - bytes.size()) { subscription.cancel(); result.completeExceptionally(new IOException("Bridge reply too large")); return; }
                byte[] chunk = new byte[buffer.remaining()]; buffer.get(chunk); bytes.writeBytes(chunk);
            }
            subscription.request(1);
        }
        public void onError(Throwable error) { result.completeExceptionally(error); }
        public void onComplete() { result.complete(bytes.toByteArray()); }
    }
    public void close() { http.shutdownNow(); }
}
