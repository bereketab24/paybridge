package com.paybridge.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

/**
 * A minimal browser for integration tests: keeps cookies, sends the CSRF header the dashboard sends,
 * and gives each instance its own client IP (via X-Forwarded-For, as nginx sets it) so rate limits
 * of one test never affect another.
 *
 * <p>Cookies are handled by hand rather than by {@link java.net.CookieManager}, which would drop
 * Secure cookies over plain HTTP and hide the raw attributes the tests assert on.
 */
public final class ApiClient {

    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    private static final AtomicInteger NEXT_IP = new AtomicInteger(1);

    private final String baseUrl;
    private final String clientIp;
    private final Map<String, String> cookies = new ConcurrentHashMap<>();
    private final Map<String, String> lastSetCookie = new ConcurrentHashMap<>();
    private String bearer;

    public ApiClient(int port) {
        this.baseUrl = "http://localhost:" + port;
        int n = NEXT_IP.getAndIncrement();
        this.clientIp = "10." + ((n >> 16) & 0xFF) + "." + ((n >> 8) & 0xFF) + "." + (n & 0xFF);
    }

    /** Authenticate every request with an API key, as a merchant backend does; no cookies or CSRF token. */
    public ApiClient withApiKey(String key) {
        this.bearer = key;
        return this;
    }

    public HttpResponse<String> get(String path) {
        return send(HttpRequest.newBuilder(URI.create(baseUrl + path)).GET(), false);
    }

    /** POST with the CSRF header, fetching the token first if this client has none yet. */
    public HttpResponse<String> post(String path, String json) {
        if (bearer == null && !cookies.containsKey("XSRF-TOKEN")) {
            get("/api/auth/csrf");
        }
        return send(postRequest(path, json), true);
    }

    /** POST with extra headers (for example Idempotency-Key), CSRF handled as usual. */
    public HttpResponse<String> post(String path, String json, Map<String, String> headers) {
        if (bearer == null && !cookies.containsKey("XSRF-TOKEN")) {
            get("/api/auth/csrf");
        }
        HttpRequest.Builder builder = postRequest(path, json);
        headers.forEach(builder::header);
        return send(builder, true);
    }

    public HttpResponse<String> put(String path, String json) {
        return withCsrf("PUT", path, json);
    }

    public HttpResponse<String> delete(String path) {
        return withCsrf("DELETE", path, null);
    }

    private HttpResponse<String> withCsrf(String method, String path, String json) {
        if (bearer == null && !cookies.containsKey("XSRF-TOKEN")) {
            get("/api/auth/csrf");
        }
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path));
        if (json == null) {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            builder.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(json));
        }
        return send(builder, true);
    }

    /** A raw POST with exactly the given headers, as an external system like Stripe sends it. */
    public HttpResponse<String> postRaw(String path, String body, String contentType, Map<String, String> headers) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + path))
            .header("Content-Type", contentType)
            .POST(HttpRequest.BodyPublishers.ofString(body));
        headers.forEach(builder::header);
        return send(builder, false);
    }

    public HttpResponse<String> postWithoutCsrf(String path, String json) {
        return send(postRequest(path, json), false);
    }

    public Optional<String> cookie(String name) {
        return Optional.ofNullable(cookies.get(name));
    }

    public void setCookie(String name, String value) {
        cookies.put(name, value);
    }

    /** The full Set-Cookie header last received for {@code name}, attributes included. */
    public Optional<String> lastSetCookie(String name) {
        return Optional.ofNullable(lastSetCookie.get(name));
    }

    /** JSON object from alternating keys and values; values are plain strings without quotes. */
    public static String json(String... keysAndValues) {
        StringBuilder out = new StringBuilder("{");
        for (int i = 0; i < keysAndValues.length; i += 2) {
            if (i > 0) {
                out.append(',');
            }
            out.append('"').append(keysAndValues[i]).append("\":\"").append(keysAndValues[i + 1]).append('"');
        }
        return out.append('}').toString();
    }

    private HttpRequest.Builder postRequest(String path, String json) {
        return HttpRequest.newBuilder(URI.create(baseUrl + path))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(json));
    }

    private HttpResponse<String> send(HttpRequest.Builder builder, boolean withCsrf) {
        builder.timeout(java.time.Duration.ofSeconds(20))
            .header("Accept", "application/json").header("X-Forwarded-For", clientIp);
        if (!cookies.isEmpty()) {
            builder.header("Cookie", cookies.entrySet().stream()
                .map(entry -> entry.getKey() + "=" + entry.getValue())
                .collect(Collectors.joining("; ")));
        }
        if (bearer != null) {
            builder.header("Authorization", "Bearer " + bearer);
        }
        if (withCsrf && cookies.containsKey("XSRF-TOKEN")) {
            builder.header("X-XSRF-TOKEN", cookies.get("XSRF-TOKEN"));
        }
        try {
            HttpResponse<String> response = HTTP.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            storeCookies(response.headers().allValues("set-cookie"));
            return response;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private void storeCookies(List<String> headers) {
        for (String header : headers) {
            String pair = header.split(";", 2)[0];
            int eq = pair.indexOf('=');
            String name = pair.substring(0, eq).trim();
            String value = pair.substring(eq + 1).trim();
            lastSetCookie.put(name, header);
            if (value.isEmpty() || header.toLowerCase(java.util.Locale.ROOT).contains("max-age=0")) {
                cookies.remove(name);
            } else {
                cookies.put(name, value);
            }
        }
    }
}
