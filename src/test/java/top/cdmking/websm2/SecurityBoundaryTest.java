package top.cdmking.websm2;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import top.cdmking.websm2.config.InMemoryCsrfTokenRepository;
import top.cdmking.websm2.support.TestHome;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * M0 验收：无 Cookie/Session、CSRF 生效、安全头齐备、Host 校验生效。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"app.open-browser=false", "server.port=0"})
@ActiveProfiles("test")
class SecurityBoundaryTest {

    static {
        TestHome.ensure();
    }

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    @Value("${local.server.port}")
    private int port;

    @Autowired
    private InMemoryCsrfTokenRepository csrfTokenRepository;

    private URI uri(String path) {
        return URI.create("http://127.0.0.1:" + port + path);
    }

    @Test
    void getWithoutCsrfWorksAndSetsSecurityHeaders() throws Exception {
        HttpResponse<String> response = client.send(
                HttpRequest.newBuilder(uri("/api/_test/ping")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Content-Security-Policy"))
                .hasValueSatisfying(v -> assertThat(v).contains("default-src 'self'"));
        assertThat(response.headers().firstValue("X-Content-Type-Options")).hasValue("nosniff");
        assertThat(response.headers().firstValue("X-Frame-Options")).hasValue("DENY");
        assertThat(response.headers().firstValue("Cache-Control"))
                .hasValueSatisfying(v -> assertThat(v).contains("no-store"));
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
    }

    @Test
    void postWithoutCsrfTokenIsForbidden() throws Exception {
        HttpResponse<String> response = client.send(
                HttpRequest.newBuilder(uri("/api/_test/echo"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("{\"a\":1}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
    }

    @Test
    void postWithCsrfTokenSucceeds() throws Exception {
        String token = csrfTokenRepository.generateToken(null).getToken();
        HttpResponse<String> response = client.send(
                HttpRequest.newBuilder(uri("/api/_test/echo"))
                        .header("Content-Type", "application/json")
                        .header(InMemoryCsrfTokenRepository.HEADER_NAME, token)
                        .POST(HttpRequest.BodyPublishers.ofString("{\"a\":1}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("received");
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
    }

    @Test
    void foreignHostIsRejected() throws Exception {
        // java.net.http 禁止设置 Host 头，这里用原始 socket 发送伪造 Host（DNS rebinding 场景）
        try (java.net.Socket socket = new java.net.Socket("127.0.0.1", port)) {
            socket.setSoTimeout(5000);
            String request = "GET /api/_test/ping HTTP/1.1\r\n"
                    + "Host: evil.example.com:" + port + "\r\n"
                    + "Connection: close\r\n\r\n";
            socket.getOutputStream().write(request.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            String raw = new String(socket.getInputStream().readAllBytes(),
                    java.nio.charset.StandardCharsets.UTF_8);
            assertThat(raw).contains("403");
            assertThat(raw).contains("host_not_allowed");
        }
    }
}
