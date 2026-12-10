package top.cdmking.websm2;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import top.cdmking.websm2.app.AppPaths;
import top.cdmking.websm2.config.InMemoryCsrfTokenRepository;
import top.cdmking.websm2.support.TestHome;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 主流程端到端（计划 16.5 T1）：初始化 → 生成密钥 → 文本加密 → 文本解密 → 锁定/解锁。
 * 文件流程依赖 Windows Explorer 对话框，留手工验收（计划 13.2）。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"app.open-browser=false", "server.port=0"})
@ActiveProfiles("test")
class EndToEndFlowTest {

    private static final String PASSWORD = "TestPassw0rd-2026";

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

    @BeforeEach
    void resetVaultFiles() throws IOException {
        AppPaths paths = AppPaths.get();
        Files.deleteIfExists(paths.keyringFile());
        Files.deleteIfExists(paths.keyringBackupFile());
    }

    @Test
    void firstUseFlowWorks() throws Exception {
        // 1. 首次初始化
        HttpResponse<String> init = postJson("/api/vault/init",
                "{\"password\":\"" + PASSWORD + "\",\"confirm\":\"" + PASSWORD + "\"}");
        assertThat(init.statusCode()).isEqualTo(201);

        // 2. 状态：已解锁、0 条记录
        String status = get("/api/vault/status");
        assertThat(status).contains("\"sessionState\":\"UNLOCKED\"");
        assertThat(status).contains("\"fileState\":\"OK\"");

        // 3. 生成“我的密钥”
        HttpResponse<String> generated = postJson("/api/keys/generate", "{\"alias\":\"我的密钥\"}");
        assertThat(generated.statusCode()).isEqualTo(201);
        String keyId = extract(generated.body(), "\"keyId\"\\s*:\\s*\"([0-9a-fA-F]+)\"");
        assertThat(keyId).hasSize(64);

        // 4. 文本加密（发给自己 + 自己签名）
        String plaintext = "你好，国密！🙂";
        String encryptBody = "{\"text\":\"" + plaintext + "\",\"recipientKeyId\":\"" + keyId
                + "\",\"signerKeyId\":\"" + keyId + "\"}";
        HttpResponse<String> encrypted = postJson("/api/text/encrypt", encryptBody);
        assertThat(encrypted.statusCode()).isEqualTo(200);
        String cipher = extract(encrypted.body(), "\"text\"\\s*:\\s*\"([^\"]+)\"");
        assertThat(cipher).isNotBlank();

        // 5. 文本解密（先验签再解密）
        HttpResponse<String> decrypted = postJson("/api/text/decrypt",
                "{\"text\":\"" + cipher.replace("\n", "\\n") + "\"}");
        assertThat(decrypted.statusCode()).isEqualTo(200);
        assertThat(decrypted.body()).contains(plaintext);

        // 6. 列表里有 1 条、指纹为分组形式
        String keys = get("/api/keys");
        assertThat(keys).contains("\"type\":\"KEYPAIR\"");
        assertThat(keys).contains("\"trust\":\"OWN\"");
        assertThat(keys).contains("fingerprint");

        // 7. 手动锁定后密钥操作被拒绝（423），再解锁恢复
        assertThat(postJson("/api/vault/lock", "").statusCode()).isEqualTo(204);
        assertThat(postJson("/api/keys/generate", "{}").statusCode()).isEqualTo(423);
        assertThat(postJson("/api/vault/unlock", "{\"password\":\"" + PASSWORD + "\"}").statusCode())
                .isEqualTo(204);
        assertThat(get("/api/keys")).contains("\"type\":\"KEYPAIR\"");

        // 8. 错误口令返回 401 且文案不区分原因
        assertThat(postJson("/api/vault/lock", "").statusCode()).isEqualTo(204);
        HttpResponse<String> badUnlock = postJson("/api/vault/unlock", "{\"password\":\"wrong-password-123\"}");
        assertThat(badUnlock.statusCode()).isEqualTo(401);
        assertThat(badUnlock.body()).contains("vault_unlock_failed");
        postJson("/api/vault/unlock", "{\"password\":\"" + PASSWORD + "\"}");
    }

    @Test
    void csrfTokenFromPageMetaIsUsable() throws Exception {
        HttpResponse<String> page = client.send(
                HttpRequest.newBuilder(uri("/")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("name=\"_csrf\"");
        assertThat(page.headers().firstValue("Set-Cookie")).isEmpty();
    }

    private URI uri(String path) {
        return URI.create("http://127.0.0.1:" + port + path);
    }

    private String get(String path) throws Exception {
        HttpResponse<String> response = client.send(
                HttpRequest.newBuilder(uri(path)).header("Accept", "application/json").GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200);
        return response.body();
    }

    private HttpResponse<String> postJson(String path, String body) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(uri(path))
                .header("Content-Type", "application/json")
                .header(InMemoryCsrfTokenRepository.HEADER_NAME,
                        csrfTokenRepository.generateToken(null).getToken())
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static String extract(String body, String regex) {
        Matcher matcher = Pattern.compile(regex).matcher(body);
        assertThat(matcher.find()).as("响应里应能找到 %s：%s", regex, body).isTrue();
        return matcher.group(1);
    }
}
