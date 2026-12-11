package top.cdmking.websm2;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import top.cdmking.websm2.app.AppPaths;
import top.cdmking.websm2.config.InMemoryCsrfTokenRepository;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.crypto.Sm2KeyService;
import top.cdmking.websm2.crypto.TextCryptoService;
import top.cdmking.websm2.export.PemCodec;
import top.cdmking.websm2.support.TestHome;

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
    void resetVaultFiles() throws Exception {
        // 先锁定进程内会话，否则仅删除文件时 VaultService 仍认为已解锁，init 会报 vault_already_initialized
        assertThat(postJson("/api/vault/lock", "").statusCode()).isEqualTo(204);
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

    /**
     * 回归：导入联系人公钥后，该公钥必须可以直接作为加密接收方。
     * <p>
     * 这里用另一把“外部”SM2 密钥只导出公钥 PEM，走真实的指纹确认导入流程，再用它加密文本；
     * 本机没有对应私钥，所以解密必然返回 recipient_key_missing，反证密文收件人确实是这把公钥。
     */
    @Test
    void importedContactPublicKeyCanBeEncryptionRecipient() throws Exception {
        assertThat(postJson("/api/vault/init",
                "{\"password\":\"" + PASSWORD + "\",\"confirm\":\"" + PASSWORD + "\"}").statusCode())
                .isEqualTo(201);
        HttpResponse<String> generated = postJson("/api/keys/generate", "{\"alias\":\"我的密钥\"}");
        assertThat(generated.statusCode()).isEqualTo(201);
        String ownKeyId = extract(generated.body(), "\"keyId\"\\s*:\\s*\"([0-9a-fA-F]+)\"");

        Sm2KeyService keyService = new Sm2KeyService();
        KeyMaterial contact = keyService.generate();
        String contactPem = PemCodec.publicKeyPem(keyService.toSpki(contact.publicKey()));

        // 第一次不带指纹：服务端要求确认
        HttpResponse<String> needsConfirm = postJson("/api/keys/import", importBody(contactPem, null));
        assertThat(needsConfirm.statusCode()).isEqualTo(409);
        assertThat(needsConfirm.body()).contains("fingerprint_confirmation_required");
        String fingerprint = extract(needsConfirm.body(),
                "\"fingerprint\"\\s*:\\s*\"([0-9A-F]{4}(?: [0-9A-F]{4}){15})\"");

        // 指纹不一致必须拒绝，不能把“确认过”当成走过场
        String tampered = fingerprint.substring(0, fingerprint.length() - 1)
                + (fingerprint.endsWith("0") ? "1" : "0");
        HttpResponse<String> mismatch = postJson("/api/keys/import",
                importBody(contactPem, tampered));
        assertThat(mismatch.statusCode()).isEqualTo(409);
        assertThat(mismatch.body()).contains("fingerprint_confirmation_required");

        // 核对指纹后导入成功：PUBLIC 记录，用途含 SEND（可发给对方），不含私钥
        HttpResponse<String> imported = postJson("/api/keys/import",
                importBody(contactPem, fingerprint));
        assertThat(imported.statusCode()).isEqualTo(200);
        assertThat(imported.body()).contains("\"type\":\"PUBLIC\"");
        assertThat(imported.body()).contains("\"hasPrivateKey\":false");
        assertThat(imported.body()).contains("\"SEND\"");
        assertThat(imported.body().toLowerCase()).contains(contact.keyId().toLowerCase());
        String keys = get("/api/keys");
        assertThat(keys).contains("\"usage\":[\"SEND\",\"VERIFY\"]");

        // 用导入的联系人公钥作为接收方加密：必须成功
        String encryptBody = "{\"text\":\"给联系人的消息\",\"recipientKeyId\":\"" + contact.keyId()
                + "\",\"signerKeyId\":\"" + ownKeyId + "\"}";
        HttpResponse<String> encrypted = postJson("/api/text/encrypt", encryptBody);
        assertThat(encrypted.statusCode()).isEqualTo(200);
        String cipher = extract(encrypted.body(), "\"text\"\\s*:\\s*\"([^\"]+)\"");
        assertThat(cipher).isNotBlank();
        assertThat(new TextCryptoService().inspect(cipher).recipientKeyId())
                .isEqualTo(contact.keyId());

        // 本机没有联系人私钥，解密应报 recipient_key_missing（证明密文确实发给了该公钥）
        HttpResponse<String> decrypt = postJson("/api/text/decrypt",
                "{\"text\":\"" + cipher + "\"}");
        assertThat(decrypt.statusCode()).isEqualTo(422);
        assertThat(decrypt.body()).contains("recipient_key_missing");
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

    private static String importBody(String pem, String fingerprint) {
        StringBuilder body = new StringBuilder("{\"pem\":\"")
                .append(jsonEscape(pem))
                .append("\",\"alias\":\"张三\"");
        if (fingerprint != null) {
            body.append(",\"confirmFingerprint\":\"").append(jsonEscape(fingerprint)).append('"');
        }
        return body.append('}').toString();
    }

    private static String jsonEscape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\r", "").replace("\n", "\\n");
    }
}
