package top.cdmking.websm2.crypto;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.format.ContainerPreview;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 文本容器：中文/emoji、Base64/PEM 容错、预检、接收方缺失、未信任签名者、篡改。 */
class TextCryptoRoundTripTest {

    private static final Sm2KeyService KEYS = new Sm2KeyService();
    private static KeyMaterial SELF;
    private static KeyMaterial OTHER;

    @BeforeAll
    static void setUp() {
        SELF = KEYS.generate();
        OTHER = KEYS.generate();
    }

    private static KeyLookup lookup(KeyMaterial recipient, KeyMaterial trustedSigner) {
        return new KeyLookup() {
            @Override
            public KeyMaterial byKeyId(String keyId) {
                return recipient != null && recipient.keyId().equalsIgnoreCase(keyId) ? recipient : null;
            }

            @Override
            public KeyMaterial trustedForVerify(String keyId) {
                return trustedSigner != null && trustedSigner.keyId().equalsIgnoreCase(keyId)
                        ? trustedSigner : null;
            }
        };
    }

    @Test
    void chineseAndEmojiRoundTrip() {
        TextCryptoService service = new TextCryptoService();
        String text = "你好，国密！合同金额：￥1,234.56 😀🚀\n第二行\ttab";
        String container = service.encrypt(text, SELF, SELF);
        assertNotNull(container);
        assertEquals(text, service.decrypt(container, lookup(SELF, SELF)));
    }

    @Test
    void emptyTextRoundTrip() {
        TextCryptoService service = new TextCryptoService();
        String container = service.encrypt("", SELF, SELF);
        assertEquals("", service.decrypt(container, lookup(SELF, SELF)));
    }

    @Test
    void acceptsPemHeadersCrlfBomAndWhitespace() {
        TextCryptoService service = new TextCryptoService();
        String container = service.encrypt("兼容格式测试", SELF, SELF);
        String mime = "-----BEGIN WEBSM2 CIPHERTEXT-----\r\n"
                + wrap(container, 64, "\r\n")
                + "\r\n-----END WEBSM2 CIPHERTEXT-----\r\n";
        String withBom = "\uFEFF  " + mime + "  \r\n";
        assertEquals("兼容格式测试", service.decrypt(withBom, lookup(SELF, SELF)));
    }

    @Test
    void inspectReadsHeaderAndFooterOnly() {
        TextCryptoService service = new TextCryptoService();
        String container = service.encrypt("预检文本", SELF, SELF);
        ContainerPreview preview = service.inspect(container);
        assertEquals(1, preview.containerVersion());
        assertEquals("SM2", preview.mode());
        assertEquals(SELF.keyId(), preview.recipientKeyId());
        assertEquals(SELF.keyId(), preview.signerKeyId());
        assertTrue(preview.signaturePresent());
        assertEquals("预检文本".getBytes(StandardCharsets.UTF_8).length, preview.plainSize());
        assertEquals(1, preview.chunkCount());
        assertEquals(1024 * 1024, preview.chunkSize());
        assertNotNull(preview.signerPubSpki());
    }

    @Test
    void missingRecipientIs422RecipientKeyMissing() {
        TextCryptoService service = new TextCryptoService();
        String container = service.encrypt("只给 SELF", SELF, SELF);
        AppException e = assertThrows(AppException.class,
                () -> service.decrypt(container, lookup(OTHER, SELF)));
        assertEquals(422, e.status());
        assertEquals("recipient_key_missing", e.code());
        assertFalse(e.userMessage().isBlank());
    }

    @Test
    void untrustedSignerIs403WithImportMetadata() {
        TextCryptoService service = new TextCryptoService();
        String container = service.encrypt("来自未知签名者", SELF, OTHER);
        AppException e = assertThrows(AppException.class,
                () -> service.decrypt(container, lookup(SELF, null)));
        assertEquals(403, e.status());
        assertEquals("signer_untrusted", e.code());
        assertEquals(OTHER.keyId(), e.data().get("signerKeyId"));
        assertTrue(e.data().get("fingerprint").toString().contains(" "));
        assertTrue(e.data().get("signerPubPem").toString().startsWith("-----BEGIN PUBLIC KEY-----"));
        assertEquals(true, e.data().get("canImportFromContainer"));
    }

    @Test
    void tamperedCiphertextFailsWithUnifiedMessage() {
        TextCryptoService service = new TextCryptoService();
        String container = service.encrypt("会被篡改", SELF, SELF);
        byte[] bytes = Base64.getDecoder().decode(container);
        int headerLen = java.nio.ByteBuffer.wrap(bytes, 6, 4).getInt();
        bytes[headerLen + 10] ^= 0x20; // 第一个分块的密文区
        String tampered = Base64.getEncoder().encodeToString(bytes);
        AppException e = assertThrows(AppException.class,
                () -> service.decrypt(tampered, lookup(SELF, SELF)));
        assertEquals("decrypt_failed", e.code());
        assertEquals(CryptoException.DECRYPT_FAILED_MESSAGE, e.userMessage());
    }

    @Test
    void malformedTextIsNotContainer() {
        TextCryptoService service = new TextCryptoService();
        AppException e = assertThrows(AppException.class,
                () -> service.decrypt("这不是密文", lookup(SELF, SELF)));
        assertEquals("not_container", e.code());
        assertEquals("这看起来不是本工具的密文", e.userMessage());
    }

    @Test
    void textOverOneMiBRejected() {
        TextCryptoService service = new TextCryptoService();
        String huge = "A".repeat(1024 * 1024 + 1);
        AppException e = assertThrows(AppException.class, () -> service.encrypt(huge, SELF, SELF));
        assertEquals("text_too_large", e.code());
    }

    @Test
    void signatureTamperFails() {
        TextCryptoService service = new TextCryptoService();
        String container = service.encrypt("签名区篡改", SELF, SELF);
        byte[] bytes = Base64.getDecoder().decode(container);
        bytes[bytes.length - 1] ^= 0x01;
        AppException e = assertThrows(AppException.class,
                () -> service.decrypt(Base64.getEncoder().encodeToString(bytes), lookup(SELF, SELF)));
        assertEquals("decrypt_failed", e.code());
    }

    private static String wrap(String text, int width, String separator) {
        StringBuilder sb = new StringBuilder(text.length() + text.length() / width * separator.length());
        for (int i = 0; i < text.length(); i += width) {
            if (i > 0) {
                sb.append(separator);
            }
            sb.append(text, i, Math.min(text.length(), i + width));
        }
        return sb.toString();
    }

    @Test
    void inspectRejectsGarbage() {
        TextCryptoService service = new TextCryptoService();
        assertThrows(AppException.class, () -> service.inspect("普通文本"));
        assertThrows(AppException.class, () -> service.inspect("aGVsbG8="));
    }

    @Test
    void utf8BoundaryAccepted() {
        TextCryptoService service = new TextCryptoService();
        String exact = "中".repeat(1024 * 1024 / 3);
        assertTrue(exact.getBytes(StandardCharsets.UTF_8).length <= 1024 * 1024);
        String container = service.encrypt(exact, SELF, SELF);
        assertEquals(exact, service.decrypt(container, lookup(SELF, SELF)));
    }
}
