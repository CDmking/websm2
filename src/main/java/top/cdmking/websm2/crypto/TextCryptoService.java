package top.cdmking.websm2.crypto;

import top.cdmking.websm2.format.ContainerException;
import top.cdmking.websm2.format.ContainerFooter;
import top.cdmking.websm2.format.ContainerHeader;
import top.cdmking.websm2.format.ContainerInspector;
import top.cdmking.websm2.format.ContainerLimits;
import top.cdmking.websm2.format.ContainerPreview;
import top.cdmking.websm2.format.ContainerReader;
import top.cdmking.websm2.format.ContainerWriter;
import top.cdmking.websm2.format.SignatureInput;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * 文本加解密：与文件使用同一 WSM2 容器，单分块、Base64 展示（计划 8.3 / 10.7）。
 * <p>
 * 解密顺序固定：header 收件人 → footer 签名者（必须 OWN/TRUSTED）→ 验签通过 → 解包 → 解密。
 */
public class TextCryptoService {

    private final Sm2KeyService keys = new Sm2KeyService();
    private final Sm2SignatureService signatures = new Sm2SignatureService();
    private final Sm4GcmService sm4 = new Sm4GcmService();
    private final Sm2Envelope envelope = new Sm2Envelope();
    private final SecureRandom random = new SecureRandom();

    /** 加密文本：单分块容器 + Base64。 */
    public String encrypt(String plaintext, KeyMaterial recipient, KeyMaterial signer) {
        if (plaintext == null) {
            throw ContainerException.fieldInvalid("text");
        }
        if (recipient == null || recipient.publicKey() == null) {
            throw CryptoException.of("recipient_key_missing", "缺少接收方公钥",
                    "请先选择接收方公钥后再加密。");
        }
        if (signer == null || !signer.hasPrivateKey()) {
            throw CryptoException.of("signer_key_missing", "缺少签名私钥",
                    "请先选择可用于签名的私钥后再加密。");
        }
        byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);
        if (plainBytes.length > ContainerLimits.MAX_TEXT_BYTES) {
            throw CryptoException.of("text_too_large", "文本过长",
                    "文本最长 1 MB（按 UTF-8 字节计算），请缩短后重试。");
        }
        String recipientKeyId = keyId(recipient.publicKey());
        byte[] dataKey = sm4.randomKey();
        byte[] wrappedKey = envelope.wrap(recipient.publicKey(), dataKey);
        byte[] ivBase = new byte[8];
        random.nextBytes(ivBase);
        ContainerHeader header = ContainerHeader.create(recipientKeyId, wrappedKey, ivBase,
                ContainerLimits.DEFAULT_CHUNK, plainBytes.length);

        byte[] signerPub = keys.toSpki(signer.publicKey());
        String signerKeyId = keys.keyId(signerPub);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        Signature signerAlgorithm = signatures.newSigner(signer.privateKey());
        try (ContainerWriter writer = ContainerWriter.open(output, header, dataKey, sm4,
                signerAlgorithm, signerPub)) {
            writer.writeChunk(plainBytes);
            byte[] signature = writer.signature();
            ContainerFooter footer = ContainerFooter.create(signerKeyId, signerPub, signature);
            writer.finish(footer);
        }
        byte[] container = output.toByteArray();

        // 自检：刚生成的容器必须能用签名者公钥验签通过；失败不返回任何密文。
        Parsed parsed = parse(container);
        if (!verifySignature(parsed, signer.publicKey())) {
            throw CryptoException.internal("sign_self_test_failed", "加密自检失败",
                    "生成的密文未能通过签名自检，未返回结果。", null);
        }
        return Base64.getEncoder().encodeToString(container);
    }

    /** 预检：只解析 header/footer，不验签、不解密。 */
    public ContainerPreview inspect(String text) {
        byte[] container = decodeText(text);
        try {
            return new ContainerInspector().inspect(container);
        } catch (ContainerException e) {
            throw translateParseError(e);
        }
    }

    /**
     * 验签通过后才解密。签名者未信任抛 403，并带 signerKeyId/指纹/PEM 供导入；
     * 接收方私钥缺失抛 422 recipient_key_missing。
     */
    public String decrypt(String text, KeyLookup lookup) {
        if (lookup == null) {
            throw CryptoException.internal("decrypt_failed", "无法解密", "缺少密钥查询服务，未产生输出。", null);
        }
        byte[] container = decodeText(text);
        Parsed parsed;
        try {
            parsed = parse(container);
        } catch (ContainerException e) {
            throw translateParseError(e);
        }
        ContainerHeader header = parsed.header();

        // 1) 收件人私钥
        KeyMaterial recipient = lookup.byKeyId(header.recipientKeyId());
        if (recipient == null || !recipient.hasPrivateKey()
                || recipient.keyId() == null
                || !recipient.keyId().equalsIgnoreCase(header.recipientKeyId())) {
            throw CryptoException.recipientKeyMissing(header.recipientKeyId());
        }

        // 2) 解析 footer 签名者公钥、规范化并复算 keyId
        ContainerFooter footer = parsed.footer();
        byte[] canonicalSignerPub;
        try {
            canonicalSignerPub = keys.canonicalSpki(footer.signerPubSpki());
        } catch (CryptoException e) {
            throw CryptoException.decryptFailed();
        }
        String computedSignerKeyId = keys.keyId(canonicalSignerPub);
        if (!computedSignerKeyId.equalsIgnoreCase(footer.signerKeyId())) {
            // footer 的 signerKeyId 与实际公钥不一致，属于被修改/伪造。
            throw CryptoException.decryptFailed();
        }
        PublicKey signerPublic = keys.parseSpki(canonicalSignerPub);

        // 3) 必须是已信任签名者（OWN/TRUSTED），且公钥点与 footer 一致
        KeyMaterial trusted = lookup.trustedForVerify(computedSignerKeyId);
        if (trusted == null || trusted.publicKey() == null
                || !keys.samePoint(trusted.publicKey(), signerPublic)) {
            throw CryptoException.signerUntrusted(computedSignerKeyId, canonicalSignerPub);
        }

        // 4) 验签通过之后才解密
        if (!verifySignature(parsed, trusted.publicKey())) {
            throw CryptoException.decryptFailed();
        }

        byte[] dataKey;
        try {
            dataKey = envelope.unwrap(recipient.privateKey(), header.wrappedKey());
        } catch (CryptoException e) {
            throw CryptoException.decryptFailed();
        }
        ByteArrayOutputStream plaintext = new ByteArrayOutputStream((int) Math.min(header.plainSize(), 1 << 20));
        for (int i = 0; i < parsed.chunks().size(); i++) {
            byte[] chunk = parsed.chunks().get(i);
            byte[] nonce = nonce(header, i);
            byte[] aad = SignatureInput.aad(header.rawBytes(), i, header.chunkCount());
            byte[] plain = sm4.decrypt(dataKey, nonce, aad, chunk);
            plaintext.write(plain, 0, plain.length);
        }
        if (plaintext.size() != header.plainSize()) {
            throw CryptoException.decryptFailed();
        }
        return decodeUtf8Strict(plaintext.toByteArray());
    }

    // ---------------------------------------------------------------- 内部

    private Parsed parse(byte[] container) {
        try (ContainerReader reader = ContainerReader.open(new ByteArrayInputStream(container))) {
            ContainerHeader header = reader.header();
            List<byte[]> chunks = new ArrayList<>();
            byte[] chunk;
            while ((chunk = reader.nextChunkCipher()) != null) {
                chunks.add(chunk);
            }
            ContainerFooter footer = reader.footer();
            return new Parsed(header, chunks, footer);
        }
    }

    /** 按规范顺序拼接签名输入并验证；签名输入包含 footer 中的原始 signerPub 编码。 */
    private boolean verifySignature(Parsed parsed, PublicKey signerPublic) {
        try {
            ByteArrayOutputStream input = new ByteArrayOutputStream();
            input.write(parsed.header().rawBytes());
            for (byte[] chunk : parsed.chunks()) {
                input.write(ByteBuffer.allocate(4).putInt(chunk.length).array());
                input.write(chunk);
            }
            byte[] signerPub = parsed.footer().signerPubSpki();
            input.write(ByteBuffer.allocate(2).putShort((short) signerPub.length).array());
            input.write(signerPub);
            Signature verifier = signatures.newVerifier(signerPublic);
            verifier.update(input.toByteArray());
            return verifier.verify(parsed.footer().signature());
        } catch (java.security.SignatureException | java.io.IOException e) {
            return false;
        } catch (CryptoException e) {
            return false;
        }
    }

    private byte[] decodeText(String text) {
        if (text == null) {
            throw ContainerException.notContainer();
        }
        String normalized = text.replace("\uFEFF", "").strip();
        StringBuilder base64 = new StringBuilder(normalized.length());
        for (String line : normalized.split("\\R")) {
            String trimmed = line.strip();
            if (trimmed.isEmpty() || trimmed.startsWith("-----")) {
                continue;
            }
            for (int i = 0; i < trimmed.length(); i++) {
                char c = trimmed.charAt(i);
                if (!Character.isWhitespace(c)) {
                    base64.append(c);
                }
            }
        }
        if (base64.isEmpty()) {
            throw ContainerException.notContainer();
        }
        try {
            return Base64.getDecoder().decode(base64.toString());
        } catch (IllegalArgumentException e) {
            throw ContainerException.notContainer();
        }
    }

    private static String decodeUtf8Strict(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw CryptoException.of("decrypt_failed", "无法显示解密结果",
                    "解密成功，但内容不是有效的 UTF-8 文本，无法显示。");
        }
    }

    private static byte[] nonce(ContainerHeader header, int chunkIndex) {
        return ByteBuffer.allocate(12)
                .put(header.ivBase())
                .putInt(chunkIndex)
                .array();
    }

    private String keyId(PublicKey publicKey) {
        String id = keys.keyId(publicKey);
        if (id == null || id.length() != 64) {
            throw CryptoException.invalidKey(null);
        }
        return id;
    }

    /** 文本输入解析失败统一为 not_container，避免把无关文本当密文继续处理。 */
    private static RuntimeException translateParseError(ContainerException e) {
        if ("container_newer_version".equals(e.code()) || "container_unsigned".equals(e.code())) {
            return e;
        }
        return ContainerException.notContainer();
    }

    private record Parsed(ContainerHeader header, List<byte[]> chunks, ContainerFooter footer) {
    }
}
