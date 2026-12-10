package top.cdmking.websm2.export;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import top.cdmking.websm2.crypto.CryptoException;
import top.cdmking.websm2.vault.KeyRecord;
import top.cdmking.websm2.vault.VaultCrypto;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * 标准格式导入（计划 7.8 / 10.5 / 13.1）。
 * <p>
 * 支持的输入：
 * <ul>
 *   <li>{@code .pub}：公钥 PEM 或 DER；只校验曲线/公钥点并计算指纹，<b>不做自签</b>（没有私钥）；</li>
 *   <li>{@code .smpair}：一个 PEM 文件含 SPKI + PKCS#8；校验公私钥点匹配，并用
 *       {@code SM3withSM2} 自签自验；不匹配或自检失败直接拒绝；</li>
 *   <li>粘贴的公钥 PEM：只允许公钥块，出现私钥/加密私钥块立即拒绝。</li>
 * </ul>
 * 裸 PKCS#8 被拒绝：Kona 1.0.25 生成的 PKCS#8 不含公钥点，单独导入无法还原公钥。
 * 本类只解析与校验，不写密钥库；写库由 {@code vault.VaultService#importPublic/importPair} 完成。
 */
@Service
public class KeyImportService {

    private static final Logger log = LoggerFactory.getLogger(KeyImportService.class);

    /** 粘贴公钥文本上限：64 KiB（计划 10.5）。 */
    public static final int MAX_PASTED_BYTES = 64 * 1024;

    /** 密钥文件读取上限：1 MiB（远大于 91B/67B 的实际内容）。 */
    public static final int MAX_FILE_BYTES = 1024 * 1024;

    private static final int SELF_TEST_MESSAGE_BYTES = 32;

    /** 公钥导入结果：规范化 SPKI + keyId + 分组指纹（大写、空格分隔）。 */
    public record PublicKeyImport(byte[] canonicalSpki, String keyId, String fingerprint) {
    }

    /** 成对导入结果：规范化 SPKI + 规范 PKCS#8（67B）+ keyId + 分组指纹。 */
    public record PairImport(byte[] canonicalSpki, byte[] pkcs8, String keyId, String fingerprint) {
    }

    /** 解析粘贴的公钥 PEM。 */
    public PublicKeyImport parsePublicPem(String pem) {
        if (pem == null || pem.isBlank()) {
            throw CryptoException.of("invalid_pem", "公钥内容为空", "请输入或选择包含公钥的 PEM 文本。");
        }
        if (pem.getBytes(StandardCharsets.UTF_8).length > MAX_PASTED_BYTES) {
            throw CryptoException.of("key_file_too_large", "公钥内容过大",
                    "粘贴的公钥最多 64 KiB，请改用文件导入。");
        }
        if (PemCodec.containsEncryptedPrivateKey(pem)) {
            throw CryptoException.of("unsupported_encrypted_private_key", "不支持加密私钥",
                    "v1 不支持加密 PKCS#8（PBES2），请使用未加密的 .smpair 文件。");
        }
        List<PemCodec.Block> blocks = PemCodec.parseAll(pem);
        if (blocks.isEmpty()) {
            throw CryptoException.of("invalid_pem", "没有找到 PEM 块",
                    "内容中没有 -----BEGIN ...----- 块，请重新复制完整公钥。");
        }
        for (PemCodec.Block block : blocks) {
            if (block.isPrivateKey()) {
                throw CryptoException.of("private_key_not_supported", "不接受私钥文本",
                        "粘贴框只接受公钥 PEM；导入私钥请使用 .smpair 文件。");
            }
        }
        PemCodec.Block publicBlock = PemCodec.findBlock(blocks, PemCodec.LABEL_PUBLIC_KEY);
        if (publicBlock == null) {
            throw CryptoException.of("invalid_pem", "缺少公钥块",
                    "未找到 -----BEGIN PUBLIC KEY----- 块，请确认这是一段公钥 PEM。");
        }
        return toPublicImport(publicBlock.der());
    }

    /** 解析公钥 DER（X.509 SPKI）。 */
    public PublicKeyImport parsePublicDer(byte[] der) {
        if (der == null || der.length == 0) {
            throw CryptoException.of("invalid_public_key", "公钥内容为空", "公钥 DER 不能为空。");
        }
        return toPublicImport(der);
    }

    /** 读取 {@code .pub} 文件（自动识别 PEM 或 DER）。 */
    public PublicKeyImport readPublicFile(Path file) {
        byte[] bytes = readFile(file);
        String text = new String(bytes, StandardCharsets.UTF_8);
        if (text.contains("-----BEGIN")) {
            if (text.getBytes(StandardCharsets.UTF_8).length > MAX_PASTED_BYTES) {
                throw CryptoException.of("key_file_too_large", "公钥内容过大",
                        "公钥 PEM 文件最多 64 KiB。");
            }
            return parsePublicPem(text);
        }
        return parsePublicDer(bytes);
    }

    /** 读取并解析 {@code .smpair} 文件。 */
    public PairImport readPairFile(Path file) {
        byte[] bytes = readFile(file);
        String text = new String(bytes, StandardCharsets.UTF_8);
        if (!text.contains("-----BEGIN")) {
            throw CryptoException.of("invalid_pem", "不是 PEM 密钥对文件",
                    ".smpair 必须是包含公钥与私钥两个 PEM 块的文本文件。");
        }
        return parsePairPem(text);
    }

    /** 解析 {@code .smpair}：SPKI + PKCS#8 两个块，校验匹配与自签自验。 */
    public PairImport parsePairPem(String text) {
        if (text == null || text.isBlank()) {
            throw CryptoException.of("invalid_pem", "密钥对内容为空", "请选择包含公钥与私钥的 .smpair 文件。");
        }
        if (PemCodec.containsEncryptedPrivateKey(text)) {
            throw CryptoException.of("unsupported_encrypted_private_key", "不支持加密私钥",
                    "v1 不支持加密 PKCS#8（PBES2），请使用未加密的 .smpair 文件。");
        }
        List<PemCodec.Block> blocks = PemCodec.parseAll(text);
        PemCodec.Block publicBlock = PemCodec.findBlock(blocks, PemCodec.LABEL_PUBLIC_KEY);
        PemCodec.Block privateBlock = PemCodec.findBlock(blocks, PemCodec.LABEL_PRIVATE_KEY);
        if (privateBlock == null && publicBlock != null) {
            throw CryptoException.of("invalid_pair_file", "缺少私钥块",
                    "该文件只有公钥；导入公钥请选择「导入联系人公钥」。");
        }
        if (privateBlock != null && publicBlock == null) {
            throw CryptoException.of("private_key_requires_public_key", "单独 PKCS#8 无法导入",
                    "PKCS#8 私钥不含公钥点，必须同时提供 .pub 或使用包含两个块的 .smpair 文件。");
        }
        if (privateBlock == null) {
            throw CryptoException.of("invalid_pem", "没有找到密钥块",
                    "文件中没有可识别的公钥/私钥 PEM 块。");
        }
        long publicCount = blocks.stream().filter(b -> b.label().equals(PemCodec.LABEL_PUBLIC_KEY)).count();
        long privateCount = blocks.stream().filter(b -> b.label().equals(PemCodec.LABEL_PRIVATE_KEY)).count();
        if (publicCount > 1 || privateCount > 1) {
            throw CryptoException.of("invalid_pair_file", "密钥对文件包含多个块",
                    "一个 .smpair 文件只能包含一个公钥块与一个私钥块。");
        }

        SpkiCodec.ParsedPublicKey parsed = SpkiCodec.parse(publicBlock.der());
        byte[] canonicalPkcs8 = SpkiCodec.canonicalPkcs8(privateBlock.der());
        byte[] derivedSpki = SpkiCodec.spkiFromPkcs8(canonicalPkcs8);
        if (!parsed.samePoint(SpkiCodec.parse(derivedSpki))) {
            throw CryptoException.of("key_pair_mismatch", "公私钥不匹配",
                    "私钥推导出的公钥与该文件中的公钥不一致，已拒绝导入。");
        }
        requireSelfTest(parsed.canonicalSpki(), canonicalPkcs8);
        String keyId = parsed.keyId();
        log.info("已解析密钥对文件：keyId={}", KeyRecord.shortFingerprint(keyId));
        return new PairImport(parsed.canonicalSpki(), canonicalPkcs8, keyId,
                KeyRecord.formatFingerprint(keyId));
    }

    /** 公钥 PEM 文本（供容器预览等场景使用）。 */
    public String publicKeyPem(byte[] canonicalSpki) {
        return PemCodec.publicKeyPem(SpkiCodec.canonicalSpki(canonicalSpki));
    }

    // ---- 内部 ----

    private static PublicKeyImport toPublicImport(byte[] der) {
        SpkiCodec.ParsedPublicKey parsed = SpkiCodec.parse(der);
        return new PublicKeyImport(parsed.canonicalSpki(), parsed.keyId(),
                KeyRecord.formatFingerprint(parsed.keyId()));
    }

    /** SM3withSM2 自签自验：确保私钥可用于签名且与公钥成对。 */
    private static void requireSelfTest(byte[] canonicalSpki, byte[] canonicalPkcs8) {
        VaultCrypto.ensureProvider();
        try {
            KeyFactory factory = KeyFactory.getInstance("EC", VaultCrypto.PROVIDER);
            PublicKey publicKey = factory.generatePublic(new X509EncodedKeySpec(canonicalSpki));
            PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(canonicalPkcs8));
            byte[] message = VaultCrypto.randomBytes(SELF_TEST_MESSAGE_BYTES);
            Signature signer = Signature.getInstance("SM3withSM2", VaultCrypto.PROVIDER);
            signer.initSign(privateKey);
            signer.update(message);
            byte[] signature = signer.sign();
            Signature verifier = Signature.getInstance("SM3withSM2", VaultCrypto.PROVIDER);
            verifier.initVerify(publicKey);
            verifier.update(message);
            if (!verifier.verify(signature)) {
                throw selfTestFailure();
            }
        } catch (GeneralSecurityException e) {
            throw selfTestFailure();
        }
    }

    private static CryptoException selfTestFailure() {
        return CryptoException.of("key_pair_self_test_failed", "密钥对自检失败",
                "该文件的私钥无法通过 SM3withSM2 自签自验，可能已损坏或被改动。");
    }

    private static byte[] readFile(Path file) {
        if (file == null) {
            throw CryptoException.of("invalid_key_file", "未选择密钥文件", "请先选择密钥文件。");
        }
        try {
            if (!Files.isRegularFile(file)) {
                throw CryptoException.of("invalid_key_file", "密钥文件不存在", "所选文件不存在或不可读。");
            }
            if (Files.size(file) > MAX_FILE_BYTES) {
                throw CryptoException.of("key_file_too_large", "密钥文件过大",
                        "密钥文件不能超过 1 MiB。");
            }
            byte[] bytes = Files.readAllBytes(file);
            if (bytes.length == 0) {
                throw CryptoException.of("invalid_key_file", "密钥文件为空", "所选文件内容为空。");
            }
            return bytes;
        } catch (IOException e) {
            throw CryptoException.internal("key_file_read_failed", "无法读取密钥文件",
                    "读取密钥文件失败，请检查文件权限。", e);
        }
    }

    /** 供 W3 复算指纹使用：keyId → 分组大写指纹。 */
    public static String fingerprintOf(String keyId) {
        return KeyRecord.formatFingerprint(keyId == null ? "" : keyId.toLowerCase(Locale.ROOT));
    }

    /** 校验用户确认的指纹是否与 keyId 一致（忽略大小写与空白）。 */
    public static boolean fingerprintMatches(String keyId, String confirmedFingerprint) {
        if (keyId == null || confirmedFingerprint == null) {
            return false;
        }
        String expected = KeyRecord.formatFingerprint(keyId);
        String actual = confirmedFingerprint.strip().toUpperCase(Locale.ROOT);
        String expectedUpper = expected.toUpperCase(Locale.ROOT);
        return expectedUpper.equals(actual)
                || expectedUpper.replace(" ", "").equals(actual.replace(" ", ""));
    }

    /** 仅在测试/诊断中使用的十六进制展示；不包含私钥内容时也避免误用。 */
    static String hexOfKeyId(byte[] spki) {
        return VaultCrypto.hex(VaultCrypto.sm3(SpkiCodec.canonicalSpki(spki)));
    }

    static boolean sameBytes(byte[] a, byte[] b) {
        return Arrays.equals(a, b);
    }
}
