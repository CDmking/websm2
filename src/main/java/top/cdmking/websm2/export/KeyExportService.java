package top.cdmking.websm2.export;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import top.cdmking.websm2.crypto.CryptoException;
import top.cdmking.websm2.vault.KeyRecord;
import top.cdmking.websm2.vault.VaultStore;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Locale;
import java.util.UUID;

/**
 * 标准格式导出（计划 7.8 / 10.5）。
 * <p>
 * 支持格式：
 * <ul>
 *   <li>{@code pub-pem}：X.509 SPKI PEM（{@code -----BEGIN PUBLIC KEY-----}），可公开分享；</li>
 *   <li>{@code pub-der}：X.509 SPKI DER；</li>
 *   <li>{@code p8-pem}：明文 PKCS#8 PEM（敏感，调用方必须先完成二次确认）；</li>
 *   <li>{@code pair-pem}：{@code .smpair}，一个文件含 SPKI + PKCS#8 两个块（同样敏感）。</li>
 * </ul>
 * 导出只读取密钥库快照，不回写库；写入目标路径时用「临时文件 + fsync + 原子替换」，
 * 并尝试收紧 ACL（{@link VaultStore#applyAcl(Path)}，由 W3 落地）。
 */
@Service
public class KeyExportService {

    private static final Logger log = LoggerFactory.getLogger(KeyExportService.class);

    public static final String FORMAT_PUB_PEM = "pub-pem";
    public static final String FORMAT_PUB_DER = "pub-der";
    public static final String FORMAT_PKCS8_PEM = "p8-pem";
    public static final String FORMAT_PAIR_PEM = "pair-pem";

    private static final int MAX_ALIAS_FILE_CHARS = 32;

    /** 导出结果元数据（前端只拿这些，不含绝对路径）。 */
    public record ExportResult(String format, String fileName, String keyId) {
    }

    /** 规范化格式名；未知格式抛 422。 */
    public String normalizeFormat(String format) {
        if (format == null || format.isBlank()) {
            throw CryptoException.of("unsupported_export_format", "导出格式为空", "请选择导出格式。");
        }
        String value = format.strip().toLowerCase(Locale.ROOT);
        switch (value) {
            case "pub-pem", "spki-pem", "public-pem" -> {
                return FORMAT_PUB_PEM;
            }
            case "pub-der", "spki-der", "public-der" -> {
                return FORMAT_PUB_DER;
            }
            case "p8-pem", "pkcs8-pem", "private-pem" -> {
                return FORMAT_PKCS8_PEM;
            }
            case "pair-pem", "smpair", "pair" -> {
                return FORMAT_PAIR_PEM;
            }
            default -> throw CryptoException.of("unsupported_export_format", "不支持的导出格式",
                    "导出格式只能是公钥 PEM/DER、PKCS#8 PEM 或 .smpair。");
        }
    }

    /** 该格式是否包含明文私钥（前端必须先二次确认）。 */
    public boolean isPrivateFormat(String format) {
        String normalized = normalizeFormat(format);
        return normalized.equals(FORMAT_PKCS8_PEM) || normalized.equals(FORMAT_PAIR_PEM);
    }

    /** 建议文件名（保存框预填；不含路径分隔符）。 */
    public String suggestedFileName(KeyRecord record, String format) {
        if (record == null) {
            throw CryptoException.of("invalid_record", "缺少密钥记录", "导出前请先选择一条密钥记录。");
        }
        String normalized = normalizeFormat(format);
        String base = safeFileNameBase(record.alias(), record.keyId());
        return switch (normalized) {
            case FORMAT_PUB_PEM -> base + ".pub";
            case FORMAT_PUB_DER -> base + "-公钥.der";
            case FORMAT_PKCS8_PEM -> base + ".key";
            case FORMAT_PAIR_PEM -> base + ".smpair";
            default -> throw CryptoException.of("unsupported_export_format", "不支持的导出格式",
                    "导出格式不受支持。");
        };
    }

    /**
     * 生成导出内容。
     *
     * @param pkcs8 明文 PKCS#8（仅私钥相关格式需要）；调用方负责随后清零
     */
    public byte[] encode(String format, KeyRecord record, byte[] pkcs8) {
        if (record == null) {
            throw CryptoException.of("invalid_record", "缺少密钥记录", "导出前请先选择一条密钥记录。");
        }
        SpkiCodec.ParsedPublicKey parsed = SpkiCodec.parse(record.spki());
        String normalized = normalizeFormat(format);
        return switch (normalized) {
            case FORMAT_PUB_PEM -> PemCodec.publicKeyPem(parsed.canonicalSpki())
                    .getBytes(StandardCharsets.UTF_8);
            case FORMAT_PUB_DER -> parsed.canonicalSpki();
            case FORMAT_PKCS8_PEM -> PemCodec.privateKeyPem(requireMatchingPkcs8(record, parsed, pkcs8))
                    .getBytes(StandardCharsets.UTF_8);
            case FORMAT_PAIR_PEM -> PemCodec.pairPem(record.alias(), record.keyId(),
                    parsed.canonicalSpki(), requireMatchingPkcs8(record, parsed, pkcs8))
                    .getBytes(StandardCharsets.UTF_8);
            default -> throw CryptoException.of("unsupported_export_format", "不支持的导出格式",
                    "导出格式不受支持。");
        };
    }

    /** 导出并原子写入目标路径（覆盖由保存框确认）。 */
    public ExportResult export(String format, KeyRecord record, byte[] pkcs8, Path target) {
        String normalized = normalizeFormat(format);
        byte[] payload = encode(normalized, record, pkcs8);
        write(target, payload);
        String fileName = target.getFileName() == null ? "" : target.getFileName().toString();
        log.info("已导出密钥：format={}，fileName={}", normalized, fileName);
        return new ExportResult(normalized, fileName, record.keyId());
    }

    /** 原子写入任意导出内容；目标父目录必须存在。 */
    public void write(Path target, byte[] payload) {
        if (target == null) {
            throw CryptoException.of("invalid_export_path", "导出路径为空", "请选择导出文件的保存位置。");
        }
        if (payload == null || payload.length == 0) {
            throw CryptoException.of("invalid_export_payload", "导出内容为空", "导出内容为空，请重试。");
        }
        Path absolute = target.toAbsolutePath().normalize();
        Path parent = absolute.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            throw CryptoException.of("invalid_export_path", "导出目录不存在",
                    "所选保存目录不存在或不可用，请重新选择。");
        }
        if (Files.isDirectory(absolute)) {
            throw CryptoException.of("invalid_export_path", "导出目标是目录",
                    "所选路径是目录，请选择文件名。");
        }
        Path temporary = parent.resolve(absolute.getFileName() + ".tmp-" + UUID.randomUUID());
        try {
            Files.write(temporary, payload, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            VaultStore.applyAcl(temporary);
            moveAtomic(temporary, absolute);
            VaultStore.applyAcl(absolute);
        } catch (IOException e) {
            throw CryptoException.internal("export_write_failed", "无法写入导出文件",
                    "写入导出文件失败，请检查目录权限与磁盘空间。", e);
        } finally {
            try {
                Files.deleteIfExists(temporary);
            } catch (IOException ignored) {
                // 临时文件清理失败不影响导出结果。
            }
        }
    }

    private static byte[] requireMatchingPkcs8(KeyRecord record, SpkiCodec.ParsedPublicKey parsed,
                                               byte[] pkcs8) {
        if (!record.hasPrivateKey()) {
            throw CryptoException.of("private_key_missing", "该记录没有私钥",
                    "只有密钥对记录才能导出 PKCS#8 或 .smpair。");
        }
        if (pkcs8 == null || pkcs8.length == 0) {
            throw CryptoException.of("private_key_missing", "该记录没有私钥",
                    "只有密钥对记录才能导出 PKCS#8 或 .smpair。");
        }
        byte[] canonicalPkcs8 = SpkiCodec.canonicalPkcs8(pkcs8);
        byte[] derivedSpki = SpkiCodec.spkiFromPkcs8(canonicalPkcs8);
        if (!Arrays.equals(parsed.canonicalSpki(), derivedSpki)) {
            throw CryptoException.of("key_pair_mismatch", "私钥与公钥不匹配",
                    "所选记录的私钥无法对应其公钥，已停止导出。");
        }
        return canonicalPkcs8;
    }

    private static String safeFileNameBase(String alias, String keyId) {
        String value = alias == null ? "" : alias.strip();
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < value.length() && builder.length() < MAX_ALIAS_FILE_CHARS; i++) {
            char c = value.charAt(i);
            boolean illegal = c == '\\' || c == '/' || c == ':' || c == '*' || c == '?'
                    || c == '"' || c == '<' || c == '>' || c == '|' || c < 0x20 || c == 0x7F;
            builder.append(illegal ? '_' : c);
        }
        String base = builder.toString().strip();
        if (base.isEmpty() || base.equals(".") || base.equals("..")) {
            base = "密钥-" + KeyRecord.shortFingerprint(keyId);
        }
        return base;
    }

    private static void moveAtomic(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
