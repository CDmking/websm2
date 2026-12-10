package top.cdmking.websm2.export;

import top.cdmking.websm2.crypto.CryptoException;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PEM 块解析与生成（计划 7.8 / 8.3 / 10.5）。
 * <p>
 * 解析容错（来自剪贴板/记事本/邮件的情况很常见）：
 * <ul>
 *   <li>接受 CRLF / CR / LF，忽略 UTF-8 BOM 与首尾空白；</li>
 *   <li>忽略 PEM 块之外的说明文字、指纹注释、分隔线；</li>
 *   <li>标签忽略大小写与多余空格；</li>
 *   <li>Base64 正文忽略空白与非 Base64 字符，自动补齐 {@code =}；</li>
 *   <li>缺少 {@code -----END xxx-----} 时，正文一直取到下一个 BEGIN 或文本结尾。</li>
 * </ul>
 * 生成时使用 64 列换行；私钥块标签固定为 {@code PRIVATE KEY}。
 */
public final class PemCodec {

    public static final String LABEL_PUBLIC_KEY = "PUBLIC KEY";
    public static final String LABEL_PRIVATE_KEY = "PRIVATE KEY";
    public static final String LABEL_ENCRYPTED_PRIVATE_KEY = "ENCRYPTED PRIVATE KEY";

    private static final String BEGIN = "-----BEGIN ";
    private static final String END = "-----END ";
    private static final int LINE_LENGTH = 64;
    private static final Pattern BEGIN_PATTERN = Pattern.compile(
            "-----BEGIN\\s+([A-Za-z0-9][A-Za-z0-9 ]*?)-----", Pattern.CASE_INSENSITIVE);

    private PemCodec() {
    }

    /** 一个 PEM 块。 */
    public record Block(String label, byte[] der) {

        public boolean isPrivateKey() {
            String upper = label.toUpperCase(Locale.ROOT);
            return upper.equals(LABEL_PRIVATE_KEY) || upper.equals(LABEL_ENCRYPTED_PRIVATE_KEY)
                    || upper.contains("PRIVATE KEY");
        }

        public boolean isEncryptedPrivateKey() {
            return label.toUpperCase(Locale.ROOT).contains("ENCRYPTED");
        }
    }

    /** 解析文本中的全部 PEM 块；没有块时返回空列表。 */
    public static List<Block> parseAll(String text) {
        if (text == null || text.isBlank()) {
            return List.of();
        }
        String normalized = normalize(text);
        List<Block> blocks = new ArrayList<>();
        Matcher begin = BEGIN_PATTERN.matcher(normalized);
        int searchFrom = 0;
        while (searchFrom < normalized.length() && begin.find(searchFrom)) {
            String label = begin.group(1).strip().toUpperCase(Locale.ROOT);
            if (label.isEmpty() || label.contains("BEGIN") || label.contains("END")) {
                searchFrom = begin.end();
                continue;
            }
            int bodyFrom = begin.end();
            int bodyTo;
            int next;
            Matcher end = END_PATTERN(label).matcher(normalized);
            if (end.find(bodyFrom)) {
                bodyTo = end.start();
                next = end.end();
            } else {
                // 容错：缺少 END 时，正文取到下一个 BEGIN 或文本结尾
                Matcher nextBegin = BEGIN_PATTERN.matcher(normalized);
                if (nextBegin.find(bodyFrom)) {
                    bodyTo = nextBegin.start();
                    next = nextBegin.start();
                } else {
                    bodyTo = normalized.length();
                    next = normalized.length();
                }
            }
            byte[] der = decodeBody(normalized.substring(bodyFrom, bodyTo));
            if (der.length > 0) {
                blocks.add(new Block(label, der));
            }
            searchFrom = Math.max(next, begin.end());
        }
        return List.copyOf(blocks);
    }

    /** 文本中是否出现私钥块（含加密私钥）。 */
    public static boolean containsPrivateKey(String text) {
        for (Block block : parseAll(text)) {
            if (block.isPrivateKey()) {
                return true;
            }
        }
        return text != null && text.toUpperCase(Locale.ROOT).contains("PRIVATE KEY");
    }

    /** 文本中是否出现加密私钥块（v1 不支持 PBES2）。 */
    public static boolean containsEncryptedPrivateKey(String text) {
        if (text == null) {
            return false;
        }
        for (Block block : parseAll(text)) {
            if (block.isEncryptedPrivateKey()) {
                return true;
            }
        }
        return text.toUpperCase(Locale.ROOT).contains("ENCRYPTED PRIVATE KEY");
    }

    /** 取得指定标签的唯一块；不存在返回 {@code null}。标签忽略大小写。 */
    public static Block findBlock(List<Block> blocks, String label) {
        String expected = label.toUpperCase(Locale.ROOT);
        for (Block block : blocks) {
            if (block.label().equals(expected)) {
                return block;
            }
        }
        return null;
    }

    /** 生成 PEM 文本（64 列换行，末尾换行）。 */
    public static String encode(String label, byte[] der) {
        if (label == null || label.isBlank()) {
            throw CryptoException.of("invalid_pem", "PEM 标签为空", "PEM 标签不能为空。");
        }
        if (der == null || der.length == 0) {
            throw CryptoException.of("invalid_pem", "PEM 内容为空", "PEM 内容不能为空。");
        }
        String standard = label.strip().toUpperCase(Locale.ROOT);
        StringBuilder builder = new StringBuilder();
        builder.append(BEGIN).append(standard).append("-----\n");
        String base64 = Base64.getEncoder().encodeToString(der);
        for (int offset = 0; offset < base64.length(); offset += LINE_LENGTH) {
            builder.append(base64, offset, Math.min(base64.length(), offset + LINE_LENGTH)).append('\n');
        }
        builder.append(END).append(standard).append("-----\n");
        return builder.toString();
    }

    /** 公钥 PEM（{@code -----BEGIN PUBLIC KEY-----}）。 */
    public static String publicKeyPem(byte[] canonicalSpki) {
        return encode(LABEL_PUBLIC_KEY, canonicalSpki);
    }

    /** 私钥 PEM（明文 PKCS#8，{@code -----BEGIN PRIVATE KEY-----}）。 */
    public static String privateKeyPem(byte[] pkcs8) {
        return encode(LABEL_PRIVATE_KEY, pkcs8);
    }

    /**
     * 成对 PEM（{@code .smpair}）：一个文件含 SPKI 与 PKCS#8 两个块，
     * 前面用注释行记录别名；PEM 解析器会忽略注释。
     */
    public static String pairPem(String alias, String keyId, byte[] canonicalSpki, byte[] pkcs8) {
        StringBuilder builder = new StringBuilder();
        builder.append("# websm2 密钥对文件（含公钥与明文私钥，请妥善保管）\n");
        if (alias != null && !alias.isBlank()) {
            builder.append("# 别名：").append(alias.strip()).append('\n');
        }
        if (keyId != null && !keyId.isBlank()) {
            builder.append("# 指纹：").append(top.cdmking.websm2.vault.KeyRecord.formatFingerprint(keyId))
                    .append('\n');
        }
        builder.append(publicKeyPem(canonicalSpki));
        builder.append(privateKeyPem(pkcs8));
        return builder.toString();
    }

    // ---- 内部工具 ----

    private static Pattern END_PATTERN(String label) {
        return Pattern.compile("-----END\\s+" + Pattern.quote(label) + "-----",
                Pattern.CASE_INSENSITIVE);
    }

    private static String normalize(String text) {
        String value = text;
        if (value.startsWith("\uFEFF")) {
            value = value.substring(1);
        }
        return value.replace("\r\n", "\n").replace('\r', '\n');
    }

    private static byte[] decodeBody(String body) {
        StringBuilder base64 = new StringBuilder(body.length());
        for (String line : body.split("\n")) {
            String candidate = line.strip();
            if (candidate.isEmpty() || candidate.startsWith("#") || candidate.startsWith(";")) {
                continue;
            }
            if (isBase64Line(candidate)) {
                base64.append(candidate);
            }
        }
        if (base64.isEmpty()) {
            return new byte[0];
        }
        while (base64.length() % 4 != 0) {
            base64.append('=');
        }
        try {
            return Base64.getDecoder().decode(base64.toString());
        } catch (IllegalArgumentException e) {
            throw CryptoException.of("invalid_pem", "PEM 正文不可解析",
                    "PEM 正文不是合法的 Base64 编码，请重新复制完整内容。");
        }
    }

    private static boolean isBase64Line(String line) {
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            boolean valid = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
            if (!valid) {
                return false;
            }
        }
        return true;
    }

    /** 便捷：把文本转换成单个 DER 块（忽略标签以外的说明文字）。 */
    public static byte[] singleDer(String text, String expectedLabel) {
        Block block = findBlock(parseAll(text), expectedLabel);
        if (block == null) {
            throw CryptoException.of("invalid_pem", "缺少 PEM 块",
                    "未找到 " + expectedLabel + " 块，请确认内容完整。");
        }
        return block.der();
    }

    /** 生成不带 Base64 换行的紧凑 PEM（用于 HTTP JSON 传输）。 */
    public static String compact(String label, byte[] der) {
        return "-----BEGIN " + label + "-----"
                + Base64.getEncoder().encodeToString(der)
                + "-----END " + label + "-----";
    }

    /** 把多个 PEM 块拼接为文本（用于诊断/导出结果）。 */
    public static String concatAll(String... texts) {
        StringBuilder builder = new StringBuilder();
        for (String text : texts) {
            if (text != null && !text.isBlank()) {
                if (!builder.isEmpty() && !text.startsWith("\n")) {
                    builder.append('\n');
                }
                builder.append(text);
            }
        }
        return builder.toString();
    }

    /** 统一的内嵌 Base64 解码（测试/工具用）。 */
    static byte[] decodeRaw(String base64) {
        String value = base64.replaceAll("[^A-Za-z0-9+/=]", "");
        while (value.length() % 4 != 0) {
            value = value + "=";
        }
        return Base64.getDecoder().decode(value);
    }

    /** 把 DER 字节编码为 UTF-8 文本（诊断用，不含敏感信息）。 */
    static String derToHex(byte[] der) {
        return top.cdmking.websm2.vault.VaultCrypto.hex(der);
    }
}
