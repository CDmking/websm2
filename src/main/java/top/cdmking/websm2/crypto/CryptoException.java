package top.cdmking.websm2.crypto;

import top.cdmking.websm2.error.AppException;

import java.util.HexFormat;
import java.util.function.Consumer;

/**
 * 密码学操作失败。默认映射为 422（格式/校验错误）；内部错误映射 500。
 * <p>
 * 注意：真正的验签/解密失败必须合并为统一文案，避免给攻击者 oracle（计划 10.1）。
 */
public class CryptoException extends AppException {

    /** 统一的“验签/解密失败”文案：不区分具体原因，避免给攻击者 oracle。 */
    public static final String DECRYPT_FAILED_MESSAGE = "无法解密：文件可能被修改，或不是本工具生成。未产生输出。";

    private CryptoException(AppException.Builder builder) {
        super(builder);
    }

    public static CryptoException of(String code, String title, String message) {
        return new CryptoException(AppException.builder(422, code, title, message));
    }

    public static CryptoException at(int status, String code, String title, String message) {
        return new CryptoException(AppException.builder(status, code, title, message));
    }

    public static CryptoException internal(String code, String title, String message, Throwable t) {
        return new CryptoException(AppException.builder(500, code, title, message).throwable(t));
    }

    /** 允许调用方补充 reason/next/detail/data 的构造器（在异常创建之前完成配置）。 */
    public static CryptoException configured(int status, String code, String title, String message,
                                            Consumer<AppException.Builder> config) {
        AppException.Builder builder = AppException.builder(status, code, title, message);
        if (config != null) {
            config.accept(builder);
        }
        return new CryptoException(builder);
    }

    /** 真正的验签/解密失败：统一文案，技术细节只放在 detail。 */
    public static CryptoException decryptFailed() {
        return configured(422, "decrypt_failed", "无法解密", DECRYPT_FAILED_MESSAGE, b -> b
                .reason("签名验证或数据解密未通过")
                .detail("verify/decrypt failed")
                .next("确认文件未被其他程序修改")
                .next("让发送方重新发送"));
    }

    public static CryptoException invalidKey(Throwable cause) {
        return configured(422, "invalid_key", "密钥格式不正确",
                "无法读取这段密钥：它不是本工具支持的标准 SM2 密钥。",
                b -> b.reason("密钥编码无法解析或不是 curveSM2")
                        .detail("invalid SM2 key encoding")
                        .next("重新导出或重新选择密钥文件")
                        .throwable(cause));
    }

    /** 接收方私钥在本机不存在时的公开预检错误（可安全分类，不构成 oracle）。 */
    public static CryptoException recipientKeyMissing(String recipientKeyId) {
        return configured(422, "recipient_key_missing", "本机没有能解密它的私钥",
                "这份文件不是发给你的密钥，或本机缺少对应私钥。",
                b -> b.reason("容器收件人 keyId 未命中本机 KEYPAIR")
                        .detail("recipientKeyId=" + recipientKeyId)
                        .next("让发送方用你的公钥重新加密")
                        .next("导入对应私钥后重试")
                        .data("recipientKeyId", recipientKeyId));
    }

    /**
     * 签名者不在本地信任列表：403，附公开元数据（keyId/指纹/PEM），供前端导入并信任后续跑。
     * 这是公开元数据，不构成 oracle。
     */
    public static AppException signerUntrusted(String signerKeyId, byte[] canonicalSignerPubSpki) {
        String fingerprint = groupedFingerprint(signerKeyId);
        String pem = publicPem(canonicalSignerPubSpki);
        return AppException.builder(403, "signer_untrusted", "签名者尚未信任",
                        "这个密文由未信任的密钥签名，本机尚未信任它。")
                .reason("容器签名者不在本地信任列表")
                .detail("signerKeyId=" + signerKeyId)
                .next("核对指纹")
                .next("导入并信任签名者")
                .next("重试解密")
                .data("signerKeyId", signerKeyId)
                .data("fingerprint", fingerprint)
                .data("signerPubPem", pem)
                .data("canImportFromContainer", true)
                .build();
    }

    /** 64 位十六进制指纹按 4 位分组、大写，便于人工核对。 */
    public static String groupedFingerprint(String hexKeyId) {
        if (hexKeyId == null || hexKeyId.isBlank()) {
            return "";
        }
        String upper = hexKeyId.toUpperCase(java.util.Locale.ROOT);
        StringBuilder sb = new StringBuilder(upper.length() + upper.length() / 4);
        for (int i = 0; i < upper.length(); i += 4) {
            if (i > 0) {
                sb.append(' ');
            }
            sb.append(upper, i, Math.min(upper.length(), i + 4));
        }
        return sb.toString();
    }

    /** 规范化 SPKI 的 PEM；输入必须是 91 字节 curveSM2 SPKI。 */
    public static String publicPem(byte[] spki) {
        String base64 = java.util.Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(spki);
        return "-----BEGIN PUBLIC KEY-----\n" + base64 + "\n-----END PUBLIC KEY-----";
    }

    /** 调试/技术详情用，不带前导 0x。 */
    static String hex(byte[] bytes) {
        return HexFormat.of().formatHex(bytes);
    }
}
