package top.cdmking.websm2.crypto;

import javax.crypto.Cipher;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * SM2 信封：只包装 16 字节数据密钥 {@code K}，不直接加密长文本/文件（计划 8.1）。
 * <p>
 * 使用 Kona 的 {@code Cipher.getInstance("SM2", "KonaCrypto")}；其输出为 DER 编码的 SM2 密文
 * （C1‖C3‖C2，实测 123 字节），包裹/解包使用同一 Provider 默认格式即可自洽。
 */
public class Sm2Envelope {

    public static final int DATA_KEY_BYTES = 16;
    /** 容器 header 对 wrappedKeyLen 的上限（计划 8.4）。 */
    public static final int MAX_WRAPPED_KEY_BYTES = 256;

    public Sm2Envelope() {
        KonaSupport.ensureProvider();
    }

    public byte[] wrap(PublicKey recipient, byte[] dataKey) {
        if (recipient == null) {
            throw CryptoException.internal("wrap_failed", "加密失败", "缺少接收方公钥，未产生输出。", null);
        }
        if (dataKey == null || dataKey.length != DATA_KEY_BYTES) {
            throw CryptoException.internal("wrap_failed", "加密失败",
                    "数据密钥长度不正确，未产生输出。", null);
        }
        try {
            Cipher cipher = Cipher.getInstance("SM2", KonaSupport.PROVIDER);
            cipher.init(Cipher.ENCRYPT_MODE, recipient);
            byte[] wrapped = cipher.doFinal(dataKey);
            if (wrapped.length < 1 || wrapped.length > MAX_WRAPPED_KEY_BYTES) {
                throw CryptoException.internal("wrap_failed", "加密失败",
                        "SM2 信封长度异常，未产生输出。", null);
            }
            return wrapped;
        } catch (GeneralSecurityException e) {
            throw CryptoException.internal("wrap_failed", "加密失败",
                    "SM2 信封加密失败，未产生输出。", e);
        }
    }

    public byte[] unwrap(PrivateKey recipient, byte[] wrappedKey) {
        if (recipient == null) {
            throw CryptoException.recipientKeyMissing("");
        }
        if (wrappedKey == null || wrappedKey.length < 1) {
            throw CryptoException.decryptFailed();
        }
        try {
            Cipher cipher = Cipher.getInstance("SM2", KonaSupport.PROVIDER);
            cipher.init(Cipher.DECRYPT_MODE, recipient);
            byte[] dataKey = cipher.doFinal(wrappedKey);
            if (dataKey.length != DATA_KEY_BYTES) {
                throw CryptoException.decryptFailed();
            }
            return dataKey;
        } catch (GeneralSecurityException | RuntimeException e) {
            throw CryptoException.decryptFailed();
        }
    }
}
