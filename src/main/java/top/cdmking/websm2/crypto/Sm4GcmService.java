package top.cdmking.websm2.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/**
 * SM4-GCM 分块（12B IV、16B tag）。JCA 查找显式 {@code "SM4/GCM/NoPadding"} + {@code "KonaCrypto"}。
 */
public class Sm4GcmService {

    public static final int IV_BYTES = 12;
    public static final int TAG_BYTES = 16;
    public static final int KEY_BYTES = 16;

    private static final int TAG_BITS = TAG_BYTES * 8;

    private final SecureRandom random = new SecureRandom();

    public Sm4GcmService() {
        KonaSupport.ensureProvider();
    }

    public byte[] randomIv() {
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        return iv;
    }

    public byte[] randomKey() {
        byte[] key = new byte[KEY_BYTES];
        random.nextBytes(key);
        return key;
    }

    /** @return 密文 ‖ 16B tag */
    public byte[] encrypt(byte[] key, byte[] iv, byte[] aad, byte[] plaintext) {
        if (plaintext == null) {
            throw CryptoException.internal("encrypt_failed", "加密失败", "待加密内容为空，未产生输出。", null);
        }
        try {
            Cipher cipher = encryptCipher(key, iv, aad);
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw CryptoException.internal("encrypt_failed", "加密失败",
                    "加密过程中出现内部错误，未产生输出。", e);
        }
    }

    /** @param cipherAndTag 密文 ‖ 16B tag */
    public byte[] decrypt(byte[] key, byte[] iv, byte[] aad, byte[] cipherAndTag) {
        if (cipherAndTag == null || cipherAndTag.length < TAG_BYTES) {
            throw CryptoException.decryptFailed();
        }
        try {
            Cipher cipher = decryptCipher(key, iv, aad);
            return cipher.doFinal(cipherAndTag);
        } catch (GeneralSecurityException | RuntimeException e) {
            // tag 校验失败、密钥/IV/AAD 不匹配统一成一条文案，避免 oracle。
            throw CryptoException.decryptFailed();
        }
    }

    public Cipher encryptCipher(byte[] key, byte[] iv, byte[] aad) {
        Cipher cipher = initCipher(Cipher.ENCRYPT_MODE, key, iv, aad);
        return cipher;
    }

    public Cipher decryptCipher(byte[] key, byte[] iv, byte[] aad) {
        Cipher cipher = initCipher(Cipher.DECRYPT_MODE, key, iv, aad);
        return cipher;
    }

    private Cipher initCipher(int mode, byte[] key, byte[] iv, byte[] aad) {
        requireKey(key);
        if (iv == null || iv.length != IV_BYTES) {
            throw CryptoException.internal("encrypt_failed", "加密失败",
                    "SM4-GCM 初始向量长度不正确，未产生输出。", null);
        }
        try {
            Cipher cipher = Cipher.getInstance("SM4/GCM/NoPadding", KonaSupport.PROVIDER);
            cipher.init(mode, new SecretKeySpec(key, "SM4"), new GCMParameterSpec(TAG_BITS, iv));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher;
        } catch (GeneralSecurityException e) {
            throw CryptoException.internal("encrypt_failed", "加密组件不可用",
                    "本机的国密算法组件不可用，请重启程序后重试。", e);
        }
    }

    private static void requireKey(byte[] key) {
        if (key == null || key.length != KEY_BYTES) {
            throw CryptoException.internal("encrypt_failed", "加密失败",
                    "SM4 密钥长度不正确，未产生输出。", null);
        }
    }
}
