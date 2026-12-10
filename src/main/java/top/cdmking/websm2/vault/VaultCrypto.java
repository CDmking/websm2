package top.cdmking.websm2.vault;

import com.tencent.kona.crypto.KonaCryptoProvider;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Arrays;
import java.util.Objects;

/**
 * 密钥库专用的国密原语与密钥派生（计划 7.3 / 7.4）。
 * <p>
 * 只依赖 JDK 与腾讯 Kona（显式 Provider {@code KonaCrypto}），不依赖 Spring：
 * <ul>
 *   <li>{@code SM3}（结构摘要）；</li>
 *   <li>{@code HmacSM3}（fileMac、PBKDF2、HKDF 的 PRF）；</li>
 *   <li>{@code PBKDF2-HMAC-SM3}：JCA 未注册该 SecretKeyFactory，按 RFC 8018 §5.2 手写；</li>
 *   <li>{@code HKDF-SM3}：按 RFC 5869 extract-then-expand 手写；</li>
 *   <li>{@code SM4/GCM/NoPadding}：12B IV、16B tag，用于包装 PKCS#8。</li>
 * </ul>
 * 所有派生结果与临时明文用完后由调用方（或本类内部）做 best-effort 清零；
 * 本类不记录、不打印任何口令/KEK/私钥内容。
 */
public final class VaultCrypto {

    /** Kona Provider 名称；与 {@code config.CryptoProviders} 保持一致。 */
    public static final String PROVIDER = "KonaCrypto";

    public static final String MAC_ALGORITHM = "HmacSM3";
    public static final String DIGEST_ALGORITHM = "SM3";
    public static final String SM4_GCM = "SM4/GCM/NoPadding";
    public static final String SM4 = "SM4";

    public static final int SM3_BYTES = 32;
    public static final int KEK_BYTES = 32;
    public static final int MAC_KEY_BYTES = 32;
    public static final int REC_KEY_BYTES = 16;
    public static final int SALT_BYTES = 16;
    public static final int IV_BYTES = 12;
    public static final int TAG_BYTES = 16;

    /** HKDF info 字符串，随 WSK1 版本固定（改动必须同时升级 version）。 */
    public static final String HKDF_INFO_MAC = "WSK1/mac/v1";
    public static final String HKDF_INFO_PRIV = "WSK1/priv/v1";

    private static final SecureRandom RANDOM = new SecureRandom();

    private VaultCrypto() {
    }

    /** 确保 Kona Provider 已注册；重复调用安全。 */
    public static void ensureProvider() {
        if (Security.getProvider(PROVIDER) == null) {
            synchronized (VaultCrypto.class) {
                if (Security.getProvider(PROVIDER) == null) {
                    Security.addProvider(new KonaCryptoProvider());
                }
            }
        }
    }

    /** 生成密码学安全随机字节。 */
    public static byte[] randomBytes(int length) {
        if (length < 0) {
            throw new IllegalArgumentException("随机字节长度不能为负数");
        }
        byte[] out = new byte[length];
        RANDOM.nextBytes(out);
        return out;
    }

    // ---- SM3 ----

    public static byte[] sm3(byte[] data) {
        return sm3(data, 0, data == null ? 0 : data.length);
    }

    /** 对 {@code data[offset, offset+length)} 计算 SM3，避免为拼接而复制大缓冲区。 */
    public static byte[] sm3(byte[] data, int offset, int length) {
        Objects.requireNonNull(data, "data");
        if (offset < 0 || length < 0 || offset + length > data.length) {
            throw new IllegalArgumentException("SM3 输入范围越界");
        }
        ensureProvider();
        try {
            MessageDigest digest = MessageDigest.getInstance(DIGEST_ALGORITHM, PROVIDER);
            digest.update(data, offset, length);
            return digest.digest();
        } catch (GeneralSecurityException e) {
            throw new CryptoProblem("SM3 不可用", e);
        }
    }

    // ---- HMAC-SM3 ----

    public static byte[] hmacSm3(byte[] key, byte[] data) {
        return hmacSm3(key, data, 0, data == null ? 0 : data.length);
    }

    public static byte[] hmacSm3(byte[] key, byte[] data, int offset, int length) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(data, "data");
        if (key.length == 0) {
            throw new IllegalArgumentException("HMAC 密钥不能为空");
        }
        if (offset < 0 || length < 0 || offset + length > data.length) {
            throw new IllegalArgumentException("HMAC 输入范围越界");
        }
        ensureProvider();
        try {
            Mac mac = Mac.getInstance(MAC_ALGORITHM, PROVIDER);
            mac.init(new SecretKeySpec(key, MAC_ALGORITHM));
            mac.update(data, offset, length);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new CryptoProblem("HMAC-SM3 不可用", e);
        }
    }

    // ---- PBKDF2-HMAC-SM3（RFC 8018 §5.2） ----

    /**
     * PBKDF2-HMAC-SM3。
     * <p>
     * 每个分块：{@code U1 = PRF(P, S ‖ INT(i))}，{@code Uj = PRF(P, U(j-1))}，
     * {@code T(i) = U1 xor U2 xor … xor Uc}；口令按 UTF-8 编码为字节串（与 Kona 内置 PBKDF2 一致）。
     *
     * @param password   主口令；调用方仍负责最终清零
     * @param salt       至少 8 字节的随机盐（本格式固定 16B）
     * @param iterations 迭代次数；调用方必须已校验上限，避免损坏文件拖死解锁线程
     * @param dkLength   派生字节数
     */
    public static byte[] pbkdf2HmacSm3(char[] password, byte[] salt, int iterations, int dkLength) {
        Objects.requireNonNull(password, "password");
        Objects.requireNonNull(salt, "salt");
        if (iterations < 1) {
            throw new IllegalArgumentException("PBKDF2 迭代次数必须大于 0");
        }
        if (dkLength < 1) {
            throw new IllegalArgumentException("PBKDF2 派生长度不合法");
        }
        if (salt.length < 8) {
            throw new IllegalArgumentException("PBKDF2 盐长度不足");
        }
        byte[] passwordBytes = utf8(password);
        if (passwordBytes.length == 0) {
            Arrays.fill(password, '\0');
            throw new IllegalArgumentException("主口令不能为空");
        }
        byte[] derived = new byte[dkLength];
        byte[] u = null;
        byte[] t = null;
        try {
            ensureProvider();
            Mac mac = Mac.getInstance(MAC_ALGORITHM, PROVIDER);
            mac.init(new SecretKeySpec(passwordBytes, MAC_ALGORITHM));
            int blocks = (dkLength + SM3_BYTES - 1) / SM3_BYTES;
            for (int i = 1; i <= blocks; i++) {
                byte[] first = concat(salt, u32(i));
                try {
                    u = mac.doFinal(first);
                } finally {
                    wipe(first);
                }
                t = u.clone();
                for (int c = 1; c < iterations; c++) {
                    byte[] previous = u;
                    u = mac.doFinal(previous);
                    wipe(previous);
                    for (int k = 0; k < SM3_BYTES; k++) {
                        t[k] ^= u[k];
                    }
                }
                int offset = (i - 1) * SM3_BYTES;
                int length = Math.min(SM3_BYTES, dkLength - offset);
                System.arraycopy(t, 0, derived, offset, length);
                wipe(t);
                t = null;
                wipe(u);
                u = null;
            }
            return derived;
        } catch (GeneralSecurityException e) {
            throw new CryptoProblem("PBKDF2-HMAC-SM3 不可用", e);
        } finally {
            wipe(passwordBytes);
            wipe(u);
            wipe(t);
        }
    }

    // ---- HKDF-SM3（RFC 5869） ----

    /**
     * HKDF-SM3（extract-then-expand）。
     * <p>
     * 本格式每次派生都不超过 32 字节，单块即可；仍按 RFC 5869 实现通用多块展开。
     *
     * @param ikm    输入密钥材料（KEK）
     * @param salt   盐（macKey 用 kdfSalt，recKey 用记录的 privSalt）
     * @param info   用途标签（{@link #HKDF_INFO_MAC} / {@link #HKDF_INFO_PRIV}）
     * @param dkLength 派生长度
     */
    public static byte[] hkdfSm3(byte[] ikm, byte[] salt, String info, int dkLength) {
        Objects.requireNonNull(ikm, "ikm");
        Objects.requireNonNull(salt, "salt");
        Objects.requireNonNull(info, "info");
        if (dkLength < 1 || dkLength > 255 * SM3_BYTES) {
            throw new IllegalArgumentException("HKDF 派生长度不合法");
        }
        byte[] extractSalt = salt.length == 0 ? new byte[SM3_BYTES] : salt;
        byte[] prk = hmacSm3(extractSalt, ikm);
        byte[] infoBytes = info.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[dkLength];
        byte[] t = new byte[0];
        try {
            int offset = 0;
            for (int counter = 1; offset < dkLength; counter++) {
                byte[] input = concat(t, infoBytes, new byte[] {(byte) counter});
                byte[] block;
                try {
                    block = hmacSm3(prk, input);
                } finally {
                    wipe(input);
                }
                wipe(t);
                t = block;
                int length = Math.min(t.length, dkLength - offset);
                System.arraycopy(t, 0, out, offset, length);
                offset += length;
            }
            return out;
        } finally {
            wipe(prk);
            wipe(t);
        }
    }

    // ---- SM4-GCM ----

    /** 返回 {@code 密文 ‖ 16B tag}。 */
    public static byte[] sm4GcmEncrypt(byte[] key, byte[] iv, byte[] aad, byte[] plaintext) {
        return sm4Gcm(Cipher.ENCRYPT_MODE, key, iv, aad, plaintext);
    }

    /** @param cipherAndTag {@code 密文 ‖ 16B tag}；认证失败抛出 {@link CryptoProblem}。 */
    public static byte[] sm4GcmDecrypt(byte[] key, byte[] iv, byte[] aad, byte[] cipherAndTag) {
        Objects.requireNonNull(cipherAndTag, "cipherAndTag");
        if (cipherAndTag.length < TAG_BYTES) {
            throw new CryptoProblem("密文长度不足以包含 GCM 标签");
        }
        return sm4Gcm(Cipher.DECRYPT_MODE, key, iv, aad, cipherAndTag);
    }

    private static byte[] sm4Gcm(int mode, byte[] key, byte[] iv, byte[] aad, byte[] input) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(iv, "iv");
        Objects.requireNonNull(input, "input");
        if (key.length != REC_KEY_BYTES) {
            throw new IllegalArgumentException("SM4 密钥必须为 16 字节");
        }
        if (iv.length != IV_BYTES) {
            throw new IllegalArgumentException("SM4-GCM IV 必须为 12 字节");
        }
        ensureProvider();
        try {
            Cipher cipher = Cipher.getInstance(SM4_GCM, PROVIDER);
            cipher.init(mode, new SecretKeySpec(key, SM4), new GCMParameterSpec(TAG_BYTES * 8, iv));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(input);
        } catch (GeneralSecurityException e) {
            if (mode == Cipher.DECRYPT_MODE) {
                throw new CryptoProblem("SM4-GCM 认证失败（IV、AAD 或标签不匹配）", e);
            }
            throw new CryptoProblem("SM4-GCM 加密失败", e);
        }
    }

    // ---- 记录级 AAD / 包装 ----

    /**
     * 记录级 AAD = {@code recordId(16B) ‖ keyId(32B)}，防止记录之间互相调包（计划 7.4）。
     */
    public static byte[] recordAad(byte[] recordId16, byte[] keyId32) {
        Objects.requireNonNull(recordId16, "recordId16");
        Objects.requireNonNull(keyId32, "keyId32");
        if (recordId16.length != 16) {
            throw new IllegalArgumentException("recordId 必须为 16 字节");
        }
        if (keyId32.length != SM3_BYTES) {
            throw new IllegalArgumentException("keyId 必须为 32 字节");
        }
        return concat(recordId16, keyId32);
    }

    /** 私钥包装：{@code 12B IV ‖ 密文 ‖ 16B tag}；AAD 由调用方给出。 */
    public static byte[] wrapPrivateKey(byte[] recKey, byte[] pkcs8, byte[] aad) {
        byte[] iv = randomBytes(IV_BYTES);
        byte[] cipherAndTag = sm4GcmEncrypt(recKey, iv, aad, pkcs8);
        return concat(iv, cipherAndTag);
    }

    /** 私钥解包：拆出 IV 与 {@code 密文‖tag} 后解密；失败抛出 {@link CryptoProblem}。 */
    public static byte[] unwrapPrivateKey(byte[] recKey, byte[] privBlob, byte[] aad) {
        Objects.requireNonNull(privBlob, "privBlob");
        if (privBlob.length < IV_BYTES + TAG_BYTES) {
            throw new CryptoProblem("私钥密文长度不足");
        }
        byte[] iv = Arrays.copyOfRange(privBlob, 0, IV_BYTES);
        byte[] cipherAndTag = Arrays.copyOfRange(privBlob, IV_BYTES, privBlob.length);
        try {
            return sm4GcmDecrypt(recKey, iv, aad, cipherAndTag);
        } finally {
            wipe(iv);
            wipe(cipherAndTag);
        }
    }

    // ---- 编码 / 清零工具 ----

    public static byte[] utf8(char[] chars) {
        Objects.requireNonNull(chars, "chars");
        StringBuilder builder = new StringBuilder(chars.length);
        for (char c : chars) {
            builder.append(c);
        }
        return builder.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            if (part != null) {
                length += part.length;
            }
        }
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            if (part == null) {
                continue;
            }
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    public static byte[] u32(int value) {
        return new byte[] {(byte) (value >>> 24), (byte) (value >>> 16), (byte) (value >>> 8), (byte) value};
    }

    /** 小写十六进制（keyId / 指纹统一小写存储，比较时忽略大小写）。 */
    public static String hex(byte[] bytes) {
        if (bytes == null) {
            return "";
        }
        StringBuilder builder = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            builder.append(Character.forDigit((b >>> 4) & 0x0F, 16));
            builder.append(Character.forDigit(b & 0x0F, 16));
        }
        return builder.toString();
    }

    /** 严格解析十六进制；非法字符/奇数长度抛出 {@link IllegalArgumentException}。 */
    public static byte[] unhex(String hex) {
        if (hex == null) {
            throw new IllegalArgumentException("十六进制字符串为空");
        }
        String value = hex.trim();
        if (value.length() % 2 != 0) {
            throw new IllegalArgumentException("十六进制字符串长度必须为偶数");
        }
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(value.charAt(i * 2), 16);
            int lo = Character.digit(value.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("十六进制字符串包含非法字符");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    /** best-effort 清零；{@code null} 安全。 */
    public static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** best-effort 清零；{@code null} 安全。 */
    public static void wipe(char[] chars) {
        if (chars != null) {
            Arrays.fill(chars, '\0');
        }
    }

    /** 常量时间比较字节数组（长度不同直接 false，不泄露前缀信息）。 */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null) {
            return a == b;
        }
        return MessageDigest.isEqual(a, b);
    }

    /**
     * 密码学原语失败（内部异常）。
     * <p>
     * 不携带任何密钥/口令内容；由上层转成用户可见错误。
     */
    public static final class CryptoProblem extends RuntimeException {
        public CryptoProblem(String message) {
            super(message);
        }

        public CryptoProblem(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
