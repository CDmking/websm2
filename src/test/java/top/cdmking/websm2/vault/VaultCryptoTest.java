package top.cdmking.websm2.vault;

import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 密钥库 KDF / SM3 / SM4-GCM 的固定向量与回归测试。
 * <p>
 * 固定向量来源说明（可复现）：
 * <ul>
 *   <li>PBKDF2 向量由本实现首次实现时与腾讯 Kona 内置的 {@code PBKDF2Core.HmacSM3}
 *       （{@code PBKDF2KeyImpl}，口令按 UTF-8 编码）交叉计算，两者结果逐字节一致，
 *       因此固定为回归向量；参数见测试代码注释。</li>
 *   <li>HKDF 按 RFC 5869 extract-then-expand 实现；固定值同样由 Kona 的 HmacSM3 计算，
 *       测试另外用独立表达式 {@code T(1)=HMAC(PRK, info‖0x01)} 复核展开步骤。</li>
 *   <li>SM3、SM4-GCM 使用计划 13.1 给定的公开向量。</li>
 * </ul>
 */
class VaultCryptoTest {

    private static final String SM3_ABC = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0";
    private static final String GCM_CIPHER =
            "066c2cb1f6f2e43f00e5eec4c1c4217532d930ff66351a8e9f255c76";

    /** 前提：PBKDF2-HMAC-SM3("主口令测试", salt, 100000, 32) 的交叉验证结果。 */
    private static final String PBKDF2_VECTOR =
            "e3ca3bab206ee5fdb05308a3b942a614dd9ea58aa1ab5b659acff52dabcdd28d";

    /** 前提：HKDF-SM3(KEK, salt, "WSK1/mac/v1", 32) 的交叉验证结果。 */
    private static final String MAC_KEY_VECTOR =
            "582dc3ab775bff7f89b378156fe1155ac75b90c76dc53733cd62856efef0c1a1";

    /** 前提：HKDF-SM3(KEK, privSalt, "WSK1/priv/v1", 16) 的交叉验证结果。 */
    private static final String REC_KEY_VECTOR = "89234a481bac877a0c713a9ead55ba5f";

    private static final String SALT_HEX = "00112233445566778899aabbccddeeff";
    private static final String PRIV_SALT_HEX = "ffeeddccbbaa99887766554433221100";

    @Test
    void sm3MatchesPublishedVector() {
        assertArrayEquals(VaultCrypto.unhex(SM3_ABC), VaultCrypto.sm3("abc".getBytes()));
    }

    @Test
    void pbkdf2MatchesFixedVector() {
        char[] password = "主口令测试".toCharArray();
        byte[] salt = VaultCrypto.unhex(SALT_HEX);
        byte[] derived = VaultCrypto.pbkdf2HmacSm3(password, salt, 100000, 32);
        assertArrayEquals(VaultCrypto.unhex(PBKDF2_VECTOR), derived);
        // 派生长度不是摘要整数倍时只返回请求长度
        assertEquals(16, VaultCrypto.pbkdf2HmacSm3(password, salt, 100000, 16).length);
    }

    @Test
    void pbkdf2IterationsChangeOutput() {
        char[] password = "迭代次数测试口令".toCharArray();
        byte[] salt = VaultCrypto.unhex(SALT_HEX);
        byte[] once = VaultCrypto.pbkdf2HmacSm3(password, salt, 100000, 32);
        byte[] twice = VaultCrypto.pbkdf2HmacSm3(password, salt, 100001, 32);
        assertFalse(Arrays.equals(once, twice));
    }

    @Test
    void hkdfMatchesFixedVectors() {
        byte[] kek = VaultCrypto.unhex(PBKDF2_VECTOR);
        byte[] macKey = VaultCrypto.hkdfSm3(kek, VaultCrypto.unhex(SALT_HEX),
                VaultCrypto.HKDF_INFO_MAC, 32);
        byte[] recKey = VaultCrypto.hkdfSm3(kek, VaultCrypto.unhex(PRIV_SALT_HEX),
                VaultCrypto.HKDF_INFO_PRIV, 16);
        assertArrayEquals(VaultCrypto.unhex(MAC_KEY_VECTOR), macKey);
        assertArrayEquals(VaultCrypto.unhex(REC_KEY_VECTOR), recKey);
    }

    /** 用 RFC 5869 的定义独立复核 expand：32 字节输出就是 T(1)。 */
    @Test
    void hkdfExpandFollowsRfc5869() {
        byte[] ikm = VaultCrypto.unhex(PBKDF2_VECTOR);
        byte[] salt = VaultCrypto.unhex(SALT_HEX);
        byte[] prk = VaultCrypto.hmacSm3(salt, ikm);
        byte[] infoMac = VaultCrypto.HKDF_INFO_MAC.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] t1 = VaultCrypto.hmacSm3(prk, VaultCrypto.concat(infoMac, new byte[] {0x01}));
        assertArrayEquals(t1, VaultCrypto.hkdfSm3(ikm, salt, VaultCrypto.HKDF_INFO_MAC, 32));
        // 16 字节输出是 T(1) 的前 16 字节
        byte[] first16 = VaultCrypto.hkdfSm3(ikm, VaultCrypto.unhex(PRIV_SALT_HEX),
                VaultCrypto.HKDF_INFO_PRIV, 16);
        byte[] prk2 = VaultCrypto.hmacSm3(VaultCrypto.unhex(PRIV_SALT_HEX), ikm);
        byte[] infoPriv = VaultCrypto.HKDF_INFO_PRIV.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] t1b = VaultCrypto.hmacSm3(prk2, VaultCrypto.concat(infoPriv, new byte[] {0x01}));
        assertArrayEquals(Arrays.copyOf(t1b, 16), first16);
    }

    @Test
    void sm4GcmMatchesTutorialVector() {
        byte[] key = VaultCrypto.unhex("0123456789abcdeffedcba9876543210");
        byte[] iv = VaultCrypto.unhex("000102030405060708090a0b");
        byte[] aad = "header-v1".getBytes();
        byte[] plaintext = "SM4 GCM demo".getBytes();
        byte[] expected = VaultCrypto.unhex(GCM_CIPHER);
        assertArrayEquals(expected, VaultCrypto.sm4GcmEncrypt(key, iv, aad, plaintext));
        assertArrayEquals(plaintext, VaultCrypto.sm4GcmDecrypt(key, iv, aad, expected));
    }

    @Test
    void sm4GcmRejectsTamperedAadAndCiphertext() {
        byte[] key = VaultCrypto.randomBytes(16);
        byte[] iv = VaultCrypto.randomBytes(12);
        byte[] aad = "record-aad".getBytes();
        byte[] plaintext = "敏感内容".getBytes();
        byte[] cipherAndTag = VaultCrypto.sm4GcmEncrypt(key, iv, aad, plaintext);

        assertThrows(VaultCrypto.CryptoProblem.class,
                () -> VaultCrypto.sm4GcmDecrypt(key, iv, "record-aax".getBytes(), cipherAndTag));
        byte[] tampered = cipherAndTag.clone();
        tampered[0] ^= 0x01;
        assertThrows(VaultCrypto.CryptoProblem.class,
                () -> VaultCrypto.sm4GcmDecrypt(key, iv, aad, tampered));
    }

    @Test
    void privateKeyWrappingRoundTripAndTamper() {
        byte[] recKey = VaultCrypto.randomBytes(16);
        byte[] aad = VaultCrypto.randomBytes(48);
        byte[] pkcs8 = VaultTestSupport.PKCS8_A;
        byte[] blob = VaultCrypto.wrapPrivateKey(recKey, pkcs8, aad);
        assertArrayEquals(pkcs8, VaultCrypto.unwrapPrivateKey(recKey, blob, aad));

        byte[] tampered = blob.clone();
        tampered[tampered.length - 1] ^= 0x01;
        assertThrows(VaultCrypto.CryptoProblem.class,
                () -> VaultCrypto.unwrapPrivateKey(recKey, tampered, aad));
        assertThrows(VaultCrypto.CryptoProblem.class,
                () -> VaultCrypto.unwrapPrivateKey(recKey, blob, VaultCrypto.randomBytes(48)));
    }

    @Test
    void randomAndWipeHelpers() {
        byte[] random = VaultCrypto.randomBytes(32);
        assertEquals(32, random.length);
        VaultCrypto.wipe(random);
        assertArrayEquals(new byte[32], random);

        char[] password = "abcdefgh".toCharArray();
        VaultCrypto.wipe(password);
        assertEquals('\0', password[0]);

        byte[] a = {1, 2, 3};
        assertTrue(VaultCrypto.constantTimeEquals(a, a));
        assertFalse(VaultCrypto.constantTimeEquals(a, new byte[] {1, 2, 4}));
        assertFalse(VaultCrypto.constantTimeEquals(a, new byte[] {1, 2}));
    }
}
