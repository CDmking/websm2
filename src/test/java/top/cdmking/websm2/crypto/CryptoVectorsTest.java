package top.cdmking.websm2.crypto;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import top.cdmking.websm2.error.AppException;

import java.security.PublicKey;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** W1 固定向量与 SM2 基础能力（计划 13.1 / CONTRACTS §10）。 */
class CryptoVectorsTest {

    private static final Sm2KeyService KEYS = new Sm2KeyService();
    private static KeyMaterial MATERIAL;

    @BeforeAll
    static void setUp() {
        MATERIAL = KEYS.generate();
    }

    @Test
    void sm3KnownVector() {
        byte[] digest = KEYS.sm3("abc".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertEquals("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
                HexFormat.of().formatHex(digest));
    }

    @Test
    void sm4GcmTutorialVector() {
        Sm4GcmService sm4 = new Sm4GcmService();
        byte[] key = HexFormat.of().parseHex("0123456789abcdeffedcba9876543210");
        byte[] iv = HexFormat.of().parseHex("000102030405060708090a0b");
        byte[] aad = "header-v1".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] plain = "SM4 GCM demo".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] out = sm4.encrypt(key, iv, aad, plain);
        assertEquals("066c2cb1f6f2e43f00e5eec4c1c4217532d930ff66351a8e9f255c76",
                HexFormat.of().formatHex(out));
        assertArrayEquals(plain, sm4.decrypt(key, iv, aad, out));
    }

    @Test
    void spkiAndPkcs8LengthsNoPublicPointInPkcs8() {
        byte[] spki = KEYS.toSpki(MATERIAL.publicKey());
        byte[] pkcs8 = KEYS.toPkcs8(MATERIAL.privateKey());
        assertEquals(91, spki.length);
        assertEquals(67, pkcs8.length);
        assertEquals(91, MATERIAL.publicKey().getEncoded().length);
        assertEquals(67, MATERIAL.privateKey().getEncoded().length);

        // 未压缩点 04‖X‖Y 不得出现在 PKCS#8（Kona PKCS#8 不含公钥点）
        byte[] point = new byte[65];
        point[0] = 0x04;
        System.arraycopy(spki, 26, point, 1, 64);
        assertFalse(indexOf(pkcs8, point) >= 0, "PKCS#8 不应包含公钥点");
        assertArrayEquals(spki, KEYS.canonicalSpki(spki));
        assertArrayEquals(pkcs8, KEYS.canonicalPkcs8(pkcs8));
    }

    @Test
    void keyIdStableAndParseRoundTrip() {
        byte[] spki = KEYS.toSpki(MATERIAL.publicKey());
        assertEquals(MATERIAL.keyId(), KEYS.keyId(spki));
        assertEquals(KEYS.keyId(spki), KEYS.fingerprint(spki));
        KeyMaterial fromSpki = KEYS.fromSpki(spki);
        assertEquals(MATERIAL.keyId(), fromSpki.keyId());
        assertFalse(fromSpki.hasPrivateKey());
        KeyMaterial fromPair = KEYS.fromKeyPair(spki, KEYS.toPkcs8(MATERIAL.privateKey()));
        assertEquals(MATERIAL.keyId(), fromPair.keyId());
        assertTrue(fromPair.hasPrivateKey());
        assertEquals(KEY_ID_LENGTH, MATERIAL.keyId().length());
    }

    private static final int KEY_ID_LENGTH = 64;

    @Test
    void signAndVerifyIncludingFailurePaths() {
        Sm2SignatureService signatures = new Sm2SignatureService();
        byte[] message = "签名测试".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] signature = signatures.sign(MATERIAL.privateKey(), message);
        assertTrue(signatures.verify(MATERIAL.publicKey(), message, signature));

        KeyMaterial other = KEYS.generate();
        assertFalse(signatures.verify(other.publicKey(), message, signature));
        assertFalse(signatures.verify(MATERIAL.publicKey(), (message[0] + "x").getBytes(
                java.nio.charset.StandardCharsets.UTF_8), signature));
        byte[] tampered = signature.clone();
        tampered[tampered.length - 1] ^= 0x01;
        assertFalse(signatures.verify(MATERIAL.publicKey(), message, tampered));
    }

    @Test
    void sm2EnvelopeRoundTripAndWrongRecipient() {
        Sm2Envelope envelope = new Sm2Envelope();
        byte[] dataKey = new byte[16];
        for (int i = 0; i < dataKey.length; i++) {
            dataKey[i] = (byte) i;
        }
        byte[] wrapped = envelope.wrap(MATERIAL.publicKey(), dataKey);
        assertNotNull(wrapped);
        assertTrue(wrapped.length <= Sm2Envelope.MAX_WRAPPED_KEY_BYTES);
        assertArrayEquals(dataKey, envelope.unwrap(MATERIAL.privateKey(), wrapped));

        KeyMaterial other = KEYS.generate();
        assertThrows(AppException.class, () -> envelope.unwrap(other.privateKey(), wrapped));
    }

    @Test
    void wrongKeyMaterialFailsSelfTest() {
        KeyMaterial other = KEYS.generate();
        KeyMaterial mixed = new KeyMaterial(other.keyId(), MATERIAL.publicKey(), other.privateKey());
        assertThrows(AppException.class, () -> KEYS.selfTest(mixed));
    }

    @Test
    void compressedPointCanonicalizesToSameKeyId() {
        byte[] spki = KEYS.toSpki(MATERIAL.publicKey());
        byte[] x = java.util.Arrays.copyOfRange(spki, 27, 59);
        byte[] y = java.util.Arrays.copyOfRange(spki, 59, 91);
        boolean odd = new java.math.BigInteger(1, y).testBit(0);
        byte[] compressed = new byte[33];
        compressed[0] = (byte) (odd ? 0x03 : 0x02);
        System.arraycopy(x, 0, compressed, 1, 32);

        byte[] compressedSpki = new byte[59];
        compressedSpki[0] = 0x30;
        compressedSpki[1] = 0x39;
        compressedSpki[2] = 0x30;
        compressedSpki[3] = 0x13;
        compressedSpki[4] = 0x06;
        compressedSpki[5] = 0x07;
        System.arraycopy(HexFormat.of().parseHex("2A8648CE3D0201"), 0, compressedSpki, 6, 7);
        compressedSpki[13] = 0x06;
        compressedSpki[14] = 0x08;
        System.arraycopy(HexFormat.of().parseHex("2A811CCF5501822D"), 0, compressedSpki, 15, 8);
        compressedSpki[23] = 0x03;
        compressedSpki[24] = 0x22;
        compressedSpki[25] = 0x00;
        System.arraycopy(compressed, 0, compressedSpki, 26, 33);

        assertArrayEquals(spki, KEYS.canonicalSpki(compressedSpki));
        assertEquals(MATERIAL.keyId(), KEYS.fingerprint(compressedSpki));
    }

    @Test
    void invalidKeyInputRejected() {
        assertThrows(AppException.class, () -> KEYS.canonicalSpki(new byte[]{1, 2, 3}));
        assertThrows(AppException.class, () -> KEYS.parsePkcs8(new byte[0]));
    }

    @Test
    void explicitCurveSpkiCanonicalizesToSameKeyId() {
        byte[] canonical = KEYS.toSpki(MATERIAL.publicKey());
        byte[] point = java.util.Arrays.copyOfRange(canonical, 26, 91);

        byte[] p = hex32("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF");
        byte[] a = hex32("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC");
        byte[] b = hex32("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93");
        byte[] gx = hex32("32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7");
        byte[] gy = hex32("BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0");
        byte[] n = hex32("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123");

        byte[] fieldId = tlv(0x30, concat(
                tlv(0x06, HexFormat.of().parseHex("2A8648CE3D0101")),
                tlv(0x02, p)));
        byte[] curve = tlv(0x30, concat(tlv(0x04, a), tlv(0x04, b)));
        byte[] base = tlv(0x04, concat(new byte[]{0x04}, concat(gx, gy)));
        byte[] ecParameters = tlv(0x30, concat(
                tlv(0x02, new byte[]{0x01}),
                fieldId,
                curve,
                base,
                tlv(0x02, n),
                tlv(0x02, new byte[]{0x01})));
        byte[] algorithm = tlv(0x30, concat(
                HexFormat.of().parseHex("06072A8648CE3D0201"),
                ecParameters));
        byte[] spki = tlv(0x30, concat(algorithm, tlv(0x03, concat(new byte[]{0x00}, point))));

        assertArrayEquals(canonical, KEYS.canonicalSpki(spki));
        assertEquals(MATERIAL.keyId(), KEYS.fingerprint(spki));
    }

    private static byte[] hex32(String hex) {
        byte[] raw = new java.math.BigInteger(hex, 16).toByteArray();
        byte[] out = new byte[32];
        if (raw.length == 33 && raw[0] == 0) {
            System.arraycopy(raw, 1, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    private static byte[] tlv(int tag, byte[] content) {
        byte[] len;
        if (content.length < 0x80) {
            len = new byte[]{(byte) content.length};
        } else {
            int value = content.length;
            int count = 1;
            while (value > 0xFF) {
                value >>= 8;
                count++;
            }
            len = new byte[count + 1];
            len[0] = (byte) (0x80 | count);
            for (int i = 0; i < count; i++) {
                len[count - i] = (byte) (content.length >> (8 * i));
            }
        }
        return concat(new byte[]{(byte) tag}, concat(len, content));
    }

    private static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            length += part.length;
        }
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
