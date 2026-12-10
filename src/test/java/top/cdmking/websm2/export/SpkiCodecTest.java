package top.cdmking.websm2.export;

import org.junit.jupiter.api.Test;
import top.cdmking.websm2.crypto.CryptoException;
import top.cdmking.websm2.vault.VaultCrypto;
import top.cdmking.websm2.vault.VaultFormat;
import top.cdmking.websm2.vault.VaultTestSupport;

import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** SPKI 解析/规范化与 PKCS#8 标量处理（计划 7.8 / 13.1）。 */
class SpkiCodecTest {

    private static final byte[] OID_EC = {0x06, 0x07, 0x2A, (byte) 0x86, 0x48,
            (byte) 0xCE, 0x3D, 0x02, 0x01};
    private static final byte[] OID_SM2 = {0x06, 0x08, 0x2A, (byte) 0x81, 0x1C,
            (byte) 0xCF, 0x55, 0x01, (byte) 0x82, 0x2D};
    private static final byte[] OID_PRIME_FIELD = {0x06, 0x07, 0x2A, (byte) 0x86, 0x48,
            (byte) 0xCE, 0x3D, 0x01, 0x01};

    @Test
    void canonicalizesFixtureSpki() {
        SpkiCodec.ParsedPublicKey parsed = SpkiCodec.parse(VaultTestSupport.SPKI_A);
        assertEquals(SpkiCodec.CANONICAL_SPKI_BYTES, parsed.canonicalSpki().length);
        assertArrayEquals(VaultTestSupport.SPKI_A, parsed.canonicalSpki());
        assertEquals(VaultFormat.keyIdOfSpki(VaultTestSupport.SPKI_A), parsed.keyId());
        assertEquals(parsed.keyId(), SpkiCodec.keyId(VaultTestSupport.SPKI_A));
    }

    @Test
    void compressedPointCanonicalizesToUncompressed() {
        SpkiCodec.ParsedPublicKey parsed = SpkiCodec.parse(VaultTestSupport.SPKI_A);
        boolean odd = parsed.y().testBit(0);
        byte[] compressedPoint = VaultCrypto.concat(new byte[] {(byte) (odd ? 0x03 : 0x02)},
                fixed(parsed.x(), 32));
        byte[] compressedSpki = spki(OID_SM2, compressedPoint);
        SpkiCodec.ParsedPublicKey fromCompressed = SpkiCodec.parse(compressedSpki);
        assertArrayEquals(VaultTestSupport.SPKI_A, fromCompressed.canonicalSpki());
        assertEquals(parsed.keyId(), fromCompressed.keyId());
        assertTrue(parsed.samePoint(fromCompressed));
    }

    @Test
    void explicitCurveParametersCanonicalizeToNamedCurve() {
        SpkiCodec.ParsedPublicKey parsed = SpkiCodec.parse(VaultTestSupport.SPKI_A);
        byte[] explicitSpki = explicitSpki(parsed.x(), parsed.y());
        SpkiCodec.ParsedPublicKey fromExplicit = SpkiCodec.parse(explicitSpki);
        assertArrayEquals(VaultTestSupport.SPKI_A, fromExplicit.canonicalSpki());
        assertTrue(parsed.samePoint(fromExplicit));
    }

    @Test
    void rejectsWrongCurveOffCurveAndTruncated() {
        // 命名曲线换成 secp256r1 OID（1.2.840.10045.3.1.7）
        byte[] wrongCurve = VaultCrypto.concat(
                new byte[] {0x06, 0x08, 0x2A, (byte) 0x86, 0x48, (byte) 0xCE, 0x3D, 0x03, 0x01, 0x07});
        SpkiCodec.ParsedPublicKey parsed = SpkiCodec.parse(VaultTestSupport.SPKI_A);
        byte[] wrongCurveSpki = spki(wrongCurve, uncompressedPoint(parsed.x(), parsed.y()));
        assertEquals("invalid_public_key",
                assertThrows(CryptoException.class, () -> SpkiCodec.parse(wrongCurveSpki)).code());

        byte[] offCurve = uncompressedPoint(parsed.x(), parsed.y());
        offCurve[64] ^= 0x01;
        byte[] offCurveSpki = spki(OID_SM2, offCurve);
        assertEquals("invalid_public_key",
                assertThrows(CryptoException.class, () -> SpkiCodec.parse(offCurveSpki)).code());

        byte[] truncated = new byte[VaultTestSupport.SPKI_A.length - 5];
        System.arraycopy(VaultTestSupport.SPKI_A, 0, truncated, 0, truncated.length);
        assertEquals("invalid_der",
                assertThrows(CryptoException.class, () -> SpkiCodec.parse(truncated)).code());
        assertFalse(SpkiCodec.samePoint(VaultTestSupport.SPKI_A, VaultTestSupport.SPKI_B));
    }

    @Test
    void parsesAndReencodesPkcs8() {
        byte[] scalar = SpkiCodec.parsePkcs8Scalar(VaultTestSupport.PKCS8_A);
        assertEquals(32, scalar.length);
        assertArrayEquals(VaultTestSupport.PKCS8_A, SpkiCodec.encodePkcs8(scalar));
        assertArrayEquals(VaultTestSupport.PKCS8_A, SpkiCodec.canonicalPkcs8(VaultTestSupport.PKCS8_A));
        assertArrayEquals(VaultTestSupport.SPKI_A, SpkiCodec.spkiFromPkcs8(VaultTestSupport.PKCS8_A));
        assertArrayEquals(VaultTestSupport.SPKI_A, SpkiCodec.spkiFromScalar(scalar));
        assertEquals(SpkiCodec.CANONICAL_PKCS8_BYTES, VaultTestSupport.PKCS8_A.length);
    }

    @Test
    void rejectsInvalidScalarsAndCurveMismatch() {
        assertEquals("invalid_private_key", assertThrows(CryptoException.class,
                () -> SpkiCodec.encodePkcs8(new byte[32])).code());
        byte[] tooLarge = new byte[32];
        java.util.Arrays.fill(tooLarge, (byte) 0xFF);
        assertEquals("invalid_private_key", assertThrows(CryptoException.class,
                () -> SpkiCodec.encodePkcs8(tooLarge)).code());

        // 用 B 的私钥推导出的公钥与 A 的公钥不是同一个点
        byte[] derivedB = SpkiCodec.spkiFromPkcs8(VaultTestSupport.PKCS8_B);
        assertFalse(SpkiCodec.samePoint(derivedB, VaultTestSupport.SPKI_A));
        assertTrue(SpkiCodec.samePoint(derivedB, VaultTestSupport.SPKI_B));
    }

    @Test
    void decompressYHandlesBothParities() {
        SpkiCodec.ParsedPublicKey parsed = SpkiCodec.parse(VaultTestSupport.SPKI_A);
        BigInteger recoveredOdd = SpkiCodec.decompressY(parsed.x(), true);
        BigInteger recoveredEven = SpkiCodec.decompressY(parsed.x(), false);
        assertTrue(recoveredOdd.add(recoveredEven).mod(SpkiCodec.P).signum() == 0
                || recoveredOdd.equals(recoveredEven));
        BigInteger expected = parsed.y().testBit(0) ? recoveredOdd : recoveredEven;
        assertEquals(parsed.y(), expected);
    }

    // ---- DER 拼装辅助 ----

    private static byte[] spki(byte[] curveParameterTlv, byte[] point) {
        byte[] algorithm = SpkiCodec.tlv(0x30, VaultCrypto.concat(OID_EC, curveParameterTlv));
        byte[] bitString = SpkiCodec.tlv(0x03, VaultCrypto.concat(new byte[] {0x00}, point));
        return SpkiCodec.tlv(0x30, VaultCrypto.concat(algorithm, bitString));
    }

    private static byte[] explicitSpki(BigInteger x, BigInteger y) {
        byte[] fieldId = SpkiCodec.tlv(0x30,
                VaultCrypto.concat(OID_PRIME_FIELD, integer(SpkiCodec.P)));
        byte[] coefficients = SpkiCodec.tlv(0x30,
                VaultCrypto.concat(
                        SpkiCodec.tlv(0x04, fixed(SpkiCodec.A, 32)),
                        SpkiCodec.tlv(0x04, fixed(SpkiCodec.B, 32))));
        byte[] basePoint = SpkiCodec.tlv(0x04,
                uncompressedPoint(SpkiCodec.GX, SpkiCodec.GY));
        byte[] parameters = SpkiCodec.tlv(0x30, VaultCrypto.concat(
                SpkiCodec.tlv(0x02, new byte[] {0x01}),
                fieldId,
                coefficients,
                basePoint,
                integer(SpkiCodec.N),
                integer(BigInteger.ONE)));
        return spki(parameters, uncompressedPoint(x, y));
    }

    private static byte[] integer(BigInteger value) {
        return SpkiCodec.tlv(0x02, value.toByteArray());
    }

    private static byte[] fixed(BigInteger value, int length) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[length];
        if (raw.length > length) {
            if (raw.length != length + 1 || raw[0] != 0) {
                throw new IllegalArgumentException("超出固定长度");
            }
            System.arraycopy(raw, 1, out, 0, length);
        } else {
            System.arraycopy(raw, 0, out, length - raw.length, raw.length);
        }
        return out;
    }

    private static byte[] uncompressedPoint(BigInteger x, BigInteger y) {
        return VaultCrypto.concat(new byte[] {0x04}, fixed(x, 32), fixed(y, 32));
    }
}
