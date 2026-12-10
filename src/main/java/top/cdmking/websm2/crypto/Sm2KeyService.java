package top.cdmking.websm2.crypto;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECField;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * SM2 密钥服务（计划 6.2 / M1）。
 * <p>
 * 统一使用 {@code KeyPairGenerator.getInstance("EC", "KonaCrypto")} + {@code ECGenParameterSpec("curveSM2")}：
 * 生成 91B SPKI + 67B PKCS#8；<b>不要</b>用 {@code KeyPairGenerator.getInstance("SM2", "KonaCrypto")}
 * （它给 65B 裸公钥 / 32B 裸私钥，不可导出为 SPKI/PKCS#8）。
 * <p>
 * 外部导入的 SPKI/PKCS#8 会先规范化：SPKI 统一为“命名曲线 sm2p256v1 + 未压缩点”，
 * PKCS#8 统一为 Kona 兼容的 67B 布局（公钥点不写入 PKCS#8）。这样同一密钥的不同 DER 编码
 * 得到相同 keyId，避免密钥库重复记录。
 */
public class Sm2KeyService {

    public static final int SPKI_BYTES = 91;
    public static final int PKCS8_BYTES = 67;

    /** id-ecPublicKey = 1.2.840.10045.2.1 */
    private static final byte[] OID_EC_PUBLIC_KEY = HexFormat.of().parseHex("2A8648CE3D0201");
    /** sm2p256v1 = 1.2.156.10197.1.301 */
    private static final byte[] OID_SM2_CURVE = HexFormat.of().parseHex("2A811CCF5501822D");
    /** prime-field = 1.2.840.10045.1.1 */
    private static final byte[] OID_PRIME_FIELD = HexFormat.of().parseHex("2A8648CE3D0101");

    // SM2 推荐曲线参数（GB/T 32918）
    private static final BigInteger P = new BigInteger("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF", 16);
    private static final BigInteger A = new BigInteger("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC", 16);
    private static final BigInteger B = new BigInteger("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93", 16);
    private static final BigInteger N = new BigInteger("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123", 16);
    private static final BigInteger GX = new BigInteger("32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7", 16);
    private static final BigInteger GY = new BigInteger("BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0", 16);
    private static final int COFACTOR = 1;

    public Sm2KeyService() {
        KonaSupport.ensureProvider();
    }

    public KeyMaterial generate() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", KonaSupport.PROVIDER);
            generator.initialize(new ECGenParameterSpec("curveSM2"));
            KeyPair pair = generator.generateKeyPair();
            byte[] spki = toSpki(pair.getPublic());
            byte[] pkcs8 = toPkcs8(pair.getPrivate());
            if (spki.length != SPKI_BYTES || pkcs8.length != PKCS8_BYTES) {
                throw CryptoException.internal("key_encoding_unexpected", "生成密钥失败",
                        "生成的密钥编码长度不符合 curveSM2 规范，未写入密钥库。", null);
            }
            KeyMaterial material = new KeyMaterial(keyId(spki), pair.getPublic(), pair.getPrivate());
            selfTest(material);
            return material;
        } catch (GeneralSecurityException e) {
            throw CryptoException.internal("key_generate_failed", "生成密钥失败",
                    "生成 SM2 密钥时出现内部错误，未写入密钥库。", e);
        }
    }

    public KeyMaterial fromSpki(byte[] spki) {
        byte[] canonical = canonicalSpki(spki);
        PublicKey publicKey = parseSpki(canonical);
        return new KeyMaterial(keyId(canonical), publicKey, null);
    }

    public KeyMaterial fromKeyPair(byte[] spki, byte[] pkcs8) {
        byte[] canonicalPub = canonicalSpki(spki);
        byte[] canonicalPriv = canonicalPkcs8(pkcs8);
        PublicKey publicKey = parseSpki(canonicalPub);
        PrivateKey privateKey = parsePkcs8(canonicalPriv);
        KeyMaterial material = new KeyMaterial(keyId(canonicalPub), publicKey, privateKey);
        // 自签自验同时证明公私钥点匹配；不匹配时不写库。
        selfTest(material);
        return material;
    }

    /**
     * 规范化 SPKI：统一为命名曲线 sm2p256v1 + 未压缩点（91B）。
     * 支持压缩点（0x02/0x03）与显式曲线参数（ECParameters），但曲线必须是 SM2。
     */
    public byte[] canonicalSpki(byte[] spki) {
        if (spki == null || spki.length == 0) {
            throw CryptoException.invalidKey(null);
        }
        try {
            DerParser outer = new DerParser(spki);
            DerParser subject = outer.enter(0x30);
            requireEnd(outer);

            DerParser algorithm = subject.enter(0x30);
            if (!Arrays.equals(algorithm.oid(), OID_EC_PUBLIC_KEY)) {
                throw CryptoException.invalidKey(null);
            }
            boolean curveChecked = false;
            if (algorithm.hasRemaining()) {
                int tag = algorithm.peekTag();
                if (tag == 0x06) {
                    if (!Arrays.equals(algorithm.oid(), OID_SM2_CURVE)) {
                        throw CryptoException.invalidKey(null);
                    }
                    curveChecked = true;
                } else if (tag == 0x30) {
                    parseExplicitCurve(algorithm.enter(0x30));
                    curveChecked = true;
                } else {
                    throw CryptoException.invalidKey(null);
                }
            }
            requireEnd(algorithm);
            if (!curveChecked) {
                throw CryptoException.invalidKey(null);
            }

            byte[] point = subject.bitString();
            requireEnd(subject);
            ECPoint ecPoint = decodePoint(point);
            requireOnCurve(ecPoint);
            return canonicalSpki(ecPoint.getAffineX(), ecPoint.getAffineY());
        } catch (CryptoException e) {
            throw e;
        } catch (RuntimeException e) {
            throw CryptoException.invalidKey(e);
        }
    }

    public byte[] toSpki(PublicKey key) {
        if (key == null) {
            throw CryptoException.invalidKey(null);
        }
        if (key instanceof ECPublicKey ecPublicKey) {
            requireSm2Curve(ecPublicKey.getParams());
            ECPoint point = ecPublicKey.getW();
            if (ECPoint.POINT_INFINITY.equals(point)) {
                throw CryptoException.invalidKey(null);
            }
            requireOnCurve(point);
            return canonicalSpki(point.getAffineX(), point.getAffineY());
        }
        return canonicalSpki(key.getEncoded());
    }

    public byte[] toPkcs8(PrivateKey key) {
        if (key == null) {
            throw CryptoException.invalidKey(null);
        }
        if (key instanceof ECPrivateKey ecPrivateKey) {
            requireSm2Curve(ecPrivateKey.getParams());
            return canonicalPkcs8(ecPrivateKey.getS());
        }
        return canonicalPkcs8(key.getEncoded());
    }

    public PublicKey parseSpki(byte[] spki) {
        byte[] canonical = canonicalSpki(spki);
        try {
            PublicKey key = keyFactory().generatePublic(new X509EncodedKeySpec(canonical));
            if (!(key instanceof ECPublicKey ecPublicKey)) {
                throw CryptoException.invalidKey(null);
            }
            requireSm2Curve(ecPublicKey.getParams());
            requireOnCurve(ecPublicKey.getW());
            return key;
        } catch (CryptoException e) {
            throw e;
        } catch (GeneralSecurityException | RuntimeException e) {
            throw CryptoException.invalidKey(e);
        }
    }

    public PrivateKey parsePkcs8(byte[] pkcs8) {
        byte[] canonical = canonicalPkcs8(pkcs8);
        try {
            PrivateKey key = keyFactory().generatePrivate(new PKCS8EncodedKeySpec(canonical));
            if (key instanceof ECPrivateKey ecPrivateKey) {
                requireSm2Curve(ecPrivateKey.getParams());
                requireScalar(ecPrivateKey.getS());
                return key;
            }
            throw CryptoException.invalidKey(null);
        } catch (CryptoException e) {
            throw e;
        } catch (GeneralSecurityException | RuntimeException e) {
            throw CryptoException.invalidKey(e);
        }
    }

    /**
     * 规范化 PKCS#8：统一为 67B、命名曲线 sm2p256v1、不包含公钥点。
     * 兼容“参数放在外层 AlgorithmIdentifier”和“参数放在内层 ECPrivateKey [0]”两种布局。
     */
    public byte[] canonicalPkcs8(byte[] pkcs8) {
        if (pkcs8 == null || pkcs8.length == 0) {
            throw CryptoException.invalidKey(null);
        }
        try {
            DerParser outer = new DerParser(pkcs8);
            DerParser info = outer.enter(0x30);
            requireEnd(outer);
            info.integer(); // version 0/1，只校验结构
            DerParser algorithm = info.enter(0x30);
            if (!Arrays.equals(algorithm.oid(), OID_EC_PUBLIC_KEY)) {
                throw CryptoException.invalidKey(null);
            }
            boolean curveChecked = false;
            if (algorithm.hasRemaining()) {
                int tag = algorithm.peekTag();
                if (tag == 0x06) {
                    if (!Arrays.equals(algorithm.oid(), OID_SM2_CURVE)) {
                        throw CryptoException.invalidKey(null);
                    }
                    curveChecked = true;
                } else if (tag == 0x30) {
                    parseExplicitCurve(algorithm.enter(0x30));
                    curveChecked = true;
                } else {
                    throw CryptoException.invalidKey(null);
                }
            }
            requireEnd(algorithm);

            byte[] inner = info.octets();
            requireEnd(info);
            BigInteger scalar = extractScalar(inner, curveChecked);
            requireScalar(scalar);
            byte[] canonical = canonicalPkcs8(scalar);
            // 用 KeyFactory 回读一次，确认 Provider 接受该规范化编码。
            PrivateKey decoded = keyFactory().generatePrivate(new PKCS8EncodedKeySpec(canonical));
            if (!(decoded instanceof ECPrivateKey ecPrivateKey)
                    || !curveEquals(ecPrivateKey.getParams())) {
                throw CryptoException.invalidKey(null);
            }
            return canonical;
        } catch (CryptoException e) {
            throw e;
        } catch (GeneralSecurityException | RuntimeException e) {
            throw CryptoException.invalidKey(e);
        }
    }

    public String keyId(byte[] canonicalSpki) {
        if (canonicalSpki == null || canonicalSpki.length == 0) {
            throw CryptoException.invalidKey(null);
        }
        return HexFormat.of().formatHex(sm3(canonicalSpki));
    }

    public String keyId(PublicKey key) {
        return keyId(toSpki(key));
    }

    public String fingerprint(byte[] spki) {
        return keyId(canonicalSpki(spki));
    }

    public boolean samePoint(PublicKey a, PublicKey b) {
        if (!(a instanceof ECPublicKey ecA) || !(b instanceof ECPublicKey ecB)) {
            return false;
        }
        if (!curveEquals(ecA.getParams()) || !curveEquals(ecB.getParams())) {
            return false;
        }
        ECPoint pa = ecA.getW();
        ECPoint pb = ecB.getW();
        if (ECPoint.POINT_INFINITY.equals(pa) || ECPoint.POINT_INFINITY.equals(pb)) {
            return false;
        }
        return pa.getAffineX().equals(pb.getAffineX()) && pa.getAffineY().equals(pb.getAffineY());
    }

    /** SM3withSM2 自签自验；失败抛 CryptoException（调用方不应把该密钥写入密钥库）。 */
    public void selfTest(KeyMaterial km) {
        if (km == null || km.publicKey() == null || km.privateKey() == null) {
            throw CryptoException.of("key_self_test_failed", "密钥自检未通过",
                    "这对密钥缺少公钥或私钥，无法完成签名自检，未写入密钥库。");
        }
        Sm2SignatureService signatures = new Sm2SignatureService();
        byte[] message = "websm2 密钥自检".getBytes(StandardCharsets.UTF_8);
        byte[] signature = signatures.sign(km.privateKey(), message);
        if (!signatures.verify(km.publicKey(), message, signature)) {
            throw CryptoException.of("key_self_test_failed", "密钥自检未通过",
                    "这对密钥无法通过签名自检，可能不是同一对密钥，未写入密钥库。");
        }
    }

    public byte[] sm3(byte[] data) {
        if (data == null) {
            data = new byte[0];
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SM3", KonaSupport.PROVIDER);
            return digest.digest(data);
        } catch (GeneralSecurityException e) {
            throw CryptoException.internal("crypto_unavailable", "加密组件不可用",
                    "本机的国密算法组件不可用，请重启程序后重试。", e);
        }
    }

    // ---------------------------------------------------------------- DER

    private byte[] canonicalSpki(BigInteger x, BigInteger y) {
        byte[] out = new byte[SPKI_BYTES];
        int p = 0;
        out[p++] = 0x30;
        out[p++] = 0x59;
        out[p++] = 0x30;
        out[p++] = 0x13;
        out[p++] = 0x06;
        out[p++] = 0x07;
        System.arraycopy(OID_EC_PUBLIC_KEY, 0, out, p, 7);
        p += 7;
        out[p++] = 0x06;
        out[p++] = 0x08;
        System.arraycopy(OID_SM2_CURVE, 0, out, p, 8);
        p += 8;
        out[p++] = 0x03;
        out[p++] = 0x42;
        out[p++] = 0x00;
        out[p++] = 0x04;
        System.arraycopy(fixed32(x), 0, out, p, 32);
        p += 32;
        System.arraycopy(fixed32(y), 0, out, p, 32);
        return out;
    }

    private byte[] canonicalPkcs8(BigInteger scalar) {
        byte[] out = new byte[PKCS8_BYTES];
        int p = 0;
        out[p++] = 0x30;
        out[p++] = 0x41;
        out[p++] = 0x02;
        out[p++] = 0x01;
        out[p++] = 0x00;
        out[p++] = 0x30;
        out[p++] = 0x13;
        out[p++] = 0x06;
        out[p++] = 0x07;
        System.arraycopy(OID_EC_PUBLIC_KEY, 0, out, p, 7);
        p += 7;
        out[p++] = 0x06;
        out[p++] = 0x08;
        System.arraycopy(OID_SM2_CURVE, 0, out, p, 8);
        p += 8;
        out[p++] = 0x04;
        out[p++] = 0x27;
        out[p++] = 0x30;
        out[p++] = 0x25;
        out[p++] = 0x02;
        out[p++] = 0x01;
        out[p++] = 0x01;
        out[p++] = 0x04;
        out[p++] = 0x20;
        System.arraycopy(fixed32(scalar), 0, out, p, 32);
        return out;
    }

    private BigInteger extractScalar(byte[] inner, boolean outerCurveChecked) {
        DerParser parser = new DerParser(inner);
        if (parser.peekTag() == 0x30) {
            DerParser ec = parser.enter(0x30);
            requireEnd(parser);
            ec.integer(); // version
            byte[] scalarBytes = ec.octets();
            boolean innerCurveChecked = false;
            while (ec.hasRemaining()) {
                int tag = ec.peekTag();
                if (tag == 0xA0) {
                    DerParser params = ec.enter(0xA0);
                    int paramsTag = params.peekTag();
                    if (paramsTag == 0x06) {
                        if (!Arrays.equals(params.oid(), OID_SM2_CURVE)) {
                            throw CryptoException.invalidKey(null);
                        }
                    } else if (paramsTag == 0x30) {
                        parseExplicitCurve(params.enter(0x30));
                    } else {
                        throw CryptoException.invalidKey(null);
                    }
                    requireEnd(params);
                    innerCurveChecked = true;
                } else if (tag == 0xA1) {
                    ec.enter(0xA1); // 可选的公钥点；v1 PKCS#8 不写入，导入时忽略
                } else {
                    throw CryptoException.invalidKey(null);
                }
            }
            if (!outerCurveChecked && !innerCurveChecked) {
                throw CryptoException.invalidKey(null);
            }
            return new BigInteger(1, scalarBytes);
        }
        if (parser.peekTag() == 0x04) {
            byte[] scalarBytes = parser.octets();
            requireEnd(parser);
            return new BigInteger(1, scalarBytes);
        }
        if (inner.length == 32) {
            return new BigInteger(1, inner);
        }
        throw CryptoException.invalidKey(null);
    }

    private void parseExplicitCurve(DerParser params) {
        params.integer(); // version = 1
        DerParser field = params.enter(0x30);
        if (!Arrays.equals(field.oid(), OID_PRIME_FIELD)) {
            throw CryptoException.invalidKey(null);
        }
        BigInteger p = field.integer();
        requireEnd(field);

        DerParser curve = params.enter(0x30);
        BigInteger a = new BigInteger(1, curve.octets());
        BigInteger b = new BigInteger(1, curve.octets());
        if (curve.hasRemaining()) {
            curve.bitString(); // seed，可选
        }
        requireEnd(curve);

        byte[] base = params.octets();
        ECPoint g = decodePoint(base);
        BigInteger n = params.integer();
        int h = COFACTOR;
        if (params.hasRemaining()) {
            h = params.integer().intValueExact();
        }
        requireEnd(params);

        if (!p.equals(P) || !a.equals(A) || !b.equals(B) || !n.equals(N)
                || !g.getAffineX().equals(GX) || !g.getAffineY().equals(GY) || h != COFACTOR) {
            throw CryptoException.invalidKey(null);
        }
    }

    private ECPoint decodePoint(byte[] encoded) {
        if (encoded == null || encoded.length == 0) {
            throw CryptoException.invalidKey(null);
        }
        int type = encoded[0] & 0xFF;
        if (type == 0x04) {
            if (encoded.length != 65) {
                throw CryptoException.invalidKey(null);
            }
            BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 33));
            BigInteger y = new BigInteger(1, Arrays.copyOfRange(encoded, 33, 65));
            return new ECPoint(x, y);
        }
        if (type == 0x02 || type == 0x03) {
            if (encoded.length != 33) {
                throw CryptoException.invalidKey(null);
            }
            BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 33));
            BigInteger rhs = x.modPow(BigInteger.valueOf(3), P).add(A.multiply(x)).add(B).mod(P);
            BigInteger y = rhs.modPow(P.add(BigInteger.ONE).shiftRight(2), P);
            if (!y.multiply(y).mod(P).equals(rhs)) {
                throw CryptoException.invalidKey(null);
            }
            boolean odd = y.testBit(0);
            if ((type == 0x03) != odd) {
                y = P.subtract(y);
            }
            return new ECPoint(x, y);
        }
        throw CryptoException.invalidKey(null);
    }

    private void requireOnCurve(ECPoint point) {
        BigInteger x = point.getAffineX();
        BigInteger y = point.getAffineY();
        if (x == null || y == null || x.signum() < 0 || y.signum() < 0
                || x.compareTo(P) >= 0 || y.compareTo(P) >= 0) {
            throw CryptoException.invalidKey(null);
        }
        BigInteger left = y.multiply(y).mod(P);
        BigInteger right = x.modPow(BigInteger.valueOf(3), P).add(A.multiply(x)).add(B).mod(P);
        if (!left.equals(right)) {
            throw CryptoException.invalidKey(null);
        }
    }

    private void requireScalar(BigInteger scalar) {
        if (scalar == null || scalar.signum() <= 0 || scalar.compareTo(N) >= 0) {
            throw CryptoException.invalidKey(null);
        }
    }

    private void requireSm2Curve(ECParameterSpec params) {
        if (!curveEquals(params)) {
            throw CryptoException.invalidKey(null);
        }
    }

    private boolean curveEquals(ECParameterSpec params) {
        if (params == null) {
            return false;
        }
        ECField field = params.getCurve().getField();
        if (!(field instanceof ECFieldFp fp) || !fp.getP().equals(P)) {
            return false;
        }
        if (!params.getCurve().getA().equals(A) || !params.getCurve().getB().equals(B)) {
            return false;
        }
        if (!params.getGenerator().getAffineX().equals(GX)
                || !params.getGenerator().getAffineY().equals(GY)) {
            return false;
        }
        if (!params.getOrder().equals(N) || params.getCofactor() != COFACTOR) {
            return false;
        }
        return true;
    }

    private static byte[] fixed32(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        if (raw.length == 32) {
            return raw;
        }
        if (raw.length == 33 && raw[0] == 0) {
            System.arraycopy(raw, 1, out, 0, 32);
            return out;
        }
        if (raw.length > 32) {
            throw CryptoException.invalidKey(null);
        }
        System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        return out;
    }

    private static KeyFactory keyFactory() throws GeneralSecurityException {
        return KeyFactory.getInstance("EC", KonaSupport.PROVIDER);
    }

    private static void requireEnd(DerParser parser) {
        if (parser.hasRemaining()) {
            throw CryptoException.invalidKey(null);
        }
    }

    /** 极简 DER 解析器：只接受定长编码，拒绝不定长/越界/非最小长度，防止畸形输入挂死。 */
    private static final class DerParser {
        private final byte[] buf;
        private int pos;
        private final int limit;

        DerParser(byte[] buf) {
            this(buf, 0, buf.length);
        }

        private DerParser(byte[] buf, int pos, int limit) {
            this.buf = buf;
            this.pos = pos;
            this.limit = limit;
        }

        int peekTag() {
            require(pos < limit);
            return buf[pos] & 0xFF;
        }

        boolean hasRemaining() {
            return pos < limit;
        }

        int integerValue() {
            return integer().intValueExact();
        }

        BigInteger integer() {
            if (peekTag() != 0x02) {
                throw CryptoException.invalidKey(null);
            }
            int tag = readTag();
            int len = readLength();
            require(pos + len <= limit);
            if (len == 0) {
                throw CryptoException.invalidKey(null);
            }
            // ECParameters 的 p/n 等正整数最高位可能为 1；DER INTEGER 的有符号解释会得到负数，
            // 这里统一按无符号正整数读取（本类所有 INTEGER 用途都是版本号/曲线参数/余因子）。
            BigInteger value = new BigInteger(1, Arrays.copyOfRange(buf, pos, pos + len));
            pos += len;
            return value;
        }

        byte[] octets() {
            if (peekTag() != 0x04) {
                throw CryptoException.invalidKey(null);
            }
            int tag = readTag();
            int len = readLength();
            require(pos + len <= limit);
            byte[] out = Arrays.copyOfRange(buf, pos, pos + len);
            pos += len;
            return out;
        }

        byte[] bitString() {
            if (peekTag() != 0x03) {
                throw CryptoException.invalidKey(null);
            }
            int tag = readTag();
            int len = readLength();
            require(pos + len <= limit);
            if (len < 1 || buf[pos] != 0) {
                throw CryptoException.invalidKey(null);
            }
            byte[] out = Arrays.copyOfRange(buf, pos + 1, pos + len);
            pos += len;
            return out;
        }

        byte[] oid() {
            if (peekTag() != 0x06) {
                throw CryptoException.invalidKey(null);
            }
            int tag = readTag();
            int len = readLength();
            require(pos + len <= limit);
            byte[] out = Arrays.copyOfRange(buf, pos, pos + len);
            pos += len;
            if (len == 0) {
                throw CryptoException.invalidKey(null);
            }
            return out;
        }

        DerParser enter(int expectedTag) {
            int tag = readTag();
            if (tag != expectedTag) {
                throw CryptoException.invalidKey(null);
            }
            int len = readLength();
            require(pos + len <= limit);
            DerParser child = new DerParser(buf, pos, pos + len);
            pos += len;
            return child;
        }

        private int readTag() {
            require(pos < limit);
            return buf[pos++] & 0xFF;
        }

        private int readLength() {
            require(pos < limit);
            int first = buf[pos++] & 0xFF;
            if ((first & 0x80) == 0) {
                return first;
            }
            int count = first & 0x7F;
            if (count == 0 || count > 4) {
                throw CryptoException.invalidKey(null);
            }
            require(pos + count <= limit);
            long length = 0;
            for (int i = 0; i < count; i++) {
                length = (length << 8) | (buf[pos++] & 0xFF);
            }
            if (length < 0 || length > Integer.MAX_VALUE) {
                throw CryptoException.invalidKey(null);
            }
            return (int) length;
        }

        private static void require(boolean condition) {
            if (!condition) {
                throw CryptoException.invalidKey(null);
            }
        }
    }
}
