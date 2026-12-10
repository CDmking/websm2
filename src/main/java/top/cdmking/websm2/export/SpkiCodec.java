package top.cdmking.websm2.export;

import top.cdmking.websm2.crypto.CryptoException;
import top.cdmking.websm2.vault.VaultCrypto;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Objects;

/**
 * SM2 公钥的 X.509 SPKI 与 PKCS#8 编解码（计划 7.8 / 13.1）。
 * <p>
 * 本类完全基于 JDK + Kona 的 {@code SM3} 实现，不依赖 {@code crypto.Sm2KeyService}，负责：
 * <ul>
 *   <li>解析 SPKI DER，接受命名曲线 {@code sm2p256v1} 与显式曲线参数（必须与 SM2 参数一致）；</li>
 *   <li>接受未压缩点（{@code 04‖X‖Y}）与压缩点（{@code 02/03‖X}），统一规范化为
 *       91 字节的「命名曲线 + 未压缩点」SPKI；</li>
 *   <li>{@code keyId = hex(SM3(规范化 SPKI DER))}（小写）；</li>
 *   <li>解析 PKCS#8，取出 32 字节私钥标量，并按规范重新编码为 67 字节（Kona 格式不含公钥点）；</li>
 *   <li>由私钥标量计算公钥点（用于导入时校验公私钥是否匹配）。</li>
 * </ul>
 * 解析失败一律抛出 422 {@code CryptoException}，文案指明「公钥/私钥格式不可用」，不含原始字节。
 */
public final class SpkiCodec {

    // ---- DER / OID 常量 ----

    private static final int TAG_INTEGER = 0x02;
    private static final int TAG_BIT_STRING = 0x03;
    private static final int TAG_OCTET_STRING = 0x04;
    private static final int TAG_OID = 0x06;
    private static final int TAG_SEQUENCE = 0x30;
    private static final int TAG_CONTEXT_0 = 0xA0;
    private static final int TAG_CONTEXT_1 = 0xA1;

    private static final byte[] OID_EC_PUBLIC_KEY = {0x06, 0x07, 0x2A, (byte) 0x86, 0x48,
            (byte) 0xCE, 0x3D, 0x02, 0x01};
    private static final byte[] OID_SM2_P256V1 = {0x06, 0x08, 0x2A, (byte) 0x81, 0x1C,
            (byte) 0xCF, 0x55, 0x01, (byte) 0x82, 0x2D};
    private static final byte[] OID_PRIME_FIELD = {0x06, 0x07, 0x2A, (byte) 0x86, 0x48,
            (byte) 0xCE, 0x3D, 0x01, 0x01};

    // ---- SM2 曲线参数（GB/T 32918 / sm2p256v1） ----

    static final BigInteger P = new BigInteger(
            "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF", 16);
    static final BigInteger A = P.subtract(BigInteger.valueOf(3));
    static final BigInteger B = new BigInteger(
            "28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93", 16);
    static final BigInteger N = new BigInteger(
            "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123", 16);
    static final BigInteger GX = new BigInteger(
            "32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7", 16);
    static final BigInteger GY = new BigInteger(
            "BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0", 16);

    /** 规范化 SPKI 固定 91 字节（SM2 曲线）。 */
    public static final int CANONICAL_SPKI_BYTES = 91;

    /** 规范化 PKCS#8 固定 67 字节（Kona 1.0.25 实测）。 */
    public static final int CANONICAL_PKCS8_BYTES = 67;

    private SpkiCodec() {
    }

    // ---- 模型 ----

    /** 规范化后的公钥：SPKI DER + 公钥点。 */
    public record ParsedPublicKey(byte[] canonicalSpki, String keyId, BigInteger x, BigInteger y) {

        /** 公钥点是否相同（与 SPKI 编码无关）。 */
        public boolean samePoint(ParsedPublicKey other) {
            return other != null && x.equals(other.x) && y.equals(other.y);
        }
    }

    // ---- 公钥解析 / 规范化 ----

    /**
     * 解析 X.509 SPKI 并规范化；兼容压缩点与显式曲线参数。
     *
     * @throws CryptoException 422 {@code invalid_public_key}
     */
    public static ParsedPublicKey parse(byte[] spki) {
        if (spki == null || spki.length == 0) {
            throw invalidPublic("公钥内容为空");
        }
        Der outer = new Der(spki, "SPKI");
        byte[] spkiBody = outer.read(TAG_SEQUENCE, "SPKI 外层结构");
        if (!outer.atEnd()) {
            throw invalidPublic("SPKI 末尾存在多余字节");
        }

        Der body = new Der(spkiBody, "SPKI 内容");
        byte[] algorithm = body.read(TAG_SEQUENCE, "AlgorithmIdentifier");
        byte[] bitString = body.read(TAG_BIT_STRING, "subjectPublicKey");
        if (!body.atEnd()) {
            throw invalidPublic("SPKI 结构多余字段");
        }

        parseAlgorithmIdentifier(algorithm);
        BigInteger[] point = parseSubjectPublicKey(bitString);
        return buildParsed(point[0], point[1]);
    }

    /** 只返回规范化 SPKI DER。 */
    public static byte[] canonicalSpki(byte[] spki) {
        return parse(spki).canonicalSpki();
    }

    /** keyId = hex(SM3(规范化 SPKI DER))，小写。 */
    public static String keyId(byte[] spki) {
        return VaultCrypto.hex(VaultCrypto.sm3(canonicalSpki(spki)));
    }

    /** 比较两个 SPKI 的公钥点是否相同（编码不同也视为同一密钥）。 */
    public static boolean samePoint(byte[] spkiA, byte[] spkiB) {
        try {
            return parse(spkiA).samePoint(parse(spkiB));
        } catch (CryptoException e) {
            return false;
        }
    }

    /** 由公钥点构造规范化 SPKI（91 字节）。 */
    public static byte[] encodeSpki(BigInteger x, BigInteger y) {
        return buildParsed(x, y).canonicalSpki();
    }

    private static ParsedPublicKey buildParsed(BigInteger x, BigInteger y) {
        requireOnCurve(x, y);
        byte[] point = VaultCrypto.concat(new byte[] {0x04}, unsignedFixed(x, 32), unsignedFixed(y, 32));
        byte[] algorithm = tlv(TAG_SEQUENCE, VaultCrypto.concat(OID_EC_PUBLIC_KEY, OID_SM2_P256V1));
        byte[] bitString = tlv(TAG_BIT_STRING, VaultCrypto.concat(new byte[] {0x00}, point));
        byte[] canonical = tlv(TAG_SEQUENCE, VaultCrypto.concat(algorithm, bitString));
        String keyId = VaultCrypto.hex(VaultCrypto.sm3(canonical));
        return new ParsedPublicKey(canonical, keyId, x, y);
    }

    private static void parseAlgorithmIdentifier(byte[] algorithm) {
        Der alg = new Der(algorithm, "AlgorithmIdentifier");
        byte[] algorithmOid = alg.read(TAG_OID, "algorithm OID");
        if (!Arrays.equals(algorithmOid, oidContent(OID_EC_PUBLIC_KEY))) {
            throw invalidPublic("公钥算法不是 EC（SM2）");
        }
        int parametersTag = alg.tag();
        byte[] parameters = alg.content();
        if (parametersTag == TAG_OID) {
            if (!Arrays.equals(parameters, oidContent(OID_SM2_P256V1))) {
                throw invalidPublic("公钥曲线不是 sm2p256v1");
            }
        } else if (parametersTag == TAG_SEQUENCE) {
            parseExplicitCurveParameters(parameters);
        } else {
            throw invalidPublic("公钥曲线参数类型不受支持");
        }
        if (!alg.atEnd()) {
            throw invalidPublic("AlgorithmIdentifier 存在多余字段");
        }
    }

    /** 解析显式曲线参数并要求与 SM2 完全一致，随后统一改写为命名曲线。 */
    private static void parseExplicitCurveParameters(byte[] parameters) {
        Der curve = new Der(parameters, "显式曲线参数");
        byte[] versionValue = curve.read(TAG_INTEGER, "曲线版本");
        if (integer(versionValue).intValueExact() != 1) {
            throw invalidPublic("显式曲线版本不是 1");
        }
        byte[] fieldId = curve.read(TAG_SEQUENCE, "fieldID");
        Der field = new Der(fieldId, "fieldID");
        byte[] fieldType = field.read(TAG_OID, "fieldType OID");
        if (!Arrays.equals(fieldType, oidContent(OID_PRIME_FIELD))) {
            throw invalidPublic("只支持素域曲线");
        }
        BigInteger fieldPrime = integer(field.read(TAG_INTEGER, "field prime"));
        if (!P.equals(fieldPrime)) {
            throw invalidPublic("显式曲线素域参数不是 SM2");
        }
        if (!field.atEnd()) {
            throw invalidPublic("fieldID 存在多余字段");
        }

        byte[] curveSeq = curve.read(TAG_SEQUENCE, "curve 系数");
        Der coefficients = new Der(curveSeq, "curve 系数");
        BigInteger curveA = integer(coefficients.read(TAG_OCTET_STRING, "curve a"));
        BigInteger curveB = integer(coefficients.read(TAG_OCTET_STRING, "curve b"));
        if (!coefficients.atEnd()) {
            // 可选 seed BIT STRING，跳过即可
            coefficients.read(TAG_BIT_STRING, "curve seed");
        }
        if (!A.equals(curveA) || !B.equals(curveB)) {
            throw invalidPublic("显式曲线系数不是 SM2");
        }

        byte[] baseBytes = curve.read(TAG_OCTET_STRING, "base point");
        BigInteger[] base = decodePoint(baseBytes);
        BigInteger order = integer(curve.read(TAG_INTEGER, "order"));
        if (!GX.equals(base[0]) || !GY.equals(base[1])) {
            throw invalidPublic("显式曲线基点不是 SM2 基点");
        }
        if (!N.equals(order)) {
            throw invalidPublic("显式曲线阶不是 SM2 阶");
        }
        if (!curve.atEnd()) {
            curve.read(TAG_INTEGER, "cofactor");
        }
        if (!curve.atEnd()) {
            throw invalidPublic("显式曲线参数存在多余字段");
        }
    }

    /** BIT STRING：首字节必须是 0（无未用位），之后是点编码。 */
    private static BigInteger[] parseSubjectPublicKey(byte[] bitString) {
        if (bitString.length < 2) {
            throw invalidPublic("公钥位串长度不足");
        }
        if (bitString[0] != 0x00) {
            throw invalidPublic("公钥位串存在未用位");
        }
        BigInteger[] point = decodePoint(Arrays.copyOfRange(bitString, 1, bitString.length));
        requireOnCurve(point[0], point[1]);
        return point;
    }

    /** 解析 SEC1 点编码：未压缩 04‖X‖Y 或压缩 02/03‖X。 */
    private static BigInteger[] decodePoint(byte[] encoded) {
        if (encoded.length == 0) {
            throw invalidPublic("公钥点为空");
        }
        int prefix = encoded[0] & 0xFF;
        if (prefix == 0x00) {
            throw invalidPublic("不支持无穷远点");
        }
        if (prefix == 0x04) {
            if (encoded.length != 1 + 64) {
                throw invalidPublic("未压缩公钥点长度不是 65 字节");
            }
            BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 33));
            BigInteger y = new BigInteger(1, Arrays.copyOfRange(encoded, 33, 65));
            return new BigInteger[] {x, y};
        }
        if (prefix == 0x02 || prefix == 0x03) {
            if (encoded.length != 1 + 32) {
                throw invalidPublic("压缩公钥点长度不是 33 字节");
            }
            BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 33));
            BigInteger y = decompressY(x, prefix == 0x03);
            return new BigInteger[] {x, y};
        }
        throw invalidPublic("公钥点编码前缀不受支持");
    }

    /** 由 X 与奇偶性恢复 Y（SM2 的 p ≡ 3 mod 4，直接开方）。 */
    static BigInteger decompressY(BigInteger x, boolean odd) {
        if (x.signum() < 0 || x.compareTo(P) >= 0) {
            throw invalidPublic("压缩公钥 X 坐标超出曲线范围");
        }
        BigInteger rhs = x.multiply(x).multiply(x).add(A.multiply(x)).add(B).mod(P);
        BigInteger y = rhs.modPow(P.add(BigInteger.ONE).shiftRight(2), P);
        if (!y.multiply(y).mod(P).equals(rhs)) {
            throw invalidPublic("压缩公钥点不在 SM2 曲线上");
        }
        if (y.testBit(0) != odd) {
            y = P.subtract(y);
        }
        return y;
    }

    /** 点是否在 SM2 曲线上且非无穷远。 */
    public static void requireOnCurve(BigInteger x, BigInteger y) {
        Objects.requireNonNull(x, "x");
        Objects.requireNonNull(y, "y");
        if (x.signum() < 0 || x.compareTo(P) >= 0 || y.signum() < 0 || y.compareTo(P) >= 0) {
            throw invalidPublic("公钥点坐标超出曲线范围");
        }
        BigInteger left = y.multiply(y).mod(P);
        BigInteger right = x.multiply(x).multiply(x).add(A.multiply(x)).add(B).mod(P);
        if (!left.equals(right)) {
            throw invalidPublic("公钥点不在 SM2 曲线上");
        }
    }

    // ---- PKCS#8 ----

    /**
     * 解析 PKCS#8 并返回 32 字节私钥标量。
     *
     * @throws CryptoException 422 {@code invalid_private_key}
     */
    public static byte[] parsePkcs8Scalar(byte[] pkcs8) {
        if (pkcs8 == null || pkcs8.length == 0) {
            throw invalidPrivate("私钥内容为空");
        }
        Der outer = new Der(pkcs8, "PKCS#8");
        byte[] privateKeyInfo = outer.read(TAG_SEQUENCE, "PrivateKeyInfo");
        if (!outer.atEnd()) {
            throw invalidPrivate("PKCS#8 末尾存在多余字节");
        }
        Der info = new Der(privateKeyInfo, "PrivateKeyInfo 内容");
        info.read(TAG_INTEGER, "PKCS#8 版本");
        byte[] algorithm = info.read(TAG_SEQUENCE, "AlgorithmIdentifier");
        byte[] inner = info.read(TAG_OCTET_STRING, "ECPrivateKey");
        if (!info.atEnd()) {
            info.read(TAG_CONTEXT_0, "attributes");
        }
        if (!info.atEnd()) {
            throw invalidPrivate("PKCS#8 存在多余字段");
        }
        parseAlgorithmIdentifier(algorithm);
        return parseEcPrivateKey(inner);
    }

    /** ECPrivateKey（PKCS#8 内层）：version=1、OCTET STRING 私钥标量、可选 [0]/[1]。 */
    private static byte[] parseEcPrivateKey(byte[] inner) {
        Der ec = new Der(inner, "ECPrivateKey");
        byte[] ecBody = ec.read(TAG_SEQUENCE, "ECPrivateKey");
        if (!ec.atEnd()) {
            throw invalidPrivate("ECPrivateKey 存在多余字段");
        }
        Der body = new Der(ecBody, "ECPrivateKey 内容");
        byte[] version = body.read(TAG_INTEGER, "ECPrivateKey 版本");
        if (integer(version).intValueExact() != 1) {
            throw invalidPrivate("ECPrivateKey 版本不是 1");
        }
        byte[] scalar = body.read(TAG_OCTET_STRING, "私钥标量");
        if (!body.atEnd()) {
            int tag = body.tag();
            if (tag == TAG_CONTEXT_0) {
                body.content();
            } else {
                throw invalidPrivate("ECPrivateKey 缺少私钥标量");
            }
        }
        if (!body.atEnd()) {
            int tag = body.tag();
            if (tag == TAG_CONTEXT_1) {
                byte[] publicBits = body.rawElementContent();
                // [1] 公钥是可选的，与标量一致性由调用方通过 derived SPKI 校验
                if (publicBits.length < 2) {
                    throw invalidPrivate("ECPrivateKey 公钥字段非法");
                }
            } else {
                throw invalidPrivate("ECPrivateKey 存在多余字段");
            }
        }
        if (!body.atEnd()) {
            throw invalidPrivate("ECPrivateKey 存在多余字段");
        }
        BigInteger d = new BigInteger(1, scalar);
        if (d.signum() == 0 || d.compareTo(N) >= 0) {
            throw invalidPrivate("私钥标量超出 SM2 阶范围");
        }
        return unsignedFixed(d, 32);
    }

    /** 解析 PKCS#8 并重新编码为规范 67 字节（Kona 生成格式）。 */
    public static byte[] canonicalPkcs8(byte[] pkcs8) {
        return encodePkcs8(parsePkcs8Scalar(pkcs8));
    }

    /** 由 32 字节标量编码为规范 67 字节 PKCS#8。 */
    public static byte[] encodePkcs8(byte[] scalar32) {
        if (scalar32 == null || scalar32.length != 32) {
            throw invalidPrivate("私钥标量必须为 32 字节");
        }
        BigInteger d = new BigInteger(1, scalar32);
        if (d.signum() == 0 || d.compareTo(N) >= 0) {
            throw invalidPrivate("私钥标量超出 SM2 阶范围");
        }
        byte[] ecPrivateKey = tlv(TAG_SEQUENCE, VaultCrypto.concat(
                tlv(TAG_INTEGER, new byte[] {0x01}),
                tlv(TAG_OCTET_STRING, unsignedFixed(d, 32))));
        byte[] algorithm = tlv(TAG_SEQUENCE, VaultCrypto.concat(OID_EC_PUBLIC_KEY, OID_SM2_P256V1));
        byte[] outer = tlv(TAG_SEQUENCE, VaultCrypto.concat(
                tlv(TAG_INTEGER, new byte[] {0x00}),
                algorithm,
                tlv(TAG_OCTET_STRING, ecPrivateKey)));
        if (outer.length != CANONICAL_PKCS8_BYTES) {
            throw invalidPrivate("规范 PKCS#8 长度异常");
        }
        return outer;
    }

    /** 由 PKCS#8 私钥推导规范化 SPKI（用于校验公私钥是否匹配）。 */
    public static byte[] spkiFromPkcs8(byte[] pkcs8) {
        return spkiFromScalar(parsePkcs8Scalar(pkcs8));
    }

    /** 由 32 字节私钥标量计算公钥点并编码为规范化 SPKI。 */
    public static byte[] spkiFromScalar(byte[] scalar32) {
        if (scalar32 == null || scalar32.length != 32) {
            throw invalidPrivate("私钥标量必须为 32 字节");
        }
        BigInteger d = new BigInteger(1, scalar32);
        if (d.signum() == 0 || d.compareTo(N) >= 0) {
            throw invalidPrivate("私钥标量超出 SM2 阶范围");
        }
        BigInteger[] publicPoint = multiply(d, new BigInteger[] {GX, GY});
        requireOnCurve(publicPoint[0], publicPoint[1]);
        return encodeSpki(publicPoint[0], publicPoint[1]);
    }

    /** 公钥点是否为 SM2 曲线的无穷远点。 */
    static boolean isInfinity(BigInteger x, BigInteger y) {
        return x == null || y == null;
    }

    // ---- 椭圆曲线点运算（仿射坐标，仅用于导入校验） ----

    /** k·P（双倍-相加）。 */
    static BigInteger[] multiply(BigInteger k, BigInteger[] point) {
        if (k == null || k.signum() <= 0 || point == null) {
            throw invalidPrivate("私钥标量或基点非法");
        }
        BigInteger[] result = null;
        BigInteger[] addend = point;
        BigInteger remaining = k;
        while (remaining.signum() > 0) {
            if (remaining.testBit(0)) {
                result = add(result, addend);
            }
            addend = add(addend, addend);
            remaining = remaining.shiftRight(1);
        }
        if (result == null) {
            throw invalidPrivate("私钥标量导致无穷远点");
        }
        return result;
    }

    private static BigInteger[] add(BigInteger[] p, BigInteger[] q) {
        if (p == null) {
            return q;
        }
        if (q == null) {
            return p;
        }
        BigInteger x1 = p[0];
        BigInteger y1 = p[1];
        BigInteger x2 = q[0];
        BigInteger y2 = q[1];
        BigInteger lambda;
        if (x1.equals(x2)) {
            if (y1.add(y2).mod(P).signum() == 0) {
                return null;
            }
            lambda = x1.multiply(x1).multiply(BigInteger.valueOf(3)).add(A)
                    .multiply(y1.shiftLeft(1).modInverse(P)).mod(P);
        } else {
            lambda = y2.subtract(y1).multiply(x2.subtract(x1).modInverse(P)).mod(P);
        }
        BigInteger x3 = lambda.multiply(lambda).subtract(x1).subtract(x2).mod(P);
        BigInteger y3 = lambda.multiply(x1.subtract(x3)).subtract(y1).mod(P);
        return new BigInteger[] {x3, y3};
    }

    // ---- DER 工具 ----

    private static byte[] oidContent(byte[] fullOidTlv) {
        return Arrays.copyOfRange(fullOidTlv, 2, fullOidTlv.length);
    }

    private static BigInteger integer(byte[] content) {
        if (content.length == 0) {
            throw invalidDer("整数内容为空");
        }
        if (content.length > 1 && content[0] == (byte) 0x80) {
            throw invalidDer("只接受非负整数");
        }
        return new BigInteger(1, content);
    }

    private static byte[] unsignedFixed(BigInteger value, int length) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[length];
        if (raw.length > length) {
            if (raw.length != length + 1 || raw[0] != 0) {
                throw invalidDer("大整数超出固定长度");
            }
            System.arraycopy(raw, 1, out, 0, length);
        } else {
            System.arraycopy(raw, 0, out, length - raw.length, raw.length);
        }
        return out;
    }

    /** 构造 DER TLV（长度使用确定性长度编码）。 */
    static byte[] tlv(int tag, byte[] content) {
        byte[] length;
        if (content.length < 0x80) {
            length = new byte[] {(byte) content.length};
        } else if (content.length < 0x100) {
            length = new byte[] {(byte) 0x81, (byte) content.length};
        } else if (content.length < 0x10000) {
            length = new byte[] {(byte) 0x82, (byte) (content.length >>> 8), (byte) content.length};
        } else {
            throw invalidDer("DER 长度过大");
        }
        return VaultCrypto.concat(new byte[] {(byte) tag}, length, content);
    }

    private static CryptoException invalidPublic(String message) {
        return CryptoException.of("invalid_public_key", "公钥格式不可用", message);
    }

    private static CryptoException invalidPrivate(String message) {
        return CryptoException.of("invalid_private_key", "私钥格式不可用", message);
    }

    private static CryptoException invalidDer(String message) {
        return CryptoException.of("invalid_der", "密钥编码不可用", message);
    }

    /** 极简 DER 读取器：只接受确定长度、单字节标签；所有读取都做边界检查。 */
    static final class Der {
        private final byte[] data;
        private final int end;
        private final String label;
        private int position;

        Der(byte[] data, String label) {
            this(data, 0, data.length, label);
        }

        private Der(byte[] data, int start, int end, String label) {
            this.data = data;
            this.position = start;
            this.end = end;
            this.label = label;
        }

        boolean atEnd() {
            return position == end;
        }

        int tag() {
            if (position >= end) {
                throw invalidDer(label + " 提前结束");
            }
            int tag = data[position] & 0xFF;
            if ((tag & 0x1F) == 0x1F) {
                throw invalidDer(label + " 使用了多字节标签");
            }
            return tag;
        }

        /** 读取一个 TLV 并返回内容字节。 */
        byte[] read(int expectedTag, String field) {
            int actualTag = tag();
            if (actualTag != expectedTag) {
                throw invalidDer(label + " 的 " + field + " 标签不是 0x"
                        + Integer.toHexString(expectedTag));
            }
            return content();
        }

        /** 读取当前 TLV 的内容并前进。 */
        byte[] content() {
            int tag = tag();
            int length = length();
            if (position + length > end) {
                throw invalidDer(label + " 长度越界");
            }
            byte[] out = Arrays.copyOfRange(data, position, position + length);
            position += length;
            return out;
        }

        /** 读取当前 TLV 的原始内容（用于可选 [1] 公钥位串）。 */
        byte[] rawElementContent() {
            return content();
        }

        private int length() {
            position++;
            if (position >= end) {
                throw invalidDer(label + " 缺少长度字段");
            }
            int first = data[position++] & 0xFF;
            if (first == 0x80) {
                throw invalidDer(label + " 使用了不定长度编码");
            }
            if (first < 0x80) {
                return first;
            }
            int count = first & 0x7F;
            if (count > 2) {
                throw invalidDer(label + " 长度字段过长");
            }
            if (position + count > end) {
                throw invalidDer(label + " 长度字段越界");
            }
            int length = 0;
            for (int i = 0; i < count; i++) {
                length = (length << 8) | (data[position++] & 0xFF);
            }
            return length;
        }
    }
}
