package top.cdmking.websm2.vault;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * WSK1 密钥库二进制格式（计划 7.3）。
 * <p>
 * 文件 = 48 字节头 + N 条记录 + 65 字节尾部；多字节整数一律大端：
 * <pre>
 * 头：magic "WSK1" | version u8 | flags u8(bit0=有MAC) | kdfAlg u8 | reserved u8 |
 *     kdfIterations u32 | kdfSalt 16B | generation u64 | recordCount u32 | reserved 8B
 * 记录：recordLen u32 | recordId 16B | type u8 | usageMask u8 | trust u8 | reserved u8 |
 *       keyId 32B | createdAt i64 | updatedAt i64 | privSalt 16B |
 *       aliasLen u16 + alias(UTF-8) | noteLen u16 + note(UTF-8) |
 *       spkiLen u16 + SPKI DER | privLen u16 + privBlob
 * 尾：macAlg u8 = 1 | structureHash 32B = SM3(头+全部记录) |
 *     fileMac 32B = HMAC-SM3(macKey, 头+全部记录+macAlg+structureHash)
 * </pre>
 * 解析一律先校验长度再分配内存，禁止负长度/越界/整数溢出；
 * 结构摘要与 MAC 的都比较使用 {@link MessageDigest#isEqual(byte[], byte[])}。
 * <p>
 * 结构解析（{@link #parse(byte[])}）不需要口令：只校验字段合法性与 {@code structureHash}，
 * 用于区分「结构损坏 → CORRUPT」与「口令/MAC 不匹配 → vault_unlock_failed」。
 */
public final class VaultFormat {

    public static final byte[] MAGIC = {'W', 'S', 'K', '1'};
    public static final int CURRENT_VERSION = 1;
    public static final int HEADER_SIZE = 48;
    public static final int MAX_FILE_BYTES = 16 * 1024 * 1024;
    public static final int MAX_RECORDS = 4096;
    public static final int MAX_RECORD_LEN = 65535;
    public static final int MAX_ALIAS_CODE_POINTS = 64;
    public static final int MAX_NOTE_CODE_POINTS = 256;
    public static final int MIN_KDF_ITERATIONS = 100_000;
    public static final int MAX_KDF_ITERATIONS = 2_000_000;
    public static final int DEFAULT_KDF_ITERATIONS = 200_000;

    public static final int KDF_ALG_PBKDF2_HMAC_SM3 = 1;
    public static final int MAC_ALG_HMAC_SM3 = 1;
    public static final int FLAG_HAS_MAC = 0x01;

    public static final int KDF_SALT_BYTES = 16;
    public static final int PRIV_SALT_BYTES = 16;
    public static final int KEY_ID_BYTES = VaultCrypto.SM3_BYTES;
    public static final int RECORD_ID_BYTES = 16;

    /** 固定字段占用：recordId/type/usageMask/trust/reserved/keyId/createdAt/updatedAt/privSalt。 */
    private static final int RECORD_FIXED_BYTES = 16 + 1 + 1 + 1 + 1 + KEY_ID_BYTES + 8 + 8 + 16;

    /** 最小记录体：固定字段 + 四段长度前缀 + 最小载荷（alias≥1B、spki≥1B）。 */
    private static final int MIN_RECORD_BODY = RECORD_FIXED_BYTES + (2 + 1) + (2 + 0) + (2 + 1) + (2 + 0);

    /** 尾部固定长度：macAlg(1) + structureHash(32) + fileMac(32)。 */
    public static final int TAIL_BYTES = 1 + VaultCrypto.SM3_BYTES + VaultCrypto.MAC_KEY_BYTES;

    /** 最小合法文件长度：空库。 */
    public static final int MIN_FILE_BYTES = HEADER_SIZE + TAIL_BYTES;

    private VaultFormat() {
    }

    // ---- 结构模型 ----

    /** 48 字节头。 */
    public record Header(int version, int flags, int kdfAlg, int kdfIterations,
                         byte[] kdfSalt, long generation, int recordCount) {
    }

    /**
     * 解析结果。
     *
     * @param raw            原始文件字节（保留以便零拷贝校验 MAC）
     * @param bodyEnd        记录区结束偏移（尾部起点）
     * @param structureHash  文件中保存的 structureHash
     * @param fileMac        文件中保存的 fileMac
     */
    public record Contents(Header header, List<KeyRecord> records, byte[] raw, int bodyEnd,
                           byte[] structureHash, byte[] fileMac) {

        /** fileMac 覆盖的字节：{@code raw[0, raw.length-32)}（头+记录+macAlg+structureHash）。 */
        public byte[] signedBytes() {
            return Arrays.copyOfRange(raw, 0, raw.length - VaultCrypto.MAC_KEY_BYTES);
        }
    }

    /** 结构解析失败；{@code state} 只会是 {@code CORRUPT} 或 {@code NEWER_VERSION}。 */
    public static final class FormatException extends RuntimeException {
        private final VaultFileState state;

        private FormatException(VaultFileState state, String message) {
            super(message);
            this.state = state;
        }

        public VaultFileState state() {
            return state;
        }
    }

    // ---- 解析 ----

    /**
     * 解析 WSK1 结构并校验 {@code structureHash}；不需要口令、不验 MAC。
     *
     * @throws FormatException 结构非法（{@link VaultFileState#CORRUPT}）或版本过新
     *                         （{@link VaultFileState#NEWER_VERSION}）
     */
    public static Contents parse(byte[] raw) {
        if (raw == null || raw.length < MIN_FILE_BYTES) {
            throw corrupt("文件长度不足，不是完整的 WSK1 密钥库");
        }
        if (raw.length > MAX_FILE_BYTES) {
            throw corrupt("密钥库文件超过 16 MiB 上限");
        }
        if (!magicMatches(raw)) {
            throw corrupt("文件标识不是 WSK1");
        }
        int version = raw[4] & 0xFF;
        if (version > CURRENT_VERSION) {
            throw new FormatException(VaultFileState.NEWER_VERSION, "密钥库版本高于当前支持");
        }
        if (version != CURRENT_VERSION) {
            throw corrupt("不支持的密钥库版本：" + version);
        }
        int flags = raw[5] & 0xFF;
        if ((flags & FLAG_HAS_MAC) == 0 || (flags & ~FLAG_HAS_MAC) != 0) {
            throw corrupt("头部 flags 非法");
        }
        if ((raw[6] & 0xFF) != KDF_ALG_PBKDF2_HMAC_SM3) {
            throw corrupt("不支持的 kdfAlg");
        }
        if ((raw[7] & 0xFF) != 0) {
            throw corrupt("头部保留字节非 0");
        }
        int iterations = readU32(raw, 8);
        if (iterations < MIN_KDF_ITERATIONS || iterations > MAX_KDF_ITERATIONS) {
            throw corrupt("PBKDF2 迭代次数超出允许范围");
        }
        byte[] salt = readBytes(raw, 12, KDF_SALT_BYTES);
        long generation = readU64(raw, 28);
        if (generation < 0) {
            throw corrupt("generation 超出范围");
        }
        int recordCount = readU32(raw, 36);
        if (recordCount < 0 || recordCount > MAX_RECORDS) {
            throw corrupt("记录数超过上限");
        }
        for (int i = 40; i < HEADER_SIZE; i++) {
            if (raw[i] != 0) {
                throw corrupt("头部保留字节非 0");
            }
        }

        List<KeyRecord> records = new ArrayList<>(recordCount);
        Set<UUID> recordIds = new HashSet<>();
        Set<String> keyIds = new HashSet<>();
        Set<String> aliases = new HashSet<>();

        int position = HEADER_SIZE;
        for (int index = 0; index < recordCount; index++) {
            if (position + 4 > raw.length) {
                throw corrupt("记录长度字段越界");
            }
            int recordLen = readU32(raw, position);
            position += 4;
            if (recordLen < MIN_RECORD_BODY || recordLen > MAX_RECORD_LEN) {
                throw corrupt("记录长度非法");
            }
            if ((long) position + recordLen > raw.length) {
                throw corrupt("记录长度超出文件范围");
            }
            KeyRecord record = parseRecord(raw, position, position + recordLen);
            position += recordLen;

            if (!recordIds.add(record.recordId())) {
                throw corrupt("记录 recordId 重复");
            }
            if (!keyIds.add(record.keyId().toLowerCase(Locale.ROOT))) {
                throw corrupt("记录 keyId 重复");
            }
            if (!aliases.add(aliasKey(record.alias()))) {
                throw corrupt("记录别名重复");
            }
            records.add(record);
        }

        int bodyEnd = position;
        if (raw.length - bodyEnd != TAIL_BYTES) {
            throw corrupt("记录区之后存在多余或缺失的字节");
        }
        if ((raw[bodyEnd] & 0xFF) != MAC_ALG_HMAC_SM3) {
            throw corrupt("不支持的 macAlg");
        }
        byte[] structureHash = readBytes(raw, bodyEnd + 1, VaultCrypto.SM3_BYTES);
        byte[] fileMac = readBytes(raw, bodyEnd + 1 + VaultCrypto.SM3_BYTES, VaultCrypto.MAC_KEY_BYTES);
        byte[] computed = VaultCrypto.sm3(raw, 0, bodyEnd);
        if (!MessageDigest.isEqual(computed, structureHash)) {
            throw corrupt("结构摘要 structureHash 不匹配");
        }

        Header header = new Header(version, flags, KDF_ALG_PBKDF2_HMAC_SM3, iterations, salt,
                generation, recordCount);
        return new Contents(header, List.copyOf(records), raw, bodyEnd, structureHash, fileMac);
    }

    private static boolean magicMatches(byte[] raw) {
        for (int i = 0; i < MAGIC.length; i++) {
            if (raw[i] != MAGIC[i]) {
                return false;
            }
        }
        return true;
    }

    /** 解析单条记录；所有读取先做边界检查。 */
    private static KeyRecord parseRecord(byte[] raw, int start, int end) {
        Cursor cursor = new Cursor(raw, start, end);
        byte[] recordIdBytes = cursor.bytes(RECORD_ID_BYTES, "recordId");
        int typeCode = cursor.u8("type");
        int usageMask = cursor.u8("usageMask");
        int trustCode = cursor.u8("trust");
        if (cursor.u8("reserved") != 0) {
            throw corrupt("记录保留字节非 0");
        }
        byte[] keyIdBytes = cursor.bytes(KEY_ID_BYTES, "keyId");
        long createdAt = cursor.i64("createdAt");
        long updatedAt = cursor.i64("updatedAt");
        byte[] privSalt = cursor.bytes(PRIV_SALT_BYTES, "privSalt");

        String alias = decodeText(cursor.prefixed(2, "alias"), "别名",
                VaultFormat.MAX_ALIAS_CODE_POINTS, true, 1, "别名");
        String note = decodeText(cursor.prefixed(2, "note"), "备注",
                VaultFormat.MAX_NOTE_CODE_POINTS, false, 0, "备注");
        byte[] spki = cursor.prefixed(2, "spki");
        byte[] privBlob = cursor.prefixed(2, "privBlob");
        if (!cursor.atEnd()) {
            throw corrupt("记录体存在未解析的尾部字节");
        }

        KeyType type = KeyType.of(typeCode);
        if (type == null) {
            throw corrupt("未知的记录类型");
        }
        if ((usageMask & ~Usage.ALL) != 0) {
            throw corrupt("usageMask 超出低 4 位");
        }
        TrustState trust = TrustState.of(trustCode);
        if (trust == null) {
            throw corrupt("未知的信任状态");
        }
        if (spki.length == 0) {
            throw corrupt("记录缺少公钥 SPKI");
        }
        String keyId = VaultCrypto.hex(keyIdBytes);
        if (!keyId.equals(VaultCrypto.hex(VaultCrypto.sm3(spki)))) {
            throw corrupt("keyId 与 SPKI 不一致");
        }
        if (type == KeyType.KEYPAIR) {
            if (privBlob.length == 0) {
                throw corrupt("密钥对记录缺少私钥密文");
            }
            if (privBlob.length < VaultCrypto.IV_BYTES + VaultCrypto.TAG_BYTES + 1) {
                throw corrupt("私钥密文长度非法");
            }
        } else {
            if (privBlob.length != 0) {
                throw corrupt("公钥记录不应包含私钥密文");
            }
            if (!allZero(privSalt)) {
                throw corrupt("公钥记录的 privSalt 必须全 0");
            }
        }

        KeyRecord record = new KeyRecord()
                .recordId(uuidFromBytes(recordIdBytes))
                .type(type)
                .usageMask(usageMask)
                .trust(trust)
                .keyId(keyId)
                .createdAt(createdAt)
                .updatedAt(updatedAt)
                .privSalt(privSalt)
                .alias(alias)
                .note(note)
                .spki(spki)
                .privBlob(privBlob);
        return record;
    }

    /** 变长字段：u16 字节长度 + 载荷。长度在分配前校验。 */
    private static byte[] prefixed(Cursor cursor, int lengthBytes, String field) {
        int length = cursor.u16(field + " 长度");
        return cursor.bytes(length, field);
    }

    private static boolean allZero(byte[] bytes) {
        for (byte b : bytes) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    // ---- 编码 ----

    /**
     * 编码完整 WSK1 文件（含 structureHash 与 fileMac）。
     * <p>
     * 所有字段在写盘前再次校验；只要有任何不合法就抛 {@link IllegalArgumentException}，
     * 调用方应在此期间保持旧的密钥库文件不变。
     */
    public static byte[] encode(Header header, List<KeyRecord> records, byte[] macKey) {
        Objects.requireNonNull(header, "header");
        Objects.requireNonNull(records, "records");
        Objects.requireNonNull(macKey, "macKey");
        if (header.version() != CURRENT_VERSION) {
            throw new IllegalArgumentException("只支持写出 WSK1 v1");
        }
        if ((header.flags() & ~FLAG_HAS_MAC) != 0) {
            throw new IllegalArgumentException("flags 只允许 bit0");
        }
        if (header.kdfAlg() != KDF_ALG_PBKDF2_HMAC_SM3) {
            throw new IllegalArgumentException("kdfAlg 只允许 PBKDF2-HMAC-SM3");
        }
        if (header.kdfIterations() < MIN_KDF_ITERATIONS || header.kdfIterations() > MAX_KDF_ITERATIONS) {
            throw new IllegalArgumentException("PBKDF2 迭代次数超出允许范围");
        }
        if (header.kdfSalt() == null || header.kdfSalt().length != KDF_SALT_BYTES) {
            throw new IllegalArgumentException("kdfSalt 必须为 16 字节");
        }
        if (header.generation() < 0) {
            throw new IllegalArgumentException("generation 不能为负数");
        }
        if (records.size() > MAX_RECORDS) {
            throw new IllegalArgumentException("记录数超过上限");
        }

        byte[] headerBytes = encodeHeader(header, records.size());
        ByteArrayOutputStream headAndRecords = new ByteArrayOutputStream(HEADER_SIZE + records.size() * 256);
        try {
            headAndRecords.write(headerBytes);
            for (KeyRecord record : records) {
                headAndRecords.write(encodeRecord(record));
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        byte[] body = headAndRecords.toByteArray();
        byte[] structureHash = VaultCrypto.sm3(body);
        byte[] macInput = VaultCrypto.concat(body, new byte[] {(byte) MAC_ALG_HMAC_SM3}, structureHash);
        byte[] fileMac = VaultCrypto.hmacSm3(macKey, macInput);
        byte[] file = VaultCrypto.concat(macInput, fileMac);
        if (file.length > MAX_FILE_BYTES) {
            throw new IllegalArgumentException("密钥库文件超过 16 MiB 上限");
        }
        return file;
    }

    private static byte[] encodeHeader(Header header, int recordCount) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(HEADER_SIZE);
        try {
            out.write(MAGIC);
            out.write(header.version() & 0xFF);
            out.write((header.flags() | FLAG_HAS_MAC) & 0xFF);
            out.write(header.kdfAlg() & 0xFF);
            out.write(0);
            writeU32(out, header.kdfIterations());
            out.write(header.kdfSalt());
            writeU64(out, header.generation());
            writeU32(out, recordCount);
            out.write(new byte[8]);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        byte[] bytes = out.toByteArray();
        if (bytes.length != HEADER_SIZE) {
            throw new IllegalStateException("头部长度异常");
        }
        return bytes;
    }

    private static byte[] encodeRecord(KeyRecord record) {
        validateRecord(record);
        byte[] recordIdBytes = uuidToBytes(record.recordId());
        byte[] keyIdBytes = VaultCrypto.unhex(record.keyId());
        byte[] aliasBytes = record.alias().getBytes(StandardCharsets.UTF_8);
        byte[] noteBytes = (record.note() == null ? "" : record.note()).getBytes(StandardCharsets.UTF_8);
        byte[] spki = record.spki();
        byte[] privBlob = record.privBlob() == null ? new byte[0] : record.privBlob();

        int bodyLength = RECORD_FIXED_BYTES
                + 2 + aliasBytes.length
                + 2 + noteBytes.length
                + 2 + spki.length
                + 2 + privBlob.length;
        if (bodyLength > MAX_RECORD_LEN) {
            throw new IllegalArgumentException("单条记录超过 65535 字节");
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream(bodyLength + 4);
        try {
            writeU32(out, bodyLength);
            out.write(recordIdBytes);
            out.write(record.type().code() & 0xFF);
            out.write(record.usageMask() & 0xFF);
            out.write(record.trust().code() & 0xFF);
            out.write(0);
            out.write(keyIdBytes);
            writeI64(out, record.createdAt());
            writeI64(out, record.updatedAt());
            out.write(record.privSalt());
            writeU16Prefixed(out, aliasBytes, "别名");
            writeU16Prefixed(out, noteBytes, "备注");
            writeU16Prefixed(out, spki, "SPKI");
            writeU16Prefixed(out, privBlob, "私钥密文");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return out.toByteArray();
    }

    private static void writeU16Prefixed(ByteArrayOutputStream out, byte[] bytes, String field) throws IOException {
        if (bytes.length > 0xFFFF) {
            throw new IllegalArgumentException(field + "超过 65535 字节");
        }
        out.write((bytes.length >>> 8) & 0xFF);
        out.write(bytes.length & 0xFF);
        out.write(bytes);
    }

    /** 写盘前的最后一道字段校验（用户输入错误在服务层已先拦截）。 */
    public static void validateRecord(KeyRecord record) {
        Objects.requireNonNull(record, "record");
        if (record.recordId() == null || record.recordId().version() != 4) {
            throw new IllegalArgumentException("recordId 必须是 UUIDv4");
        }
        if (record.type() == null) {
            throw new IllegalArgumentException("记录类型不能为空");
        }
        if ((record.usageMask() & ~Usage.ALL) != 0) {
            throw new IllegalArgumentException("usageMask 超出低 4 位");
        }
        if (record.trust() == null) {
            throw new IllegalArgumentException("信任状态不能为空");
        }
        byte[] keyIdBytes;
        try {
            keyIdBytes = VaultCrypto.unhex(record.keyId());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("keyId 必须是 32 字节十六进制", e);
        }
        if (keyIdBytes.length != KEY_ID_BYTES) {
            throw new IllegalArgumentException("keyId 必须是 32 字节十六进制");
        }
        if (record.privSalt() == null || record.privSalt().length != PRIV_SALT_BYTES) {
            throw new IllegalArgumentException("privSalt 必须为 16 字节");
        }
        validateAlias(record.alias());
        validateNote(record.note());
        byte[] spki = record.spki();
        if (spki == null || spki.length == 0) {
            throw new IllegalArgumentException("公钥 SPKI 不能为空");
        }
        if (spki.length > 0xFFFF) {
            throw new IllegalArgumentException("公钥 SPKI 超过 65535 字节");
        }
        if (!record.keyId().equalsIgnoreCase(VaultCrypto.hex(VaultCrypto.sm3(spki)))) {
            throw new IllegalArgumentException("keyId 必须等于 SM3(规范化 SPKI)");
        }
        byte[] privBlob = record.privBlob() == null ? new byte[0] : record.privBlob();
        if (record.type() == KeyType.KEYPAIR) {
            if (privBlob.length < VaultCrypto.IV_BYTES + VaultCrypto.TAG_BYTES + 1) {
                throw new IllegalArgumentException("密钥对记录的私钥密文长度非法");
            }
            if (privBlob.length > 0xFFFF) {
                throw new IllegalArgumentException("私钥密文超过 65535 字节");
            }
        } else {
            if (privBlob.length != 0) {
                throw new IllegalArgumentException("公钥记录不能包含私钥密文");
            }
            if (!allZero(record.privSalt())) {
                throw new IllegalArgumentException("公钥记录的 privSalt 必须全 0");
            }
        }
    }

    /** 别名规则：去掉首尾空白后 1..64 个字符、无控制字符。 */
    public static String normalizeAlias(String alias) {
        if (alias == null) {
            throw new IllegalArgumentException("别名不能为空");
        }
        String value = alias.strip();
        if (value.isEmpty()) {
            throw new IllegalArgumentException("别名不能为空");
        }
        int codePoints = value.codePointCount(0, value.length());
        if (codePoints > MAX_ALIAS_CODE_POINTS) {
            throw new IllegalArgumentException("别名最多 64 个字符");
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                throw new IllegalArgumentException("别名不能包含控制字符");
            }
        }
        return value;
    }

    /** 备注规则：0..256 个字符、不含 NUL。 */
    public static String normalizeNote(String note) {
        String value = note == null ? "" : note.strip();
        int codePoints = value.codePointCount(0, value.length());
        if (codePoints > MAX_NOTE_CODE_POINTS) {
            throw new IllegalArgumentException("备注最多 256 个字符");
        }
        if (value.indexOf('\u0000') >= 0) {
            throw new IllegalArgumentException("备注不能包含 NUL 字符");
        }
        return value;
    }

    private static void validateAlias(String alias) {
        String normalized;
        try {
            normalized = normalizeAlias(alias);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(e.getMessage());
        }
        if (!normalized.equals(alias)) {
            throw new IllegalArgumentException("别名不能有首尾空白");
        }
    }

    private static void validateNote(String note) {
        String value = note == null ? "" : note;
        if (!value.equals(normalizeNote(value))) {
            throw new IllegalArgumentException("备注不合法");
        }
    }

    /** 别名去重键：去首尾空白 + 忽略大小写。 */
    public static String aliasKey(String alias) {
        return alias == null ? "" : alias.strip().toLowerCase(Locale.ROOT);
    }

    // ---- MAC ----

    /** 使用会话内 macKey 校验 fileMac（常量时间）。 */
    public static boolean verifyMac(Contents contents, byte[] macKey) {
        Objects.requireNonNull(contents, "contents");
        Objects.requireNonNull(macKey, "macKey");
        byte[] expected = VaultCrypto.hmacSm3(macKey, contents.raw(), 0,
                contents.raw().length - VaultCrypto.MAC_KEY_BYTES);
        return MessageDigest.isEqual(expected, contents.fileMac());
    }

    // ---- 字节/文本工具 ----

    public static byte[] uuidToBytes(UUID uuid) {
        Objects.requireNonNull(uuid, "uuid");
        long msb = uuid.getMostSignificantBits();
        long lsb = uuid.getLeastSignificantBits();
        byte[] out = new byte[RECORD_ID_BYTES];
        for (int i = 0; i < 8; i++) {
            out[i] = (byte) (msb >>> (56 - 8 * i));
            out[8 + i] = (byte) (lsb >>> (56 - 8 * i));
        }
        return out;
    }

    public static UUID uuidFromBytes(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length != RECORD_ID_BYTES) {
            throw new IllegalArgumentException("recordId 必须为 16 字节");
        }
        long msb = 0;
        long lsb = 0;
        for (int i = 0; i < 8; i++) {
            msb = (msb << 8) | (bytes[i] & 0xFFL);
            lsb = (lsb << 8) | (bytes[8 + i] & 0xFFL);
        }
        return new UUID(msb, lsb);
    }

    /** keyId = hex(SM3(规范化 SPKI DER))，小写。 */
    public static String keyIdOfSpki(byte[] canonicalSpki) {
        return VaultCrypto.hex(VaultCrypto.sm3(canonicalSpki));
    }

    /** 记录级 AAD = recordId(16B) ‖ keyId(32B)。 */
    public static byte[] recordAad(KeyRecord record) {
        byte[] keyId = VaultCrypto.unhex(record.keyId());
        if (keyId.length != KEY_ID_BYTES) {
            throw new IllegalArgumentException("keyId 必须是 32 字节十六进制");
        }
        return VaultCrypto.recordAad(uuidToBytes(record.recordId()), keyId);
    }

    private static String decodeText(byte[] bytes, String field, int maxCodePoints,
                                     boolean singleLine, int minCodePoints, String label) {
        String text = new String(bytes, StandardCharsets.UTF_8);
        if (!Arrays.equals(text.getBytes(StandardCharsets.UTF_8), bytes)) {
            throw corrupt("字段 " + field + " 不是合法的 UTF-8");
        }
        int codePoints = text.codePointCount(0, text.length());
        if (codePoints < minCodePoints) {
            throw corrupt(field + "不能为空");
        }
        if (codePoints > maxCodePoints) {
            throw corrupt(field + "超出长度上限");
        }
        if (text.indexOf('\u0000') >= 0) {
            throw corrupt(field + "包含 NUL 字符");
        }
        if (singleLine) {
            for (int i = 0; i < text.length(); i++) {
                if (Character.isISOControl(text.charAt(i))) {
                    throw corrupt(field + "包含控制字符");
                }
            }
        }
        return text;
    }

    private static byte[] readBytes(byte[] raw, int offset, int length) {
        if (offset < 0 || length < 0 || offset + length > raw.length) {
            throw corrupt("字段越界");
        }
        return Arrays.copyOfRange(raw, offset, offset + length);
    }

    private static int readU32(byte[] raw, int offset) {
        if (offset < 0 || offset + 4 > raw.length) {
            throw corrupt("u32 字段越界");
        }
        return ((raw[offset] & 0xFF) << 24) | ((raw[offset + 1] & 0xFF) << 16)
                | ((raw[offset + 2] & 0xFF) << 8) | (raw[offset + 3] & 0xFF);
    }

    private static long readU64(byte[] raw, int offset) {
        if (offset < 0 || offset + 8 > raw.length) {
            throw corrupt("u64 字段越界");
        }
        long value = 0;
        for (int i = 0; i < 8; i++) {
            value = (value << 8) | (raw[offset + i] & 0xFFL);
        }
        return value;
    }

    private static void writeU32(ByteArrayOutputStream out, int value) throws IOException {
        out.write((value >>> 24) & 0xFF);
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    private static void writeU64(ByteArrayOutputStream out, long value) throws IOException {
        for (int i = 7; i >= 0; i--) {
            out.write((int) ((value >>> (8 * i)) & 0xFF));
        }
    }

    private static void writeI64(ByteArrayOutputStream out, long value) throws IOException {
        writeU64(out, value);
    }

    private static FormatException corrupt(String message) {
        return new FormatException(VaultFileState.CORRUPT, message);
    }

    /** 有界游标：每次读取都检查剩余长度，杜绝负长度/越界/溢出。 */
    private static final class Cursor {
        private final byte[] data;
        private final int end;
        private int position;

        private Cursor(byte[] data, int start, int end) {
            this.data = data;
            this.position = start;
            this.end = end;
        }

        private void require(int length, String field) {
            if (length < 0 || position + length < position || position + length > end) {
                throw corrupt("字段 " + field + " 越界");
            }
        }

        int u8(String field) {
            require(1, field);
            return data[position++] & 0xFF;
        }

        int u16(String field) {
            require(2, field);
            int value = ((data[position] & 0xFF) << 8) | (data[position + 1] & 0xFF);
            position += 2;
            return value;
        }

        long i64(String field) {
            require(8, field);
            long value = 0;
            for (int i = 0; i < 8; i++) {
                value = (value << 8) | (data[position + i] & 0xFFL);
            }
            position += 8;
            return value;
        }

        byte[] bytes(int length, String field) {
            require(length, field);
            byte[] out = Arrays.copyOfRange(data, position, position + length);
            position += length;
            return out;
        }

        byte[] prefixed(int lengthBytes, String field) {
            int length = lengthBytes == 2 ? u16(field + " 长度") : 0;
            return bytes(length, field);
        }

        boolean atEnd() {
            return position == end;
        }
    }
}
