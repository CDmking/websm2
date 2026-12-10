package top.cdmking.websm2.format;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;

/**
 * WSM2 header（计划 8.2），不可变；{@link #rawBytes()} 同时作为签名输入与每块 AAD 的前缀。
 *
 * <pre>
 * magic "WSM2" (4B) | version (1B) | flags (1B) | headerLen (4B) | mode (1B)
 * recipientKeyId (32B) | sm2IdLen (1B) | sm2Id | wrappedKeyLen (2B) | wrappedKey
 * ivBase (8B) | chunkSize (4B) | plainSize (8B) | chunkCount (4B)
 * </pre>
 */
public final class ContainerHeader {

    private final int version;
    private final int flags;
    private final int mode;
    private final String recipientKeyId;
    private final byte[] sm2Id;
    private final byte[] wrappedKey;
    private final byte[] ivBase;
    private final int chunkSize;
    private final long plainSize;
    private final int chunkCount;
    private final byte[] raw;

    private ContainerHeader(int version, int flags, int mode, String recipientKeyId, byte[] sm2Id,
                            byte[] wrappedKey, byte[] ivBase, int chunkSize, long plainSize,
                            int chunkCount, byte[] raw) {
        this.version = version;
        this.flags = flags;
        this.mode = mode;
        this.recipientKeyId = recipientKeyId;
        this.sm2Id = copy(sm2Id);
        this.wrappedKey = copy(wrappedKey);
        this.ivBase = copy(ivBase);
        this.chunkSize = chunkSize;
        this.plainSize = plainSize;
        this.chunkCount = chunkCount;
        this.raw = copy(raw);
    }

    /**
     * 创建带签名的 v1 容器头；chunkCount 由 plainSize/chunkSize 推导，避免调用方填错。
     */
    public static ContainerHeader create(String recipientKeyId, byte[] wrappedKey, byte[] ivBase,
                                         int chunkSize, long plainSize) {
        int count = ContainerLimits.expectedChunkCount(plainSize, chunkSize);
        return create(recipientKeyId, wrappedKey, ivBase, chunkSize, plainSize, count,
                ContainerLimits.VERSION, ContainerLimits.FLAG_SIGNED, ContainerLimits.MODE_SM2,
                ContainerLimits.DEFAULT_SM2_ID);
    }

    /** 上层需要构造测试向量/异常场景时使用；所有字段都会做边界校验。 */
    public static ContainerHeader create(String recipientKeyId, byte[] wrappedKey, byte[] ivBase,
                                         int chunkSize, long plainSize, int chunkCount,
                                         int version, int flags, int mode, byte[] sm2Id) {
        String keyId = normalizeHex(recipientKeyId, 32);
        if (wrappedKey == null || wrappedKey.length < 1 || wrappedKey.length > ContainerLimits.MAX_WRAPPED) {
            throw ContainerException.fieldInvalid("wrappedKeyLen");
        }
        if (ivBase == null || ivBase.length != 8) {
            throw ContainerException.fieldInvalid("ivBase");
        }
        if (chunkSize < ContainerLimits.MIN_CHUNK || chunkSize > ContainerLimits.MAX_CHUNK) {
            throw ContainerException.fieldInvalid("chunkSize");
        }
        if (plainSize < 0) {
            throw ContainerException.fieldInvalid("plainSize");
        }
        if (sm2Id == null || sm2Id.length != ContainerLimits.SM2_ID_LEN
                || !Arrays.equals(sm2Id, ContainerLimits.DEFAULT_SM2_ID)) {
            throw ContainerException.fieldInvalid("sm2Id");
        }
        int expected = ContainerLimits.expectedChunkCount(plainSize, chunkSize);
        if (chunkCount != expected) {
            throw ContainerException.fieldInvalid("chunkCount");
        }
        if (version != ContainerLimits.VERSION) {
            throw ContainerException.newerVersion(version);
        }
        if ((flags & ~ContainerLimits.FLAG_SIGNED) != 0) {
            throw ContainerException.fieldInvalid("flags");
        }
        if (mode != ContainerLimits.MODE_SM2) {
            throw ContainerException.fieldInvalid("mode");
        }
        int headerLen = ContainerLimits.HEADER_FIXED + wrappedKey.length;
        if (headerLen > ContainerLimits.MAX_HEADER) {
            throw ContainerException.fieldInvalid("headerLen");
        }
        ByteBuffer buf = ByteBuffer.allocate(headerLen).order(ByteOrder.BIG_ENDIAN);
        buf.put(ContainerLimits.MAGIC);
        buf.put((byte) version);
        buf.put((byte) flags);
        buf.putInt(headerLen);
        buf.put((byte) mode);
        buf.put(hexBytes(keyId, 32));
        buf.put((byte) sm2Id.length);
        buf.put(sm2Id);
        buf.putShort((short) wrappedKey.length);
        buf.put(wrappedKey);
        buf.put(ivBase);
        buf.putInt(chunkSize);
        buf.putLong(plainSize);
        buf.putInt(chunkCount);
        byte[] raw = buf.array();
        return new ContainerHeader(version, flags, mode, keyId, sm2Id, wrappedKey, ivBase,
                chunkSize, plainSize, chunkCount, raw);
    }

    /**
     * 解析恰好 {@code headerLen} 字节的 header；declared headerLen 必须等于 raw 长度。
     */
    public static ContainerHeader decode(byte[] raw) {
        if (raw == null || raw.length < ContainerLimits.MAGIC_LENGTH) {
            throw ContainerException.notContainer();
        }
        for (int i = 0; i < ContainerLimits.MAGIC_LENGTH; i++) {
            if (raw[i] != ContainerLimits.MAGIC[i]) {
                throw ContainerException.notContainer();
            }
        }
        if (raw.length < 10) {
            throw ContainerException.truncated();
        }
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
        buf.position(4);
        int version = buf.get() & 0xFF;
        if (version > ContainerLimits.VERSION) {
            throw ContainerException.newerVersion(version);
        }
        if (version != ContainerLimits.VERSION) {
            throw ContainerException.fieldInvalid("version");
        }
        int flags = buf.get() & 0xFF;
        if ((flags & ~ContainerLimits.FLAG_SIGNED) != 0) {
            throw ContainerException.fieldInvalid("flags");
        }
        int headerLen = buf.getInt();
        if (headerLen < ContainerLimits.MIN_HEADER || headerLen > ContainerLimits.MAX_HEADER) {
            throw ContainerException.fieldInvalid("headerLen");
        }
        if (headerLen != raw.length) {
            throw ContainerException.fieldInvalid("headerLen");
        }
        try {
            int mode = buf.get() & 0xFF;
            if (mode != ContainerLimits.MODE_SM2) {
                throw ContainerException.fieldInvalid("mode");
            }
            String keyId = HexFormat.of().formatHex(read(buf, 32));
            int sm2IdLen = buf.get() & 0xFF;
            if (sm2IdLen != ContainerLimits.SM2_ID_LEN) {
                throw ContainerException.fieldInvalid("sm2IdLen");
            }
            byte[] sm2Id = read(buf, sm2IdLen);
            if (!Arrays.equals(sm2Id, ContainerLimits.DEFAULT_SM2_ID)) {
                throw ContainerException.fieldInvalid("sm2Id");
            }
            requireRemaining(buf, 2);
            int wrappedLen = buf.getShort() & 0xFFFF;
            if (wrappedLen < 1 || wrappedLen > ContainerLimits.MAX_WRAPPED) {
                throw ContainerException.fieldInvalid("wrappedKeyLen");
            }
            requireRemaining(buf, wrappedLen);
            byte[] wrappedKey = read(buf, wrappedLen);
            byte[] ivBase = read(buf, 8);
            int chunkSize = buf.getInt();
            if (chunkSize < ContainerLimits.MIN_CHUNK || chunkSize > ContainerLimits.MAX_CHUNK) {
                throw ContainerException.fieldInvalid("chunkSize");
            }
            long plainSize = buf.getLong();
            if (plainSize < 0) {
                throw ContainerException.fieldInvalid("plainSize");
            }
            requireRemaining(buf, 4);
            long chunkCountLong = Integer.toUnsignedLong(buf.getInt());
            if (chunkCountLong > Integer.MAX_VALUE) {
                throw ContainerException.fieldInvalid("chunkCount");
            }
            int chunkCount = (int) chunkCountLong;
            int expected = ContainerLimits.expectedChunkCount(plainSize, chunkSize);
            if (chunkCount != expected) {
                throw ContainerException.fieldInvalid("chunkCount");
            }
            if (buf.hasRemaining()) {
                throw ContainerException.fieldInvalid("headerLen");
            }
            return new ContainerHeader(version, flags, mode, keyId, sm2Id, wrappedKey, ivBase,
                    chunkSize, plainSize, chunkCount, raw);
        } catch (ContainerException e) {
            throw e;
        } catch (RuntimeException e) {
            throw ContainerException.fieldInvalid("header");
        }
    }

    public byte[] encode() {
        return copy(raw);
    }

    public int headerLen() {
        return raw.length;
    }

    public int version() {
        return version;
    }

    public int flags() {
        return flags;
    }

    public boolean signaturePresent() {
        return (flags & ContainerLimits.FLAG_SIGNED) != 0;
    }

    public int mode() {
        return mode;
    }

    public String recipientKeyId() {
        return recipientKeyId;
    }

    public byte[] sm2Id() {
        return copy(sm2Id);
    }

    public byte[] wrappedKey() {
        return copy(wrappedKey);
    }

    public byte[] ivBase() {
        return copy(ivBase);
    }

    public int chunkSize() {
        return chunkSize;
    }

    public long plainSize() {
        return plainSize;
    }

    public int chunkCount() {
        return chunkCount;
    }

    public byte[] rawBytes() {
        return copy(raw);
    }

    /** 当前分块的期望明文字节数（最后一个分块可能更短；空文件第 0 块为 0）。 */
    public int expectedPlainLength(int chunkIndex) {
        if (chunkIndex < 0 || chunkIndex >= chunkCount) {
            throw ContainerException.fieldInvalid("chunkIndex");
        }
        long offset = (long) chunkIndex * chunkSize;
        long remaining = plainSize - offset;
        return (int) Math.min(chunkSize, Math.max(0, remaining));
    }

    private static void requireRemaining(ByteBuffer buf, int count) {
        if (buf.remaining() < count) {
            throw ContainerException.truncated();
        }
    }

    private static byte[] read(ByteBuffer buf, int count) {
        requireRemaining(buf, count);
        byte[] out = new byte[count];
        buf.get(out);
        return out;
    }

    private static String normalizeHex(String value, int bytes) {
        if (value == null || value.length() != bytes * 2) {
            throw ContainerException.fieldInvalid("keyId");
        }
        try {
            HexFormat.of().parseHex(value);
        } catch (IllegalArgumentException e) {
            throw ContainerException.fieldInvalid("keyId");
        }
        return value.toLowerCase(Locale.ROOT);
    }

    private static byte[] hexBytes(String value, int bytes) {
        return HexFormat.of().parseHex(normalizeHex(value, bytes));
    }

    private static byte[] copy(byte[] value) {
        return value == null ? new byte[0] : value.clone();
    }
}
