package top.cdmking.websm2.format;

/**
 * WSM2 容器字段上限与常量（计划 8.2 / 8.4）。所有多字节整数均为大端。
 */
public final class ContainerLimits {

    /** 分块大小范围 4 KiB–16 MiB，默认 1 MiB。 */
    public static final int MIN_CHUNK = 4096;
    public static final int MAX_CHUNK = 16 * 1024 * 1024;
    public static final int DEFAULT_CHUNK = 1024 * 1024;

    public static final int MAX_HEADER = 1024 * 1024;
    public static final int MAX_WRAPPED = 256;
    public static final int MAX_SIGNATURE = 256;
    public static final int MAX_SIGNER_PUB = 512;

    /** 文本输入上限：1 MiB UTF-8 字节（不是字符数）。 */
    public static final int MAX_TEXT_BYTES = 1024 * 1024;

    public static final int MAGIC_LENGTH = 4;
    public static final byte[] MAGIC = {'W', 'S', 'M', '2'};
    public static final int VERSION = 1;
    public static final int MODE_SM2 = 2;
    public static final int FLAG_SIGNED = 0x01;
    public static final int SM2_ID_LEN = 16;
    /** SM4-GCM 认证标签长度（每个分块末尾 16B）。 */
    public static final int TAG_BYTES = 16;
    /** SM2 默认 ID：1234567812345678。 */
    public static final byte[] DEFAULT_SM2_ID = {
            '1', '2', '3', '4', '5', '6', '7', '8', '1', '2', '3', '4', '5', '6', '7', '8'
    };

    /** 不含 wrappedKey 的固定头长度：86B。 */
    public static final int HEADER_FIXED = 86;
    /** 最短合法 header：固定头 + 1B wrappedKey。 */
    public static final int MIN_HEADER = HEADER_FIXED + 1;
    /** footer 最短/最长：32 + 2 + pub + 2 + signature。 */
    public static final int MIN_FOOTER = 32 + 2 + 1 + 2 + 8;
    public static final int MAX_FOOTER = 32 + 2 + MAX_SIGNER_PUB + 2 + MAX_SIGNATURE;

    /** 每个分块记录开销：4B chunkLen + 16B tag。 */
    public static final int CHUNK_OVERHEAD = 4 + 16;

    private ContainerLimits() {
    }

    /** 条件不满足时抛 ContainerException（code 使用调用方给定的公开错误码）。 */
    public static void require(boolean condition, String code, String message) {
        if (!condition) {
            throw ContainerException.of(code, message);
        }
    }

    /** ceil(plainSize / chunkSize)，空文件为 1；超过 int 表示无法在内存中分块计数。 */
    public static int expectedChunkCount(long plainSize, int chunkSize) {
        if (plainSize < 0 || chunkSize < MIN_CHUNK || chunkSize > MAX_CHUNK) {
            throw ContainerException.fieldInvalid("plainSize/chunkSize");
        }
        long count = plainSize / chunkSize;
        if (plainSize % chunkSize != 0) {
            count++;
        }
        if (count < 1) {
            count = 1;
        }
        if (count > Integer.MAX_VALUE) {
            throw ContainerException.fieldInvalid("chunkCount");
        }
        return (int) count;
    }
}
