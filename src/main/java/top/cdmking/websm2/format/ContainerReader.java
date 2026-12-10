package top.cdmking.websm2.format;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;

/**
 * 流式容器读取器：解析 header，逐块返回“密文‖tag”，全部读完后解析 footer 并校验精确 EOF。
 * <p>
 * 内存占用 = 一个分块（≤16 MiB），与文件大小无关。
 */
public final class ContainerReader implements AutoCloseable {

    private final InputStream in;
    private final ContainerHeader header;
    private int chunkIndex;
    private ContainerFooter footer;
    private boolean closed;

    private ContainerReader(InputStream in, ContainerHeader header) {
        this.in = in;
        this.header = header;
    }

    public static ContainerReader open(InputStream in) {
        if (in == null) {
            throw ContainerException.notContainer();
        }
        byte[] prefix = new byte[10];
        if (!readFully(in, prefix, 0, prefix.length)) {
            throw ContainerException.notContainer();
        }
        for (int i = 0; i < ContainerLimits.MAGIC_LENGTH; i++) {
            if (prefix[i] != ContainerLimits.MAGIC[i]) {
                throw ContainerException.notContainer();
            }
        }
        int headerLen = ByteBuffer.wrap(prefix, 6, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        if (headerLen < ContainerLimits.MIN_HEADER || headerLen > ContainerLimits.MAX_HEADER) {
            throw ContainerException.fieldInvalid("headerLen");
        }
        byte[] raw = new byte[headerLen];
        System.arraycopy(prefix, 0, raw, 0, prefix.length);
        if (!readFully(in, raw, prefix.length, headerLen - prefix.length)) {
            throw ContainerException.truncated();
        }
        ContainerHeader header = ContainerHeader.decode(raw);
        return new ContainerReader(in, header);
    }

    public ContainerHeader header() {
        return header;
    }

    /** 返回下一块的“密文‖16B tag”；全部分块读完返回 {@code null}（随后调用 footer()）。 */
    public byte[] nextChunkCipher() {
        if (footer != null) {
            return null;
        }
        if (chunkIndex >= header.chunkCount()) {
            return null;
        }
        int expectedPlain = header.expectedPlainLength(chunkIndex);
        int expectedLen = expectedPlain + ContainerLimits.TAG_BYTES;
        byte[] lenBytes = new byte[4];
        if (!readFully(in, lenBytes, 0, 4)) {
            throw ContainerException.truncated();
        }
        long declared = Integer.toUnsignedLong(ByteBuffer.wrap(lenBytes).order(ByteOrder.BIG_ENDIAN).getInt());
        if (declared != expectedLen) {
            throw ContainerException.chunkInvalid(
                    "第 " + chunkIndex + " 块 chunkLen=" + declared + " 期望=" + expectedLen);
        }
        if (declared > ContainerLimits.MAX_CHUNK + ContainerLimits.TAG_BYTES) {
            throw ContainerException.chunkInvalid("chunkLen 超过分块上限");
        }
        byte[] chunk = new byte[(int) declared];
        if (!readFully(in, chunk, 0, chunk.length)) {
            throw ContainerException.truncated();
        }
        chunkIndex++;
        return chunk;
    }

    /** 读完所有分块后解析 footer；footer 之后必须精确 EOF。 */
    public ContainerFooter footer() {
        if (footer != null) {
            return footer;
        }
        if (chunkIndex != header.chunkCount()) {
            throw ContainerException.fieldInvalid("尚未读完全部分块");
        }
        if (!header.signaturePresent()) {
            // v1 解密要求签名；无签名容器直接拒绝（不读取 footer）。
            if (readOneByte() != -1) {
                throw ContainerException.trailingData();
            }
            throw ContainerException.unsigned();
        }
        ByteBuffer footerBuf = ByteBuffer.allocate(ContainerLimits.MAX_FOOTER).order(ByteOrder.BIG_ENDIAN);
        footerBuf.put(readRequired(32));
        byte[] pubLenBytes = readRequired(2);
        int pubLen = ByteBuffer.wrap(pubLenBytes).order(ByteOrder.BIG_ENDIAN).getShort() & 0xFFFF;
        if (pubLen < 1 || pubLen > ContainerLimits.MAX_SIGNER_PUB) {
            throw ContainerException.fieldInvalid("signerPubLen");
        }
        footerBuf.put(pubLenBytes);
        footerBuf.put(readRequired(pubLen));
        byte[] sigLenBytes = readRequired(2);
        int sigLen = ByteBuffer.wrap(sigLenBytes).order(ByteOrder.BIG_ENDIAN).getShort() & 0xFFFF;
        if (sigLen < 8 || sigLen > ContainerLimits.MAX_SIGNATURE) {
            throw ContainerException.fieldInvalid("signatureLen");
        }
        footerBuf.put(sigLenBytes);
        footerBuf.put(readRequired(sigLen));
        if (readOneByte() != -1) {
            throw ContainerException.trailingData();
        }
        int footerLen = footerBuf.position();
        byte[] raw = new byte[footerLen];
        System.arraycopy(footerBuf.array(), 0, raw, 0, footerLen);
        footer = ContainerFooter.decode(raw);
        return footer;
    }

    /** 已成功读取的分块数（0 表示尚未读取）。 */
    public int chunkIndex() {
        return chunkIndex;
    }

    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            in.close();
        } catch (IOException ignored) {
            // 读取失败时的关闭异常不掩盖原始错误。
        }
    }

    private byte[] readRequired(int count) {
        byte[] out = new byte[count];
        if (!readFully(in, out, 0, count)) {
            throw ContainerException.truncated();
        }
        return out;
    }

    private int readOneByte() {
        try {
            return in.read();
        } catch (IOException e) {
            throw ContainerException.internal("container_read_failed", "读取密文失败",
                    "读取密文时发生磁盘错误。", e);
        }
    }

    private static boolean readFully(InputStream in, byte[] target, int offset, int length) {
        int read = 0;
        try {
            while (read < length) {
                int n = in.read(target, offset + read, length - read);
                if (n < 0) {
                    return false;
                }
                if (n == 0) {
                    continue;
                }
                read += n;
            }
            return true;
        } catch (IOException e) {
            throw ContainerException.internal("container_read_failed", "读取密文失败",
                    "读取密文时发生磁盘错误。", e);
        }
    }

}
