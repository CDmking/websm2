package top.cdmking.websm2.format;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * 只读 header/footer 的预览器：不读取全部分块密文，使用
 * {@code footerOffset = headerLen + plainSize + 20*chunkCount} 定位 footer（计划 8.2）。
 */
public final class ContainerInspector {

    public ContainerPreview inspect(Path file) throws IOException {
        if (file == null || !Files.isRegularFile(file)) {
            throw ContainerException.notContainer();
        }
        try (SeekableByteChannel channel = Files.newByteChannel(file, StandardOpenOption.READ)) {
            long size = channel.size();
            if (size < 10) {
                throw ContainerException.notContainer();
            }
            channel.position(0);
            ContainerHeader header = readHeader(channel, size);
            long footerOffset = footerOffset(header);
            if (!header.signaturePresent()) {
                if (footerOffset > size) {
                    throw ContainerException.truncated();
                }
                if (footerOffset < size) {
                    throw ContainerException.trailingData();
                }
                return preview(header, null);
            }
            if (footerOffset >= size) {
                throw ContainerException.truncated();
            }
            long footerLen = size - footerOffset;
            if (footerLen < ContainerLimits.MIN_FOOTER) {
                throw ContainerException.truncated();
            }
            if (footerLen > ContainerLimits.MAX_FOOTER) {
                throw ContainerException.trailingData();
            }
            channel.position(footerOffset);
            byte[] footerRaw = new byte[(int) footerLen];
            readFully(channel, footerRaw, 0, footerRaw.length);
            ContainerFooter footer = ContainerFooter.decode(footerRaw);
            return preview(header, footer);
        }
    }

    public ContainerPreview inspect(byte[] container) {
        if (container == null || container.length < 10) {
            throw ContainerException.notContainer();
        }
        ContainerHeader header = decodeHeaderFromArray(container);
        long footerOffset = footerOffset(header);
        long size = container.length;
        if (!header.signaturePresent()) {
            if (footerOffset > size) {
                throw ContainerException.truncated();
            }
            if (footerOffset < size) {
                throw ContainerException.trailingData();
            }
            return preview(header, null);
        }
        if (footerOffset >= size) {
            throw ContainerException.truncated();
        }
        long footerLen = size - footerOffset;
        if (footerLen < ContainerLimits.MIN_FOOTER) {
            throw ContainerException.truncated();
        }
        if (footerLen > ContainerLimits.MAX_FOOTER) {
            throw ContainerException.trailingData();
        }
        byte[] footerRaw = new byte[(int) footerLen];
        System.arraycopy(container, (int) footerOffset, footerRaw, 0, footerRaw.length);
        ContainerFooter footer = ContainerFooter.decode(footerRaw);
        return preview(header, footer);
    }

    private static ContainerHeader readHeader(SeekableByteChannel channel, long size) throws IOException {
        byte[] prefix = new byte[10];
        readFully(channel, prefix, 0, prefix.length);
        for (int i = 0; i < ContainerLimits.MAGIC_LENGTH; i++) {
            if (prefix[i] != ContainerLimits.MAGIC[i]) {
                throw ContainerException.notContainer();
            }
        }
        int headerLen = ByteBuffer.wrap(prefix, 6, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        if (headerLen < ContainerLimits.MIN_HEADER || headerLen > ContainerLimits.MAX_HEADER) {
            throw ContainerException.fieldInvalid("headerLen");
        }
        if (headerLen > size) {
            throw ContainerException.truncated();
        }
        byte[] raw = new byte[headerLen];
        System.arraycopy(prefix, 0, raw, 0, prefix.length);
        if (headerLen > prefix.length) {
            channel.position(prefix.length);
            readFully(channel, raw, prefix.length, headerLen - prefix.length);
        }
        return ContainerHeader.decode(raw);
    }

    private static ContainerHeader decodeHeaderFromArray(byte[] container) {
        for (int i = 0; i < ContainerLimits.MAGIC_LENGTH; i++) {
            if (container[i] != ContainerLimits.MAGIC[i]) {
                throw ContainerException.notContainer();
            }
        }
        int headerLen = ByteBuffer.wrap(container, 6, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        if (headerLen < ContainerLimits.MIN_HEADER || headerLen > ContainerLimits.MAX_HEADER) {
            throw ContainerException.fieldInvalid("headerLen");
        }
        if (headerLen > container.length) {
            throw ContainerException.truncated();
        }
        byte[] raw = new byte[headerLen];
        System.arraycopy(container, 0, raw, 0, headerLen);
        return ContainerHeader.decode(raw);
    }

    private static long footerOffset(ContainerHeader header) {
        try {
            long chunks = Math.multiplyExact(20L, (long) header.chunkCount());
            return Math.addExact(Math.addExact((long) header.headerLen(), header.plainSize()), chunks);
        } catch (ArithmeticException e) {
            throw ContainerException.fieldInvalid("footerOffset");
        }
    }

    private static ContainerPreview preview(ContainerHeader header, ContainerFooter footer) {
        return new ContainerPreview(
                header.version(),
                "SM2",
                header.plainSize(),
                header.chunkCount(),
                header.chunkSize(),
                header.signaturePresent(),
                header.recipientKeyId(),
                footer == null ? null : footer.signerKeyId(),
                footer == null ? null : footer.signerPubSpki());
    }

    private static void readFully(SeekableByteChannel channel, byte[] target, int offset, int length)
            throws IOException {
        int read = 0;
        while (read < length) {
            int n = channel.read(ByteBuffer.wrap(target, offset + read, length - read));
            if (n < 0) {
                throw ContainerException.truncated();
            }
            read += n;
        }
    }
}
