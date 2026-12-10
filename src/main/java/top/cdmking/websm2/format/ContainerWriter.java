package top.cdmking.websm2.format;

import top.cdmking.websm2.crypto.Sm4GcmService;

import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.Signature;
import java.util.Arrays;

/**
 * 流式容器写入器：按 {@code chunkSize} 自动切块，每块独立 nonce/AAD，并可按规范顺序流式签名。
 * <p>
 * 内存占用 = 一个明文分块（≤16 MiB），与文件大小无关。
 */
public final class ContainerWriter implements AutoCloseable {

    private final OutputStream out;
    private final ContainerHeader header;
    private final byte[] dataKey;
    private final Sm4GcmService sm4;
    private final byte[] buffer;

    private final Signature signer;
    private final byte[] signerPubSpki;

    private int buffered;
    private int chunkIndex;
    private long totalPlain;
    private byte[] computedSignature;
    private boolean finished;
    private boolean closed;

    private ContainerWriter(OutputStream out, ContainerHeader header, byte[] dataKey,
                            Sm4GcmService sm4, Signature signer, byte[] signerPubSpki) {
        this.out = out;
        this.header = header;
        this.dataKey = dataKey.clone();
        this.sm4 = sm4;
        this.buffer = new byte[header.chunkSize()];
        this.signer = signer;
        this.signerPubSpki = signerPubSpki == null ? null : signerPubSpki.clone();
        if (signer != null) {
            updateSignature(header.rawBytes());
        }
    }

    public static ContainerWriter open(OutputStream out, ContainerHeader header,
                                       byte[] dataKey, Sm4GcmService sm4) {
        return open(out, header, dataKey, sm4, null, null);
    }

    /**
     * 带流式签名器的写入器。{@code signer} 已由 {@code Sm2SignatureService.newSigner(...)} 初始化；
     * 写入器会依次 update(header)、每个分块记录、signerPubLen‖signerPub，调用
     * {@link #signature()} 得到签名。
     */
    public static ContainerWriter open(OutputStream out, ContainerHeader header, byte[] dataKey,
                                       Sm4GcmService sm4, Signature signer, byte[] signerPubSpki) {
        if (out == null || header == null || sm4 == null) {
            throw ContainerException.fieldInvalid("writerArgs");
        }
        if (dataKey == null || dataKey.length != Sm4GcmService.KEY_BYTES) {
            throw ContainerException.fieldInvalid("dataKey");
        }
        if (!header.signaturePresent()) {
            throw ContainerException.unsigned();
        }
        if (signer != null) {
            if (signerPubSpki == null || signerPubSpki.length < 1
                    || signerPubSpki.length > ContainerLimits.MAX_SIGNER_PUB) {
                throw ContainerException.fieldInvalid("signerPubLen");
            }
        }
        try {
            out.write(header.rawBytes());
            out.flush();
        } catch (java.io.IOException e) {
            throw ContainerException.internal("container_write_failed", "写入密文失败",
                    "写入容器头部时发生磁盘错误，未产生完整输出。", e);
        }
        return new ContainerWriter(out, header, dataKey, sm4, signer, signerPubSpki);
    }

    /** 追加一段明文；内部按 chunkSize 自动切块。 */
    public void writeChunk(byte[] plaintext) {
        if (plaintext == null) {
            throw ContainerException.fieldInvalid("plaintext");
        }
        writeChunk(plaintext, 0, plaintext.length);
    }

    public void writeChunk(byte[] plaintext, int offset, int length) {
        if (plaintext == null || offset < 0 || length < 0 || offset + length > plaintext.length) {
            throw ContainerException.fieldInvalid("plaintext");
        }
        ensureOpenForWriting();
        int pos = offset;
        int remaining = length;
        while (remaining > 0) {
            int take = Math.min(header.chunkSize() - buffered, remaining);
            if (totalPlain + take > header.plainSize()) {
                take = (int) (header.plainSize() - totalPlain);
                if (take <= 0) {
                    throw ContainerException.chunkInvalid("明文超过头部声明的 plainSize");
                }
            }
            System.arraycopy(plaintext, pos, buffer, buffered, take);
            buffered += take;
            totalPlain += take;
            pos += take;
            remaining -= take;
            if (buffered == header.chunkSize()) {
                emitChunk(buffer, buffered);
                buffered = 0;
            }
        }
    }

    /**
     * 结束分块并计算签名（仅当创建时提供了签名器）；必须在 {@link #finish(ContainerFooter)} 之前调用。
     * 调用方用返回的签名构造 footer。
     */
    public byte[] signature() {
        if (signer == null) {
            throw new IllegalStateException("未配置签名器，无法计算签名");
        }
        if (computedSignature == null) {
            finalizeChunks();
            updateSignature(SignatureInput.signerPublic(signerPubSpki));
            try {
                computedSignature = signer.sign();
            } catch (java.security.SignatureException e) {
                throw ContainerException.internal("sign_failed", "签名失败",
                        "生成容器签名时出现内部错误，未产生完整输出。", e);
            }
        }
        return computedSignature.clone();
    }

    /** 写 footer 并 flush；footer 必须与 header 一样声明有签名。 */
    public void finish(ContainerFooter footer) {
        if (footer == null) {
            throw ContainerException.fieldInvalid("footer");
        }
        if (!header.signaturePresent()) {
            throw ContainerException.unsigned();
        }
        if (signer != null) {
            byte[] signed = signature();
            if (!Arrays.equals(footer.signature(), signed)) {
                throw ContainerException.fieldInvalid("footer.signature");
            }
            if (!Arrays.equals(footer.signerPubSpki(), signerPubSpki)) {
                throw ContainerException.fieldInvalid("footer.signerPub");
            }
        } else {
            finalizeChunks();
        }
        try {
            out.write(footer.encode());
            out.flush();
            finished = true;
        } catch (java.io.IOException e) {
            throw ContainerException.internal("container_write_failed", "写入密文失败",
                    "写入容器签名区时发生磁盘错误，未产生完整输出。", e);
        }
    }

    public long headerLength() {
        return header.headerLen();
    }

    public int chunkCountWritten() {
        return chunkIndex;
    }

    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            out.close();
        } catch (java.io.IOException ignored) {
            // 关闭失败不掩盖上游异常；调用方负责删除不完整输出。
        }
    }

    private void finalizeChunks() {
        if (finished) {
            throw new IllegalStateException("容器已写入 footer");
        }
        if (header.plainSize() == 0 && chunkIndex == 0) {
            emitEmptyChunk();
        } else if (buffered > 0) {
            int expected = header.expectedPlainLength(chunkIndex);
            if (buffered != expected) {
                throw ContainerException.chunkInvalid("末尾分块明文长度=" + buffered + " 期望=" + expected);
            }
            emitChunk(buffer, buffered);
            buffered = 0;
        }
        if (totalPlain != header.plainSize()) {
            throw ContainerException.chunkInvalid("实际写入明文=" + totalPlain + " 期望=" + header.plainSize());
        }
        if (chunkIndex != header.chunkCount()) {
            throw ContainerException.chunkInvalid("实际分块数=" + chunkIndex + " 期望=" + header.chunkCount());
        }
    }

    private void emitEmptyChunk() {
        if (chunkIndex != 0 || header.plainSize() != 0) {
            throw ContainerException.chunkInvalid("空分块状态不一致");
        }
        emitChunk(new byte[0], 0);
    }

    private void emitChunk(byte[] plaintext, int plainLength) {
        if (chunkIndex >= header.chunkCount()) {
            throw ContainerException.chunkInvalid("分块数超过头部声明");
        }
        int expected = header.expectedPlainLength(chunkIndex);
        if (plainLength != expected) {
            throw ContainerException.chunkInvalid("第 " + chunkIndex + " 块明文长度=" + plainLength + " 期望=" + expected);
        }
        int chunkCount = header.chunkCount();
        byte[] nonce = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
                .put(header.ivBase())
                .putInt(chunkIndex)
                .array();
        byte[] aad = SignatureInput.aad(header.rawBytes(), chunkIndex, chunkCount);
        byte[] cipherAndTag = sm4.encrypt(dataKey, nonce, aad, Arrays.copyOf(plaintext, plainLength));
        if (cipherAndTag.length != plainLength + Sm4GcmService.TAG_BYTES) {
            throw ContainerException.internal("container_write_failed", "写入密文失败",
                    "分块密文长度异常，未产生完整输出。", null);
        }
        byte[] chunkLen = SignatureInput.chunkLength(cipherAndTag.length);
        try {
            out.write(chunkLen);
            out.write(cipherAndTag);
        } catch (java.io.IOException e) {
            throw ContainerException.internal("container_write_failed", "写入密文失败",
                    "写入密文分块时发生磁盘错误，未产生完整输出。", e);
        }
        if (signer != null) {
            updateSignature(chunkLen);
            updateSignature(cipherAndTag);
        }
        chunkIndex++;
    }

    private void updateSignature(byte[] bytes) {
        try {
            signer.update(bytes);
        } catch (java.security.SignatureException e) {
            throw ContainerException.internal("sign_failed", "签名失败",
                    "更新容器签名时出现内部错误，未产生完整输出。", e);
        }
    }

    private void ensureOpenForWriting() {
        if (finished) {
            throw new IllegalStateException("容器已写入 footer，不能继续追加明文");
        }
        if (closed) {
            throw new IllegalStateException("容器写入器已关闭");
        }
    }
}
