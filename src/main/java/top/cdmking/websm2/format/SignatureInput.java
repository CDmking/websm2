package top.cdmking.websm2.format;

import java.nio.ByteBuffer;

/**
 * 签名覆盖字节的规范顺序（计划 8.2）：
 * <pre>
 * header || 每个 chunk 的 (chunkLen || 密文 || tag) || signerPubLen || signerPub
 * </pre>
 * footer 中的签名本身不在覆盖范围内。
 * <p>
 * 类名 {@code SignatureInput} 只负责拼接字节；流式文件签名由
 * {@code Sm2SignatureService.newSigner(...)} 按同一顺序 update，避免把整份文件读入内存。
 */
public final class SignatureInput {

    private SignatureInput() {
    }

    /**
     * 追加一个分块的签名输入。{@code chunkIndex}/{@code chunkCount} 不参与签名（header 已包含
     * chunkCount），保留参数用于调用方明确当前分块位置并做边界检查。
     */
    public static byte[] headerAndChunk(byte[] header, int chunkIndex, int chunkCount, byte[] cipherAndTag) {
        if (header == null || cipherAndTag == null) {
            throw ContainerException.fieldInvalid("signatureInput");
        }
        if (chunkIndex < 0 || chunkCount < 1 || chunkIndex >= chunkCount) {
            throw ContainerException.fieldInvalid("chunkIndex");
        }
        byte[] out = new byte[header.length + 4 + cipherAndTag.length];
        System.arraycopy(header, 0, out, 0, header.length);
        ByteBuffer.wrap(out, header.length, 4).putInt(cipherAndTag.length);
        System.arraycopy(cipherAndTag, 0, out, header.length + 4, cipherAndTag.length);
        return out;
    }

    /** AAD = header || chunkIndex(4B) || chunkCount(4B)；用于每个分块的 SM4-GCM。 */
    public static byte[] aad(byte[] header, int chunkIndex, int chunkCount) {
        if (header == null || chunkCount < 1 || chunkIndex < 0 || chunkIndex >= chunkCount) {
            throw ContainerException.fieldInvalid("aad");
        }
        byte[] out = new byte[header.length + 8];
        System.arraycopy(header, 0, out, 0, header.length);
        ByteBuffer.wrap(out, header.length, 8).putInt(chunkIndex).putInt(chunkCount);
        return out;
    }

    /** 尾部签名者公钥的签名输入片段：signerPubLen(2B) || signerPub。 */
    public static byte[] signerPublic(byte[] signerPub) {
        if (signerPub == null || signerPub.length < 1 || signerPub.length > ContainerLimits.MAX_SIGNER_PUB) {
            throw ContainerException.fieldInvalid("signerPub");
        }
        byte[] out = new byte[2 + signerPub.length];
        ByteBuffer.wrap(out).putShort((short) signerPub.length).put(signerPub);
        return out;
    }

    /** 分块记录前缀 chunkLen(4B)，用于流式 update。 */
    public static byte[] chunkLength(int chunkLen) {
        if (chunkLen < ContainerLimits.TAG_BYTES || chunkLen > ContainerLimits.MAX_CHUNK + ContainerLimits.TAG_BYTES) {
            throw ContainerException.chunkInvalid("chunkLen=" + chunkLen);
        }
        byte[] out = new byte[4];
        ByteBuffer.wrap(out).putInt(chunkLen);
        return out;
    }
}
