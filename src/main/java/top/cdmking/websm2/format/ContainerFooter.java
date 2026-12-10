package top.cdmking.websm2.format;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;

/**
 * WSM2 footer：{@code signerKeyId (32B) || signerPubLen (2B) || signerPub || signatureLen (2B) || signature}。
 * <p>
 * footer 位于最后一个分块之后、文件精确 EOF 之前；签名本身不被签名覆盖。
 */
public final class ContainerFooter {

    private final String signerKeyId;
    private final byte[] signerPubSpki;
    private final byte[] signature;

    public ContainerFooter(String signerKeyId, byte[] signerPubSpki, byte[] signature) {
        this.signerKeyId = normalizeHex(signerKeyId, 32);
        if (signerPubSpki == null || signerPubSpki.length < 1
                || signerPubSpki.length > ContainerLimits.MAX_SIGNER_PUB) {
            throw ContainerException.fieldInvalid("signerPubLen");
        }
        if (signature == null || signature.length < 8 || signature.length > ContainerLimits.MAX_SIGNATURE) {
            throw ContainerException.fieldInvalid("signatureLen");
        }
        this.signerPubSpki = signerPubSpki.clone();
        this.signature = signature.clone();
    }

    public static ContainerFooter create(String signerKeyId, byte[] signerPubSpki, byte[] signature) {
        return new ContainerFooter(signerKeyId, signerPubSpki, signature);
    }

    /** 解析 footer 原始字节；必须恰好消耗全部输入（footer 之后必须精确 EOF）。 */
    public static ContainerFooter decode(byte[] raw) {
        if (raw == null || raw.length < ContainerLimits.MIN_FOOTER) {
            throw ContainerException.truncated();
        }
        ByteBuffer buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
        try {
            String keyId = HexFormat.of().formatHex(read(buf, 32));
            int pubLen = buf.getShort() & 0xFFFF;
            if (pubLen < 1 || pubLen > ContainerLimits.MAX_SIGNER_PUB) {
                throw ContainerException.fieldInvalid("signerPubLen");
            }
            byte[] pub = read(buf, pubLen);
            int sigLen = buf.getShort() & 0xFFFF;
            if (sigLen < 8 || sigLen > ContainerLimits.MAX_SIGNATURE) {
                throw ContainerException.fieldInvalid("signatureLen");
            }
            byte[] sig = read(buf, sigLen);
            if (buf.hasRemaining()) {
                throw ContainerException.trailingData();
            }
            return new ContainerFooter(keyId, pub, sig);
        } catch (ContainerException e) {
            throw e;
        } catch (RuntimeException e) {
            throw ContainerException.truncated();
        }
    }

    public byte[] encode() {
        ByteBuffer buf = ByteBuffer.allocate(32 + 2 + signerPubSpki.length + 2 + signature.length)
                .order(ByteOrder.BIG_ENDIAN);
        buf.put(HexFormat.of().parseHex(signerKeyId));
        buf.putShort((short) signerPubSpki.length);
        buf.put(signerPubSpki);
        buf.putShort((short) signature.length);
        buf.put(signature);
        return buf.array();
    }

    public String signerKeyId() {
        return signerKeyId;
    }

    public byte[] signerPubSpki() {
        return signerPubSpki.clone();
    }

    public byte[] signature() {
        return signature.clone();
    }

    private static byte[] read(ByteBuffer buf, int count) {
        if (buf.remaining() < count) {
            throw ContainerException.truncated();
        }
        byte[] out = new byte[count];
        buf.get(out);
        return out;
    }

    private static String normalizeHex(String value, int bytes) {
        if (value == null || value.length() != bytes * 2) {
            throw ContainerException.fieldInvalid("signerKeyId");
        }
        try {
            HexFormat.of().parseHex(value);
        } catch (IllegalArgumentException e) {
            throw ContainerException.fieldInvalid("signerKeyId");
        }
        return value.toLowerCase(Locale.ROOT);
    }

    public boolean keyIdMatches(byte[] otherKeyId) {
        return otherKeyId != null && otherKeyId.length == 32
                && Arrays.equals(HexFormat.of().parseHex(signerKeyId), otherKeyId);
    }
}
