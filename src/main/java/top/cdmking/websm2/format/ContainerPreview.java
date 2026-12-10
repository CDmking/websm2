package top.cdmking.websm2.format;

/**
 * 只读 header/footer 的容器预览（计划 10.6 / CONTRACTS §3）。
 * <p>
 * {@code signaturePresent} 只表示 footer 是否存在签名区，<b>不表示验签已通过</b>；
 * 调用方必须把 {@code verified} 显示为 false（验签发生在解密流程）。
 */
public record ContainerPreview(
        int containerVersion,
        String mode,
        long plainSize,
        int chunkCount,
        int chunkSize,
        boolean signaturePresent,
        String recipientKeyId,
        String signerKeyId,
        byte[] signerPubSpki) {

    public ContainerPreview {
        signerPubSpki = signerPubSpki == null ? null : signerPubSpki.clone();
    }

    @Override
    public byte[] signerPubSpki() {
        return signerPubSpki == null ? null : signerPubSpki.clone();
    }
}
