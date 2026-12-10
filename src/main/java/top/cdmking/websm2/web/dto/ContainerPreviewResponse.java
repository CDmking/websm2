package top.cdmking.websm2.web.dto;

/**
 * {@code POST /api/containers/inspect} 响应（计划 10.6）：只含公开元数据。
 * {@code verified} 恒为 false——只读 header/footer 的预览不算验签通过。
 */
public record ContainerPreviewResponse(
        String fileName,
        long size,
        String modifiedAt,
        int containerVersion,
        String mode,
        long plainSize,
        int chunkCount,
        boolean signaturePresent,
        boolean verified,
        String recipientKeyId,
        String recipientAlias,
        String signerKeyId,
        String signerAlias,
        String signerFingerprint,
        String signerTrust,
        boolean canDecrypt,
        String reason,
        String signerPubPem) {
}
