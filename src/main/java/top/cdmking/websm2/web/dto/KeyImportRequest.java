package top.cdmking.websm2.web.dto;

/**
 * {@code POST /api/keys/import}：{@code dialogId} 与 {@code pem} 二选一；{@code pem} 仅允许公钥。
 * {@code confirmFingerprint} 为完整指纹；{@code .smpair} 还需 {@code confirmPlaintextPrivate=true}。
 */
public record KeyImportRequest(
        String dialogId,
        String pem,
        String alias,
        String confirmFingerprint,
        Boolean confirmPlaintextPrivate) {
}
