package top.cdmking.websm2.web.dto;

/** {@code POST /api/vault/restore}。 */
public record RestoreResponse(boolean restored, int recordCount) {
}
