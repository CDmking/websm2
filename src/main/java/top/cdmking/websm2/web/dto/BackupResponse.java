package top.cdmking.websm2.web.dto;

/** {@code POST /api/vault/backup}。 */
public record BackupResponse(String fileName, long generation) {
}
