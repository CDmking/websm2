package top.cdmking.websm2.web.dto;

/** {@code POST /api/keys/{keyId}/trust}：信任需完整指纹；撤销只允许 PUBLIC 记录。 */
public record TrustRequest(Boolean trusted, String fingerprint) {
}
