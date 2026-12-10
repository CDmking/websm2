package top.cdmking.websm2.web.dto;

/** {@code PATCH /api/keys/{keyId}}：别名唯一（忽略大小写）。 */
public record KeyPatchRequest(String alias, String note) {
}
