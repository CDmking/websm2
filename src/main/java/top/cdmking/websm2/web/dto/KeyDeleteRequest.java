package top.cdmking.websm2.web.dto;

/** {@code DELETE /api/keys/{keyId}}：必须显式确认。 */
public record KeyDeleteRequest(Boolean confirm) {
}
