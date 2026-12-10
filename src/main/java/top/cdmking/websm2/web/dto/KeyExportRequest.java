package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/keys/{keyId}/export}：format = pub-pem/pub-der/p8-pem/pair-pem。 */
public record KeyExportRequest(
        @NotBlank String format,
        @NotBlank String dialogId,
        Boolean confirmPlaintextPrivate) {
}
