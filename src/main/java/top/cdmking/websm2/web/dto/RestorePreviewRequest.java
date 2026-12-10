package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/vault/restore/preview}：不替换、不消费 dialogId。 */
public record RestorePreviewRequest(@NotBlank String dialogId, @NotBlank String password) {
}
