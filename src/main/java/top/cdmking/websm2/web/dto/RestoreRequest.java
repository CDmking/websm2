package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

/** {@code POST /api/vault/restore}：替换前当前主文件保留为 {@code .bak}。 */
public record RestoreRequest(
        @NotBlank String dialogId,
        @NotBlank String password,
        @NotNull Boolean confirm) {
}
