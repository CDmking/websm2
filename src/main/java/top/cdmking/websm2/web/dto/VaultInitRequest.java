package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/vault/init}：主口令 + 确认。 */
public record VaultInitRequest(@NotBlank String password, @NotBlank String confirm) {
}
