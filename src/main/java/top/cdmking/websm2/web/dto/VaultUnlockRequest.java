package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/vault/unlock}。 */
public record VaultUnlockRequest(@NotBlank String password) {
}
