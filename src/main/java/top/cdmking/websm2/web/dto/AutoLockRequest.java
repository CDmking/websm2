package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

/** {@code POST /api/vault/auto-lock}：5–120 分钟。 */
public record AutoLockRequest(@NotNull @Min(5) @Max(120) Integer minutes) {
}
