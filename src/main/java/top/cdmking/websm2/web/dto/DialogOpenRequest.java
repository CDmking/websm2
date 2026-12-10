package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/dialog/open}：purpose 只接受预定义集合（计划 10.3）。 */
public record DialogOpenRequest(@NotBlank String purpose) {
}
