package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** 只带 {@code dialogId} 的请求（容器预览、备份、恢复预览等）。 */
public record DialogIdRequest(@NotBlank String dialogId) {
}
