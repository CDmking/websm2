package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/reveal}：只接受服务端生成的 jobId，不接受任意路径。 */
public record RevealRequest(@NotBlank String jobId) {
}
