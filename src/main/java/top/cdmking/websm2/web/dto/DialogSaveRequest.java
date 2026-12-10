package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/dialog/save}。{@code suggestedName} 只接受单个文件名（拒绝路径分隔符/..）。 */
public record DialogSaveRequest(
        @NotBlank String purpose,
        String suggestedName,
        String defaultExtension) {
}
