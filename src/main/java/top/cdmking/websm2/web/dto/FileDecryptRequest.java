package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/files/decrypt}：前端不传 keyId，服务端解析 header/footer 自动确定。 */
public record FileDecryptRequest(
        @NotBlank String dialogId,
        String outputDialogId,
        String idempotencyKey) {
}
