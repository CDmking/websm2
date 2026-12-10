package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * {@code POST /api/files/encrypt}。{@code outputDialogId} 仅在源目录不可写/空间不足时由前端提供；
 * 服务端会重新预检并拒绝任意路径。
 */
public record FileEncryptRequest(
        @NotBlank String dialogId,
        @NotBlank String recipientKeyId,
        @NotBlank String signerKeyId,
        String outputDialogId,
        String idempotencyKey) {
}
