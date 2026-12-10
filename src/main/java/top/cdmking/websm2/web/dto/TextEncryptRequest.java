package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/text/encrypt}：{@code signerKeyId} 必须是 OWN。 */
public record TextEncryptRequest(@NotBlank String text, @NotBlank String recipientKeyId,
                                 @NotBlank String signerKeyId) {
}
