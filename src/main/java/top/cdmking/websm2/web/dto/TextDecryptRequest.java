package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/text/decrypt}：服务端从容器 header/footer 自动确定收件人与签名者。 */
public record TextDecryptRequest(@NotBlank String text) {
}
