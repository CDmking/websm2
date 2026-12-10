package top.cdmking.websm2.web.dto;

import jakarta.validation.constraints.NotBlank;

/** {@code POST /api/keys/import-signer}：服务端重新读取同一容器 footer 并复算指纹。 */
public record KeyImportSignerRequest(
        @NotBlank String dialogId,
        @NotBlank String signerKeyId,
        @NotBlank String fingerprint,
        Boolean confirm,
        String alias) {
}
