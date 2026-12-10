package top.cdmking.websm2.web;

import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.crypto.TextCryptoService;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.vault.KeyRecord;
import top.cdmking.websm2.vault.TrustState;
import top.cdmking.websm2.vault.VaultService;
import top.cdmking.websm2.web.dto.TextDecryptRequest;
import top.cdmking.websm2.web.dto.TextEncryptRequest;
import top.cdmking.websm2.web.dto.TextResponse;

/**
 * 文本加解密（计划 10.7 / 8.3）：与文件同一容器格式、单分块；解密前先验签。
 * 文本没有 {@code dialogId}，所以签名者未知时前端用公钥 PEM 导入后重试。
 */
@RestController
@RequestMapping("/api/text")
public class TextController {

    private final TextCryptoService textCryptoService;
    private final VaultService vaultService;

    public TextController(TextCryptoService textCryptoService, VaultService vaultService) {
        this.textCryptoService = textCryptoService;
        this.vaultService = vaultService;
    }

    @PostMapping("/encrypt")
    public TextResponse encrypt(@Valid @RequestBody TextEncryptRequest request) {
        KeyMaterial recipient = vaultService.byKeyId(request.recipientKeyId());
        if (recipient == null) {
            throw AppException.unprocessable("recipient_key_missing", "找不到收件人公钥",
                    "请先在“密钥”页导入对方的公钥。");
        }
        KeyMaterial signer = vaultService.byKeyId(request.signerKeyId());
        if (signer == null || !signer.hasPrivateKey()) {
            throw AppException.unprocessable("signer_key_missing", "找不到签名私钥",
                    "签名需要你的私钥，请先在“密钥”页生成或导入。");
        }
        requireOwn(request.signerKeyId());
        return new TextResponse(textCryptoService.encrypt(request.text(), recipient, signer));
    }

    @PostMapping("/decrypt")
    public TextResponse decrypt(@Valid @RequestBody TextDecryptRequest request) {
        return new TextResponse(textCryptoService.decrypt(request.text(), vaultService));
    }

    private void requireOwn(String keyId) {
        for (KeyRecord record : vaultService.listKeys()) {
            if (record.keyId().equalsIgnoreCase(keyId)) {
                if (record.trust() != TrustState.OWN) {
                    throw AppException.forbidden("signer_not_own", "签名者必须是你的密钥",
                            "只能用本机生成的“我的密钥”签名。");
                }
                return;
            }
        }
        throw AppException.unprocessable("signer_key_missing", "找不到签名私钥",
                "签名需要你的私钥，请先在“密钥”页生成或导入。");
    }
}
