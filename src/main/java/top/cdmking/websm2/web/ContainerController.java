package top.cdmking.websm2.web;

import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import top.cdmking.websm2.dialog.DialogManager;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.export.PemCodec;
import top.cdmking.websm2.format.ContainerInspector;
import top.cdmking.websm2.format.ContainerPreview;
import top.cdmking.websm2.vault.KeyRecord;
import top.cdmking.websm2.vault.KeyType;
import top.cdmking.websm2.vault.VaultService;
import top.cdmking.websm2.web.dto.ContainerPreviewResponse;
import top.cdmking.websm2.web.dto.DialogIdRequest;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.Locale;

/**
 * 容器预览（计划 10.6）：只读 header/footer，展示“发给谁、谁签的、指纹、信任状态”。
 * <p>
 * 不消费 {@code dialogId}，因此同一 ID 可以继续用于解密或导入签名者。
 * {@code verified} 恒为 false——验签发生在解密流程，预览不得显示成“验签通过”。
 */
@RestController
@RequestMapping("/api/containers")
public class ContainerController {

    private final DialogManager dialogManager;
    private final ContainerInspector containerInspector;
    private final VaultService vaultService;

    public ContainerController(DialogManager dialogManager, ContainerInspector containerInspector,
                               VaultService vaultService) {
        this.dialogManager = dialogManager;
        this.containerInspector = containerInspector;
        this.vaultService = vaultService;
    }

    @PostMapping("/inspect")
    public ContainerPreviewResponse inspect(@Valid @RequestBody DialogIdRequest request) {
        Path file = dialogManager.peekPath(request.dialogId());
        ContainerPreview preview;
        try {
            preview = containerInspector.inspect(file);
        } catch (IOException e) {
            throw AppException.unprocessable("not_container", "这看起来不是本工具的密文",
                    "请选择本工具生成的 .smc 文件。");
        }
        BasicFileAttributes attributes;
        try {
            attributes = Files.readAttributes(file, BasicFileAttributes.class);
        } catch (IOException e) {
            throw AppException.notFound("file_missing", "文件不见了",
                    "它可能已被移动或删除，请重新选择。");
        }

        String recipientKeyId = normalize(preview.recipientKeyId());
        String signerKeyId = normalize(preview.signerKeyId());

        KeyRecord recipient = findByKeyId(recipientKeyId);
        KeyRecord signer = findByKeyId(signerKeyId);

        boolean recipientUsable = recipient != null && recipient.type() == KeyType.KEYPAIR;
        boolean signerTrusted = signer != null
                && (signer.trust() == top.cdmking.websm2.vault.TrustState.OWN
                || signer.trust() == top.cdmking.websm2.vault.TrustState.TRUSTED);

        String reason = null;
        if (!recipientUsable) {
            reason = "recipient_key_missing";
        } else if (!preview.signaturePresent()) {
            reason = "signature_missing";
        } else if (!signerTrusted) {
            reason = "signer_untrusted";
        }

        String signerTrust;
        if (signer == null) {
            signerTrust = "ABSENT";
        } else {
            signerTrust = signer.trust().name();
        }

        String signerPem = "";
        try {
            byte[] spki = preview.signerPubSpki();
            if (spki != null) {
                signerPem = PemCodec.publicKeyPem(spki);
            }
        } catch (RuntimeException ignored) {
            signerPem = "";
        }

        String directoryName = file.getParent() == null || file.getParent().getFileName() == null
                ? ""
                : file.getParent().getFileName().toString();

        return new ContainerPreviewResponse(
                file.getFileName().toString(),
                attributes.size(),
                Instant.ofEpochMilli(attributes.lastModifiedTime().toMillis()).toString(),
                preview.containerVersion(),
                preview.mode(),
                preview.plainSize(),
                preview.chunkCount(),
                preview.signaturePresent(),
                false,
                recipientKeyId,
                recipient == null ? "" : recipient.alias(),
                signerKeyId,
                signer == null ? "" : signer.alias(),
                signer == null ? "" : KeyRecord.formatFingerprint(signerKeyId),
                signerTrust,
                recipientUsable && preview.signaturePresent() && signerTrusted,
                reason,
                signerPem);
    }

    private KeyRecord findByKeyId(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            return null;
        }
        for (KeyRecord record : vaultService.listKeys()) {
            if (record.keyId() != null && record.keyId().equalsIgnoreCase(keyId)) {
                return record;
            }
        }
        return null;
    }

    private static String normalize(String value) {
        return value == null ? "" : value.toUpperCase(Locale.ROOT);
    }
}
