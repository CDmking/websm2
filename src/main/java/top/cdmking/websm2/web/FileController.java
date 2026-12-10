package top.cdmking.websm2.web;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.dialog.DialogManager;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.export.PemCodec;
import top.cdmking.websm2.format.ContainerInspector;
import top.cdmking.websm2.format.ContainerPreview;
import top.cdmking.websm2.job.JobManager;
import top.cdmking.websm2.vault.KeyRecord;
import top.cdmking.websm2.vault.TrustState;
import top.cdmking.websm2.vault.VaultService;
import top.cdmking.websm2.web.dto.FileDecryptRequest;
import top.cdmking.websm2.web.dto.FileEncryptRequest;
import top.cdmking.websm2.web.dto.JobResponse;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 单文件加解密（计划 10.7 / 8.3）：服务端直接读写本机路径，文件字节不经过 HTTP。
 * <p>
 * 预检失败**不消费** {@code dialogId}（用户可以直接修正后续跑）；只有任务被接受才消费。
 */
@RestController
@RequestMapping("/api/files")
public class FileController {

    private final DialogManager dialogManager;
    private final VaultService vaultService;
    private final ContainerInspector containerInspector;
    private final JobManager jobManager;

    public FileController(DialogManager dialogManager, VaultService vaultService,
                          ContainerInspector containerInspector, JobManager jobManager) {
        this.dialogManager = dialogManager;
        this.vaultService = vaultService;
        this.containerInspector = containerInspector;
        this.jobManager = jobManager;
    }

    @PostMapping("/encrypt")
    public ResponseEntity<JobResponse> encrypt(@Valid @RequestBody FileEncryptRequest request) {
        Path input = requireReadableFile(dialogManager.peekPath(request.dialogId()));
        String fileName = input.getFileName().toString();
        if (OutputNaming.isCipherFileName(fileName)) {
            throw AppException.conflict("already_container", "这已经是密文",
                    "再次加密会变成嵌套密文。若确实需要，请先把文件改名后再选择。");
        }
        KeyMaterial recipient = vaultService.byKeyId(request.recipientKeyId());
        if (recipient == null || recipient.publicKey() == null) {
            throw AppException.unprocessable("recipient_key_missing", "找不到收件人公钥",
                    "请先在“密钥”页导入对方的公钥。");
        }
        KeyMaterial signer = vaultService.byKeyId(request.signerKeyId());
        if (signer == null || !signer.hasPrivateKey()) {
            throw AppException.unprocessable("signer_key_missing", "找不到签名私钥",
                    "签名需要你的私钥，请先在“密钥”页生成或导入。");
        }
        requireOwn(request.signerKeyId());

        Path target = resolveTarget(request.outputDialogId(), input, true);
        String jobId = jobManager.submitEncrypt(input, target, recipient, signer, request.idempotencyKey());
        consumeIfPresent(request.dialogId());
        consumeIfPresent(request.outputDialogId());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(new JobResponse(jobId));
    }

    @PostMapping("/decrypt")
    public ResponseEntity<JobResponse> decrypt(@Valid @RequestBody FileDecryptRequest request) {
        Path input = requireReadableFile(dialogManager.peekPath(request.dialogId()));
        String fileName = input.getFileName().toString();
        if (!OutputNaming.isCipherFileName(fileName)) {
            throw AppException.unprocessable("not_container", "这看起来不是本工具的密文",
                    "解密只接受本工具生成的 .smc 文件。");
        }
        ContainerPreview preview;
        try {
            preview = containerInspector.inspect(input);
        } catch (IOException e) {
            throw AppException.unprocessable("not_container", "这看起来不是本工具的密文",
                    "请重新选择文件。");
        }
        KeyMaterial recipient = vaultService.byKeyId(preview.recipientKeyId());
        if (recipient == null || !recipient.hasPrivateKey()) {
            throw AppException.unprocessable("recipient_key_missing", "这份文件不是发给你的密钥",
                    "本机没有能解密它的私钥。可以让发送方用你的公钥重新加密，或导入对应私钥。");
        }
        KeyMaterial signer = vaultService.trustedForVerify(preview.signerKeyId());
        if (signer == null) {
            throw untrustedSigner(preview);
        }
        Path target = resolveTarget(request.outputDialogId(), input, false);
        String jobId = jobManager.submitDecrypt(input, target, recipient, signer, request.idempotencyKey());
        consumeIfPresent(request.dialogId());
        consumeIfPresent(request.outputDialogId());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(new JobResponse(jobId));
    }

    // ---- 内部工具 ----

    private Path resolveTarget(String outputDialogId, Path input, boolean encrypt) {
        if (outputDialogId != null && !outputDialogId.isBlank()) {
            // 先 peek：只有任务真的被接受（submit 成功）才消费，避免 409/507 后 ID 失效
            Path chosen = dialogManager.peekPath(outputDialogId);
            return chosen.toAbsolutePath().normalize();
        }
        Path directory = input.getParent();
        if (directory == null) {
            throw AppException.unprocessable("invalid_path", "无法确定输出目录",
                    "请用“另存为”选择保存位置。");
        }
        String name = input.getFileName().toString();
        return encrypt ? OutputNaming.cipherTarget(directory, name) : OutputNaming.plainTarget(directory, name);
    }

    private Path requireReadableFile(Path path) {
        Path file = path.toAbsolutePath().normalize();
        if (!Files.isRegularFile(file)) {
            throw AppException.notFound("file_missing", "文件不见了",
                    "它可能已被移动或删除，请重新选择。");
        }
        if (!Files.isReadable(file)) {
            throw AppException.forbidden("file_unreadable", "无法读取文件",
                    "请检查文件权限，或把它复制到可读目录后重试。");
        }
        return file;
    }

    private void consumeIfPresent(String dialogId) {
        if (dialogId != null && !dialogId.isBlank()) {
            dialogManager.consumePath(dialogId);
        }
    }

    private AppException untrustedSigner(ContainerPreview preview) {
        String signerKeyId = preview.signerKeyId() == null ? "" : preview.signerKeyId();
        String fingerprint = signerKeyId.isEmpty() ? "" : KeyRecord.formatFingerprint(signerKeyId);
        String pem = "";
        try {
            byte[] spki = preview.signerPubSpki();
            if (spki != null) {
                pem = PemCodec.publicKeyPem(spki);
            }
        } catch (RuntimeException ignored) {
            pem = "";
        }
        return AppException.builder(403, "signer_untrusted", "签名者尚未信任",
                        "此文件由一把本机尚未信任的密钥签名。请核对指纹后导入并信任，再继续解密。")
                .reason("容器签名者不在本地信任列表")
                .next("核对指纹")
                .next("导入并信任此人")
                .detail("signerKeyId=" + signerKeyId)
                .data("signerKeyId", signerKeyId)
                .data("fingerprint", fingerprint)
                .data("signerPubPem", pem)
                .data("canImportFromContainer", true)
                .build();
    }

    private void requireOwn(String keyId) {
        KeyRecord record = recordOf(keyId);
        if (record == null) {
            throw AppException.unprocessable("signer_key_missing", "找不到签名私钥",
                    "签名需要你的私钥，请先在“密钥”页生成或导入。");
        }
        if (record.trust() != TrustState.OWN) {
            throw AppException.forbidden("signer_not_own", "签名者必须是你的密钥",
                    "只能用本机生成的“我的密钥”签名。");
        }
    }

    private KeyRecord recordOf(String keyId) {
        if (keyId == null) {
            return null;
        }
        for (KeyRecord record : vaultService.listKeys()) {
            if (record.keyId() != null && record.keyId().equalsIgnoreCase(keyId)) {
                return record;
            }
        }
        return null;
    }
}
