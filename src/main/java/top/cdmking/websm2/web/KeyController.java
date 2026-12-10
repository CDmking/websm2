package top.cdmking.websm2.web;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.crypto.Sm2KeyService;
import top.cdmking.websm2.dialog.DialogManager;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.export.KeyExportService;
import top.cdmking.websm2.export.PemCodec;
import top.cdmking.websm2.export.SpkiCodec;
import top.cdmking.websm2.format.ContainerInspector;
import top.cdmking.websm2.format.ContainerPreview;
import top.cdmking.websm2.vault.KeyRecord;
import top.cdmking.websm2.vault.KeyType;
import top.cdmking.websm2.vault.TrustState;
import top.cdmking.websm2.vault.VaultService;
import top.cdmking.websm2.web.dto.ExportResponse;
import top.cdmking.websm2.web.dto.KeyDeleteRequest;
import top.cdmking.websm2.web.dto.KeyExportRequest;
import top.cdmking.websm2.web.dto.KeyGenerateRequest;
import top.cdmking.websm2.web.dto.KeyImportRequest;
import top.cdmking.websm2.web.dto.KeyImportSignerRequest;
import top.cdmking.websm2.web.dto.KeyItem;
import top.cdmking.websm2.web.dto.KeyListResponse;
import top.cdmking.websm2.web.dto.KeyPatchRequest;
import top.cdmking.websm2.web.dto.TrustRequest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/**
 * 密钥与信任接口（计划 10.5 / 7.8 / 7.9）：
 * 列表、生成、导入（粘贴公钥 / .pub / .smpair）、导入未知签名者、导出、改名、删除、信任。
 */
@RestController
@RequestMapping("/api/keys")
public class KeyController {

    private static final int MAX_PEM_BYTES = 64 * 1024;
    private static final int MAX_IMPORT_FILE_BYTES = 256 * 1024;

    private final VaultService vaultService;
    private final KeyExportService keyExportService;
    private final DialogManager dialogManager;
    private final Sm2KeyService sm2KeyService;
    private final ContainerInspector containerInspector;

    public KeyController(VaultService vaultService, KeyExportService keyExportService,
                         DialogManager dialogManager, Sm2KeyService sm2KeyService,
                         ContainerInspector containerInspector) {
        this.vaultService = vaultService;
        this.keyExportService = keyExportService;
        this.dialogManager = dialogManager;
        this.sm2KeyService = sm2KeyService;
        this.containerInspector = containerInspector;
    }

    @GetMapping
    public KeyListResponse list() {
        List<KeyItem> items = vaultService.listKeys().stream().map(KeyItem::of).toList();
        return new KeyListResponse(items);
    }

    @PostMapping("/generate")
    public ResponseEntity<KeyItem> generate(@RequestBody(required = false) KeyGenerateRequest request) {
        String alias = request == null ? null : request.alias();
        KeyRecord record = vaultService.generate(alias);
        return ResponseEntity.status(HttpStatus.CREATED).body(KeyItem.of(record));
    }

    /**
     * 导入：{@code dialogId} 与 {@code pem} 二选一。
     * 缺少 {@code confirmFingerprint} 时返回 409 {@code fingerprint_confirmation_required} 并在
     * {@code data.fingerprint} 里带上分组指纹，前端核对后再提交（不做自动 TOFU）。
     */
    @PostMapping("/import")
    public ResponseEntity<KeyItem> importKey(@Valid @RequestBody KeyImportRequest request) {
        boolean hasDialog = request.dialogId() != null && !request.dialogId().isBlank();
        boolean hasPem = request.pem() != null && !request.pem().isBlank();
        if (hasDialog == hasPem) {
            throw AppException.badRequest("invalid_request", "参数不完整",
                    "请选择文件或粘贴公钥文本（二选一）。");
        }
        if (hasPem) {
            return ResponseEntity.ok(importFromPem(request));
        }
        Path file = dialogManager.peekPath(request.dialogId());
        String fileName = file.getFileName().toString().toLowerCase(Locale.ROOT);
        String text;
        try {
            if (Files.size(file) > MAX_IMPORT_FILE_BYTES) {
                throw AppException.unprocessable("import_too_large", "文件过大",
                        "密钥文件不应超过 256 KB。");
            }
            text = Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw AppException.unprocessable("import_unreadable", "无法读取文件",
                    "请确认文件仍然存在且可读。");
        }
        boolean pair = fileName.endsWith(".smpair") || PemCodec.containsPrivateKey(text);
        KeyItem item = pair
                ? importPair(text, request.alias(), Boolean.TRUE.equals(request.confirmPlaintextPrivate()))
                : importPublicText(text, request.alias(), request.confirmFingerprint());
        dialogManager.consumePath(request.dialogId());
        return ResponseEntity.ok(item);
    }

    /**
     * 从同一容器 footer 导入未知签名者并信任；成功后前端用**同一 dialogId** 继续解密。
     * 不消费 dialogId。
     */
    @PostMapping("/import-signer")
    public KeyItem importSigner(@Valid @RequestBody KeyImportSignerRequest request) {
        if (!Boolean.TRUE.equals(request.confirm())) {
            throw AppException.badRequest("confirm_required", "需要先核对指纹",
                    "请先通过另一条可信渠道核对签名者指纹，再勾选确认。");
        }
        Path file = dialogManager.peekPath(request.dialogId());
        ContainerPreview preview;
        try {
            preview = containerInspector.inspect(file);
        } catch (IOException e) {
            throw AppException.unprocessable("not_container", "这看起来不是本工具的密文",
                    "请重新选择 .smc 文件。");
        }
        byte[] signerSpki = preview.signerPubSpki();
        if (signerSpki == null || signerSpki.length == 0) {
            throw AppException.unprocessable("signer_missing", "这份文件没有签名",
                    "无法导入签名者，请向发送方确认。");
        }
        byte[] canonical;
        try {
            canonical = SpkiCodec.canonicalSpki(signerSpki);
        } catch (RuntimeException e) {
            throw AppException.unprocessable("signer_invalid", "签名者公钥无法解析",
                    "文件可能被修改，或不是本工具生成。");
        }
        String computedKeyId = SpkiCodec.keyId(canonical);
        if (!computedKeyId.equalsIgnoreCase(normalizeHex(request.signerKeyId()))) {
            throw AppException.unprocessable("fingerprint_mismatch", "指纹不一致",
                    "文件里的签名者与你确认的不是同一把密钥。");
        }
        if (!sameFingerprint(request.fingerprint(), computedKeyId)) {
            throw fingerprintRequired(computedKeyId, request.alias());
        }
        String alias = blankToNull(request.alias());
        if (alias == null) {
            alias = uniqueAlias("未知签名者 " + KeyRecord.shortFingerprint(computedKeyId));
        }
        KeyRecord record = vaultService.importPublic(canonical, alias, "", TrustState.TRUSTED);
        return KeyItem.of(record);
    }

    @PostMapping("/{keyId}/export")
    public ExportResponse export(@PathVariable("keyId") String keyId,
                                 @Valid @RequestBody KeyExportRequest request) {
        String format = keyExportService.normalizeFormat(request.format());
        if (keyExportService.isPrivateFormat(format)
                && !Boolean.TRUE.equals(request.confirmPlaintextPrivate())) {
            throw AppException.conflict("plaintext_private_confirm_required", "需要确认导出明文私钥",
                    "任何拿到私钥文件的人都能冒充你，请先勾选确认。");
        }
        KeyRecord record = requireRecord(keyId);
        byte[] pkcs8 = keyExportService.isPrivateFormat(format) ? vaultService.privateKeyPkcs8(keyId) : null;
        Path target = dialogManager.consumePath(request.dialogId());
        if (Files.exists(target)) {
            throw AppException.conflict("export_exists", "目标文件已存在",
                    "请换一个文件名，避免覆盖已有文件。");
        }
        KeyExportService.ExportResult result = keyExportService.export(format, record, pkcs8, target);
        String warning = "";
        if (keyExportService.isPrivateFormat(format)) {
            // 计划 11.5：明文私钥导出后必须收紧 ACL；不支持 ACL 的路径要明确警告，不能静默
            boolean aclApplied = top.cdmking.websm2.windows.AclService.restrictToCurrentUser(target);
            if (!aclApplied) {
                warning = "目标位置可能不支持仅当前用户的权限收紧（例如 FAT32 或网络共享）。"
                        + "明文私钥文件可能被本机其他用户读取，请尽快移动到受控目录。";
            }
        }
        return new ExportResponse(result.format(), result.fileName(), result.keyId(), warning);
    }

    @PatchMapping("/{keyId}")
    public KeyItem patch(@PathVariable("keyId") String keyId, @RequestBody KeyPatchRequest request) {
        vaultService.updateMeta(keyId, request.alias(), request.note());
        return KeyItem.of(requireRecord(keyId));
    }

    @DeleteMapping("/{keyId}")
    public ResponseEntity<Void> delete(@PathVariable("keyId") String keyId,
                                       @RequestBody(required = false) KeyDeleteRequest request) {
        if (request == null || !Boolean.TRUE.equals(request.confirm())) {
            throw AppException.badRequest("confirm_required", "需要先确认",
                    "删除密钥不可撤销，会先导出再删除。");
        }
        vaultService.delete(keyId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{keyId}/trust")
    public KeyItem trust(@PathVariable("keyId") String keyId, @RequestBody TrustRequest request) {
        boolean trusted = Boolean.TRUE.equals(request.trusted());
        KeyRecord record = requireRecord(keyId);
        if (trusted) {
            if (!sameFingerprint(request.fingerprint(), record.keyId())) {
                throw fingerprintRequired(record.keyId(), record.alias());
            }
            vaultService.setTrust(keyId, true);
        } else {
            if (record.type() != KeyType.PUBLIC) {
                throw AppException.conflict("cannot_untrust_own", "不能撤销自己的密钥",
                        "只有导入的联系人公钥可以撤销信任。");
            }
            vaultService.setTrust(keyId, false);
        }
        return KeyItem.of(requireRecord(keyId));
    }

    // ---- 内部：导入实现 ----

    private KeyItem importFromPem(KeyImportRequest request) {
        String pem = request.pem();
        if (pem.getBytes(StandardCharsets.UTF_8).length > MAX_PEM_BYTES) {
            throw AppException.unprocessable("import_too_large", "公钥文本过大",
                    "公钥 PEM 不应超过 64 KB。");
        }
        if (PemCodec.containsEncryptedPrivateKey(pem)) {
            throw AppException.unprocessable("encrypted_private_key_rejected", "不接受加密私钥",
                    "首版不支持导入加密私钥。");
        }
        if (PemCodec.containsPrivateKey(pem)) {
            throw AppException.unprocessable("private_key_paste_rejected", "不接受私钥文本",
                    "请只粘贴公钥（-----BEGIN PUBLIC KEY-----）。私钥请用 .smpair 文件导入。");
        }
        return importPublicText(pem, request.alias(), request.confirmFingerprint());
    }

    private KeyItem importPublicText(String text, String alias, String confirmFingerprint) {
        byte[] der;
        try {
            List<PemCodec.Block> blocks = PemCodec.parseAll(text);
            PemCodec.Block block = PemCodec.findBlock(blocks, "PUBLIC KEY");
            der = block != null ? block.der() : PemCodec.singleDer(text, "PUBLIC KEY");
        } catch (RuntimeException e) {
            throw AppException.unprocessable("invalid_public_key", "公钥无法解析",
                    "请确认这是本工具导出的 .pub 文件或公钥 PEM。");
        }
        byte[] canonical;
        String keyId;
        try {
            canonical = SpkiCodec.canonicalSpki(der);
            keyId = SpkiCodec.keyId(canonical);
        } catch (RuntimeException e) {
            throw AppException.unprocessable("invalid_public_key", "公钥无法解析",
                    "曲线或公钥点校验未通过。");
        }
        KeyRecord existing = findByKeyId(keyId);
        if (existing != null) {
            if (existing.type() == KeyType.KEYPAIR) {
                throw AppException.conflict("key_exists", "这个密钥已经在库里",
                        "相同公钥的密钥对已存在，无需重复导入。");
            }
            if (!sameFingerprint(confirmFingerprint, keyId)) {
                throw fingerprintRequired(keyId, alias);
            }
            return KeyItem.of(existing);
        }
        if (!sameFingerprint(confirmFingerprint, keyId)) {
            throw fingerprintRequired(keyId, alias);
        }
        String effectiveAlias = blankToNull(alias);
        if (effectiveAlias == null) {
            effectiveAlias = uniqueAlias("联系人 " + KeyRecord.shortFingerprint(keyId));
        }
        KeyRecord record = vaultService.importPublic(canonical, effectiveAlias, "", TrustState.TRUSTED);
        return KeyItem.of(record);
    }

    private KeyItem importPair(String text, String alias, boolean confirmedPlaintextPrivate) {
        if (!confirmedPlaintextPrivate) {
            throw AppException.conflict("plaintext_private_confirm_required", "需要确认导入明文私钥",
                    "导入 .smpair 等同于把明文私钥放到本机密钥库，请先勾选确认。");
        }
        List<PemCodec.Block> blocks = PemCodec.parseAll(text);
        PemCodec.Block publicBlock = PemCodec.findBlock(blocks, "PUBLIC KEY");
        PemCodec.Block privateBlock = PemCodec.findBlock(blocks, "PRIVATE KEY");
        if (publicBlock == null || privateBlock == null) {
            throw AppException.unprocessable("invalid_pair", "成对密钥文件不完整",
                    "需要同时包含 PUBLIC KEY 与 PRIVATE KEY 两块。");
        }
        byte[] canonicalSpki;
        byte[] canonicalPkcs8;
        String keyId;
        try {
            canonicalSpki = SpkiCodec.canonicalSpki(publicBlock.der());
            canonicalPkcs8 = SpkiCodec.canonicalPkcs8(privateBlock.der());
            keyId = SpkiCodec.keyId(canonicalSpki);
        } catch (RuntimeException e) {
            throw AppException.unprocessable("invalid_pair", "成对密钥无法解析",
                    "曲线或密钥点校验未通过。");
        }
        if (!java.security.MessageDigest.isEqual(SpkiCodec.canonicalSpki(SpkiCodec.spkiFromPkcs8(canonicalPkcs8)),
                canonicalSpki)) {
            throw AppException.unprocessable("key_pair_mismatch", "公私钥不匹配",
                    "这个文件里的公钥和私钥不是一对。");
        }
        KeyRecord existing = findByKeyId(keyId);
        if (existing != null && existing.type() == KeyType.KEYPAIR) {
            throw AppException.conflict("key_exists", "这个密钥已经在库里",
                    "相同密钥对已存在，无需重复导入。");
        }
        KeyMaterial material = sm2KeyService.fromKeyPair(canonicalSpki, canonicalPkcs8);
        sm2KeyService.selfTest(material);
        String effectiveAlias = blankToNull(alias);
        if (effectiveAlias == null) {
            effectiveAlias = uniqueAlias("我的密钥 " + KeyRecord.shortFingerprint(keyId));
        }
        KeyRecord record = vaultService.importPair(canonicalSpki, canonicalPkcs8, effectiveAlias, "");
        return KeyItem.of(record);
    }

    // ---- 内部工具 ----

    private KeyRecord requireRecord(String keyId) {
        KeyRecord record = findByKeyId(keyId);
        if (record == null) {
            throw AppException.notFound("key_not_found", "找不到这个密钥",
                    "它可能已被删除，请刷新列表。");
        }
        return record;
    }

    private KeyRecord findByKeyId(String keyId) {
        if (keyId == null) {
            return null;
        }
        String wanted = normalizeHex(keyId);
        for (KeyRecord record : vaultService.listKeys()) {
            if (record.keyId() != null && normalizeHex(record.keyId()).equalsIgnoreCase(wanted)) {
                return record;
            }
        }
        return null;
    }

    private String uniqueAlias(String base) {
        List<KeyRecord> records = vaultService.listKeys();
        String candidate = base;
        int index = 2;
        while (aliasTaken(records, candidate)) {
            candidate = base + " " + index;
            index++;
        }
        return candidate;
    }

    private boolean aliasTaken(List<KeyRecord> records, String alias) {
        for (KeyRecord record : records) {
            if (record.alias() != null && record.alias().equalsIgnoreCase(alias)) {
                return true;
            }
        }
        return false;
    }

    private AppException fingerprintRequired(String keyId, String alias) {
        return AppException.builder(409, "fingerprint_confirmation_required", "请核对指纹",
                        "导入或信任前，请通过另一条可信渠道核对密钥指纹。")
                .reason("未提供或提供的指纹与服务端计算结果不一致")
                .next("核对指纹")
                .next("确认后重新提交")
                .data("keyId", keyId)
                .data("fingerprint", KeyRecord.formatFingerprint(keyId))
                .data("alias", alias == null ? "" : alias)
                .build();
    }

    private static boolean sameFingerprint(String presented, String expectedHex) {
        if (presented == null) {
            return false;
        }
        String normalized = normalizeHex(presented);
        return !normalized.isEmpty() && normalized.equalsIgnoreCase(normalizeHex(expectedHex));
    }

    static String normalizeHex(String value) {
        if (value == null) {
            return "";
        }
        return value.replaceAll("[\\s:：]", "").toUpperCase(Locale.ROOT);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
