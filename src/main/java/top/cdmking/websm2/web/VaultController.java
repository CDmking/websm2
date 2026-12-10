package top.cdmking.websm2.web;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import top.cdmking.websm2.dialog.DialogManager;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.vault.RestorePreview;
import top.cdmking.websm2.vault.VaultService;
import top.cdmking.websm2.vault.VaultStatus;
import top.cdmking.websm2.web.dto.AutoLockRequest;
import top.cdmking.websm2.web.dto.BackupResponse;
import top.cdmking.websm2.web.dto.ChangePasswordRequest;
import top.cdmking.websm2.web.dto.ChangePasswordResponse;
import top.cdmking.websm2.web.dto.DialogIdRequest;
import top.cdmking.websm2.web.dto.RestorePreviewRequest;
import top.cdmking.websm2.web.dto.RestoreRequest;
import top.cdmking.websm2.web.dto.RestoreResponse;
import top.cdmking.websm2.web.dto.VaultInitRequest;
import top.cdmking.websm2.web.dto.VaultUnlockRequest;

import java.nio.file.Path;
import java.util.Arrays;

/**
 * 密钥库接口（计划 10.4）：状态、初始化/解锁/锁定、改口令、备份与恢复、自动锁定。
 */
@RestController
@RequestMapping("/api/vault")
public class VaultController {

    private final VaultService vaultService;
    private final DialogManager dialogManager;

    public VaultController(VaultService vaultService, DialogManager dialogManager) {
        this.vaultService = vaultService;
        this.dialogManager = dialogManager;
    }

    @GetMapping("/status")
    public VaultStatus status() {
        return vaultService.status();
    }

    @PostMapping("/init")
    public ResponseEntity<Void> init(@Valid @RequestBody VaultInitRequest request) {
        char[] password = toChars(request.password());
        char[] confirm = toChars(request.confirm());
        try {
            vaultService.init(password, confirm);
            return ResponseEntity.status(HttpStatus.CREATED).build();
        } finally {
            wipe(password);
            wipe(confirm);
        }
    }

    @PostMapping("/unlock")
    public ResponseEntity<Void> unlock(@Valid @RequestBody VaultUnlockRequest request) {
        char[] password = toChars(request.password());
        try {
            vaultService.unlock(password);
            return ResponseEntity.noContent().build();
        } finally {
            wipe(password);
        }
    }

    @PostMapping("/lock")
    public ResponseEntity<Void> lock() {
        vaultService.lock();
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/auto-lock")
    public ResponseEntity<Void> autoLock(@Valid @RequestBody AutoLockRequest request) {
        vaultService.setAutoLockMinutes(request.minutes());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/change-password")
    public ChangePasswordResponse changePassword(@Valid @RequestBody ChangePasswordRequest request) {
        char[] oldPassword = toChars(request.oldPassword());
        char[] newPassword = toChars(request.newPassword());
        char[] confirm = toChars(request.confirm());
        try {
            vaultService.changePassword(oldPassword, newPassword, confirm);
            return new ChangePasswordResponse(
                    "已更换主口令。之前导出的备份文件仍然使用旧口令，恢复时需要输入旧口令。");
        } finally {
            wipe(oldPassword);
            wipe(newPassword);
            wipe(confirm);
        }
    }

    @PostMapping("/backup")
    public BackupResponse backup(@Valid @RequestBody DialogIdRequest request) {
        Path target = dialogManager.consumePath(request.dialogId());
        if (java.nio.file.Files.exists(target)) {
            // 保存框的覆盖确认是唯一的覆盖入口
            throw AppException.conflict("backup_exists", "目标文件已存在",
                    "请换一个文件名，避免覆盖已有文件。");
        }
        vaultService.backupTo(target);
        VaultStatus status = vaultService.status();
        long generation = status.currentGeneration() == null ? 0L : status.currentGeneration();
        return new BackupResponse(target.getFileName().toString(), generation);
    }

    @PostMapping("/restore/preview")
    public RestorePreview previewRestore(@Valid @RequestBody RestorePreviewRequest request) {
        Path source = dialogManager.peekPath(request.dialogId());
        char[] password = toChars(request.password());
        try {
            return vaultService.previewRestore(source, password);
        } finally {
            wipe(password);
        }
    }

    @PostMapping("/restore")
    public RestoreResponse restore(@Valid @RequestBody RestoreRequest request) {
        if (!Boolean.TRUE.equals(request.confirm())) {
            throw AppException.badRequest("confirm_required", "需要先确认",
                    "恢复会替换当前密钥库，请先勾选确认。");
        }
        Path source = dialogManager.consumePath(request.dialogId());
        char[] password = toChars(request.password());
        try {
            vaultService.restore(source, password);
            VaultStatus status = vaultService.status();
            return new RestoreResponse(true, status.recordCount());
        } finally {
            wipe(password);
        }
    }

    static char[] toChars(String value) {
        return value == null ? new char[0] : value.toCharArray();
    }

    static void wipe(char[] value) {
        if (value != null) {
            Arrays.fill(value, '\0');
        }
    }
}
