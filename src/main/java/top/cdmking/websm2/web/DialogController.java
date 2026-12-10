package top.cdmking.websm2.web;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import top.cdmking.websm2.dialog.DialogInfo;
import top.cdmking.websm2.dialog.DialogManager;
import top.cdmking.websm2.dialog.DialogPurpose;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.web.dto.DialogOpenRequest;
import top.cdmking.websm2.web.dto.DialogResponse;
import top.cdmking.websm2.web.dto.DialogSaveRequest;

import java.util.Locale;

/**
 * Explorer 对话框接口（计划 10.3）：立即返回 {@code dialogId}，前端轮询状态。
 * 只返回显示元数据，不返回绝对路径。
 */
@RestController
@RequestMapping("/api/dialog")
public class DialogController {

    private final DialogManager dialogManager;

    public DialogController(DialogManager dialogManager) {
        this.dialogManager = dialogManager;
    }

    @PostMapping("/open")
    public ResponseEntity<DialogResponse> open(@Valid @RequestBody DialogOpenRequest request) {
        DialogPurpose purpose = parsePurpose(request.purpose());
        String dialogId = dialogManager.open(purpose);
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(new DialogResponse(dialogId));
    }

    @PostMapping("/save")
    public ResponseEntity<DialogResponse> save(@Valid @RequestBody DialogSaveRequest request) {
        DialogPurpose purpose = parsePurpose(request.purpose());
        String dialogId = dialogManager.openSave(purpose, request.suggestedName(), request.defaultExtension());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(new DialogResponse(dialogId));
    }

    @GetMapping("/{id}")
    public DialogInfo get(@PathVariable("id") String dialogId) {
        return dialogManager.get(dialogId);
    }

    /** 刷新/新标签页时重建“当前选择”，不依赖浏览器存储。 */
    @GetMapping("/current")
    public DialogInfo current() {
        return dialogManager.current();
    }

    @PostMapping("/{id}/cancel")
    public ResponseEntity<Void> cancel(@PathVariable("id") String dialogId) {
        dialogManager.cancel(dialogId);
        return ResponseEntity.status(HttpStatus.ACCEPTED).build();
    }

    private DialogPurpose parsePurpose(String purpose) {
        if (purpose == null || purpose.isBlank()) {
            throw AppException.badRequest("invalid_purpose", "参数不完整", "缺少对话框用途。");
        }
        try {
            return DialogPurpose.valueOf(purpose.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw AppException.badRequest("invalid_purpose", "不支持的对话框用途",
                    "对话框用途只能是预定义值。");
        }
    }
}
