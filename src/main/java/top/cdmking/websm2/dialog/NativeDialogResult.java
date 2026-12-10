package top.cdmking.websm2.dialog;

import java.nio.file.Path;

/**
 * 原生文件选择窗口的一次调用结果（计划 9.2/9.3）。
 * <p>
 * 结果只有三种：用户确认选择、用户取消、调用失败。失败时 {@code hresult} 是唯一允许
 * 出现在 {@code AppException.detail()} 里的技术字段；{@code message} 只用于服务端日志与
 * 中文原因说明，不允许包含绝对路径。
 */
public record NativeDialogResult(
        Outcome outcome,
        Path path,
        Failure failure,
        String message,
        String hresult) {

    /** 结果类型。 */
    public enum Outcome {
        SELECTED,
        CANCELLED,
        FAILED
    }

    /** 失败分类：决定 {@code DialogInfo.error} 的可读文案，不向前端暴露原始异常。 */
    public enum Failure {
        NONE,
        /** 当前不是交互式桌面会话或没有前台窗口，无法为对话框确定 owner。 */
        NO_DESKTOP,
        /** STA 线程上的 COM 初始化失败（HRESULT 记入 detail）。 */
        COM_INIT,
        /** IFileOpenDialog / IFileSaveDialog 调用失败或抛异常。 */
        COM_CALL,
        /** Comdlg32 兜底路径失败（HRESULT 由 CommDlgExtendedError 转换）。 */
        LEGACY_CALL,
        /** 对话框返回了多个文件（本工具只支持单文件）。 */
        MULTIPLE_FILES,
        /** 系统返回的路径不可用（不存在、目录不合法、无法解析）。 */
        PATH_INVALID,
        /** 当前系统不是 Windows（JNA 原生调用不可用）。 */
        NOT_SUPPORTED
    }

    public NativeDialogResult {
        if (outcome == null) {
            throw new IllegalArgumentException("outcome 不能为空");
        }
    }

    public static NativeDialogResult selected(Path path) {
        if (path == null) {
            throw new IllegalArgumentException("选中结果必须带路径");
        }
        return new NativeDialogResult(Outcome.SELECTED, path, Failure.NONE, "用户已选择文件", null);
    }

    public static NativeDialogResult cancelled() {
        return new NativeDialogResult(Outcome.CANCELLED, null, Failure.NONE, "用户取消", null);
    }

    public static NativeDialogResult failed(Failure failure, String message, String hresult) {
        Failure f = failure == null || failure == Failure.NONE ? Failure.COM_CALL : failure;
        return new NativeDialogResult(Outcome.FAILED, null, f, message == null ? "" : message, hresult);
    }

    public boolean isSelected() {
        return outcome == Outcome.SELECTED;
    }

    public boolean isCancelled() {
        return outcome == Outcome.CANCELLED;
    }

    public boolean isFailed() {
        return outcome == Outcome.FAILED;
    }
}
