package top.cdmking.websm2.dialog;

/**
 * 一次原生文件选择请求（仅在服务端内部流转，不接受前端传入的任意命令/路径）。
 * <p>
 * 标题、过滤器、默认扩展名都由 {@link DialogPurpose} 与服务端配置推导；
 * {@code suggestedName} 只允许单个文件名，且经过 {@link DialogSupport#validateSuggestedName} 校验。
 */
public record DialogRequest(
        boolean save,
        DialogPurpose purpose,
        String title,
        String suggestedName,
        String defaultExtension) {

    public static DialogRequest open(DialogPurpose purpose) {
        if (purpose == null) {
            throw new IllegalArgumentException("对话框用途不能为空");
        }
        return new DialogRequest(false, purpose, DialogSupport.titleFor(purpose, false), null, "");
    }

    public static DialogRequest save(DialogPurpose purpose, String suggestedName, String defaultExtension) {
        if (purpose == null) {
            throw new IllegalArgumentException("对话框用途不能为空");
        }
        return new DialogRequest(true, purpose, DialogSupport.titleFor(purpose, true),
                suggestedName, defaultExtension == null ? "" : defaultExtension);
    }
}
