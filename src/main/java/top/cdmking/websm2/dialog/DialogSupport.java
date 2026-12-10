package top.cdmking.websm2.dialog;

import top.cdmking.websm2.error.AppException;

import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/**
 * dialog 包内部共用的常量、标题/过滤器/扩展名推导与 Windows 辅助判断。
 * <p>
 * 这里的值全部是服务端固定映射：前端只能选择 {@link DialogPurpose}，不能传任意扩展名、
 * CLSID、命令或路径（计划 9.4 / 11.8）。
 */
final class DialogSupport {

    /** Windows 用户取消时 {@code IFileDialog::Show} 返回的 HRESULT：HRESULT_FROM_WIN32(ERROR_CANCELLED=1223)。 */
    static final int HRESULT_ERROR_CANCELLED = 0x800704C7;

    // ---- IFileDialog::SetOptions 用的 FILEOPENDIALOGOPTIONS ----
    static final int FOS_OVERWRITEPROMPT = 0x00000002;
    static final int FOS_NOCHANGEDIR = 0x00000008;
    static final int FOS_FORCEFILESYSTEM = 0x00000040;
    static final int FOS_PATHMUSTEXIST = 0x00000800;
    static final int FOS_FILEMUSTEXIST = 0x00001000;

    /** 打开：必须选择已存在的文件系统文件，不允许多选，不改变进程当前目录。 */
    static final int OPEN_OPTIONS = FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR;
    /** 保存：覆盖前提示、目录必须存在、只接受文件系统路径、不改变当前目录。 */
    static final int SAVE_OPTIONS = FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST
            | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR;

    // ---- IFileDialog / IShellItem vtable 索引（IUnknown 0/1/2，IModalWindow 3，IFileDialog 从 4 开始）----
    static final int VTBL_SHOW = 3;
    static final int VTBL_RELEASE = 2;
    static final int VTBL_SET_FILE_TYPES = 4;
    static final int VTBL_SET_OPTIONS = 9;
    static final int VTBL_SET_FILE_NAME = 15;
    static final int VTBL_SET_TITLE = 17;
    static final int VTBL_GET_RESULT = 20;
    static final int VTBL_SET_DEFAULT_EXTENSION = 22;
    static final int VTBL_OPEN_GET_RESULTS = 27;
    static final int VTBL_ARRAY_GET_COUNT = 7;
    static final int VTBL_ARRAY_GET_ITEM_AT = 8;
    static final int VTBL_ITEM_GET_DISPLAY_NAME = 5;

    /** {@code SIGDN_FILESYSPATH}：取 IShellItem 的文件系统全路径。 */
    static final int SIGDN_FILESYSPATH = 0x80058000;

    /** 从 {@code GetForegroundWindow()} 到枚举/置前之间允许的重试窗口。 */
    static final long WINDOW_DISCOVER_MILLIS = 500L;

    private DialogSupport() {
    }

    static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    static boolean succeeded(int hresult) {
        return hresult >= 0;
    }

    static boolean failed(int hresult) {
        return hresult < 0;
    }

    static String hex(int hresult) {
        return String.format(Locale.ROOT, "0x%08X", hresult);
    }

    /** HRESULT_FROM_WIN32：把 Win32/Common Dialog 错误码转换为可写进 detail 的 HRESULT。 */
    static String hresultFromWin32(int error) {
        if (error == 0) {
            return "";
        }
        int hr = error <= 0 ? error : (0x80070000 | (error & 0xFFFF));
        return hex(hr);
    }

    /** 对话框标题：按操作与用途变化（计划 9.4）。 */
    static String titleFor(DialogPurpose purpose, boolean save) {
        if (save) {
            return switch (purpose) {
                case KEY_EXPORT_PUB -> "保存公钥文件";
                case KEY_EXPORT_PRIVATE -> "保存私钥文件";
                case KEY_EXPORT_PAIR -> "保存密钥对文件";
                case VAULT_BACKUP -> "保存密钥库副本";
                case OUTPUT_SAVE -> "选择保存位置";
                default -> "保存文件";
            };
        }
        return switch (purpose) {
            case FILE_ENCRYPT -> "选择要加密的文件";
            case FILE_DECRYPT -> "选择要解密的文件";
            case KEY_IMPORT_PUB -> "导入公钥或密钥对文件";
            case VAULT_RESTORE -> "选择密钥库备份文件";
            default -> "选择文件";
        };
    }

    /** 过滤器：只允许预定义集合，不接受前端任意扩展名（计划 9.4 / 10.3）。 */
    static List<FilterSpec> filtersFor(DialogPurpose purpose) {
        return switch (purpose.fileType()) {
            case SMC -> List.of(new FilterSpec("SM2 密文文件 (*.smc)", "*.smc"));
            case PUB -> List.of(new FilterSpec("公钥文件 (*.pub)", "*.pub"));
            case PUB_PAIR -> List.of(
                    new FilterSpec("公钥或密钥对文件 (*.pub;*.smpair)", "*.pub;*.smpair"),
                    new FilterSpec("公钥文件 (*.pub)", "*.pub"),
                    new FilterSpec("密钥对文件 (*.smpair)", "*.smpair"));
            case KEY -> List.of(new FilterSpec("私钥文件 (*.key)", "*.key"));
            case SMPAIR -> List.of(new FilterSpec("密钥对文件 (*.smpair)", "*.smpair"));
            case WSK -> List.of(new FilterSpec("密钥库文件 (*.wsk)", "*.wsk"));
            case ANY -> List.of(new FilterSpec("所有文件 (*.*)", "*.*"));
        };
    }

    /** 用途自带的权威扩展名（为空表示由调用方按来源文件名决定）。 */
    static String canonicalExtension(DialogPurpose purpose) {
        return switch (purpose) {
            case KEY_EXPORT_PUB -> "pub";
            case KEY_EXPORT_PRIVATE -> "key";
            case KEY_EXPORT_PAIR -> "smpair";
            case VAULT_BACKUP -> "wsk";
            default -> "";
        };
    }

    /**
     * 归一化保存对话框的默认扩展名。
     * <p>
     * 导出类用途一律用服务端权威扩展名，忽略前端传入值；其余用途（如解密后的“另存为”）
     * 只接受 {@code [A-Za-z0-9]{1,8}} 的安全 token，避免把前端输入当作路径/命令拼接。
     */
    static String normalizeDefaultExtension(DialogPurpose purpose, String requested) {
        String canonical = canonicalExtension(purpose);
        if (!canonical.isEmpty()) {
            return canonical;
        }
        String ext = requested == null ? "" : requested.trim();
        if (ext.startsWith(".")) {
            ext = ext.substring(1);
        }
        if (ext.isEmpty()) {
            return "";
        }
        if (!ext.matches("[A-Za-z0-9]{1,8}")) {
            throw AppException.badRequest("dialog_extension_invalid", "扩展名不可用",
                    "默认扩展名只能包含字母和数字，最多 8 个字符。");
        }
        return ext.toLowerCase(Locale.ROOT);
    }

    /**
     * 校验建议文件名：只接受单个文件名，拒绝路径分隔符、{@code ..}、控制字符与 Windows 非法字符。
     *
     * @return 去首尾空白后的文件名；空白输入返回 {@code null}（不预填文件名）
     */
    static String validateSuggestedName(String suggestedName) {
        if (suggestedName == null) {
            return null;
        }
        String name = suggestedName.trim();
        if (name.isEmpty()) {
            return null;
        }
        if (name.length() > 255) {
            throw invalidName();
        }
        if (name.contains("/") || name.contains("\\") || name.contains("..")
                || name.contains(":") || name.contains("\0")) {
            throw invalidName();
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw invalidName();
            }
        }
        return name;
    }

    private static AppException invalidName() {
        return AppException.builder(400, "dialog_name_invalid", "文件名不可用",
                        "建议的文件名不能包含路径分隔符、.. 或系统非法字符。")
                .reason("前端传入的 suggestedName 不是单个文件名")
                .next("重新选择保存位置")
                .build();
    }

    /**
     * 校验原生窗口返回的路径（主路径与兜底路径共用）：
     * <ul>
     *   <li>转为绝对路径并 normalize，避免相对路径/尾随分隔符；</li>
     *   <li>保存：父目录必须存在，缺扩展名时补服务端默认扩展名（如 .pub）；</li>
     *   <li>打开：必须是已存在的普通文件。</li>
     * </ul>
     * 返回的 {@link NativeDialogResult} 只带路径与结构化失败原因，不会包含前端/用户输入。
     */
    static NativeDialogResult finishPath(Path rawPath, DialogRequest request) {
        try {
            Path path = rawPath.toAbsolutePath().normalize();
            if (request.save()) {
                Path fileName = path.getFileName();
                String extension = request.defaultExtension();
                if (fileName != null && extension != null && !extension.isBlank()
                        && fileName.toString().lastIndexOf('.') < 0) {
                    path = path.resolveSibling(fileName + "." + extension);
                }
                Path parent = path.getParent();
                if (parent == null || !Files.isDirectory(parent)) {
                    return NativeDialogResult.failed(NativeDialogResult.Failure.PATH_INVALID,
                            "保存目录不存在或不可用", null);
                }
            } else if (!Files.isRegularFile(path)) {
                return NativeDialogResult.failed(NativeDialogResult.Failure.PATH_INVALID,
                        "所选文件不存在或不是普通文件", null);
            }
            return NativeDialogResult.selected(path);
        } catch (InvalidPathException | SecurityException e) {
            return NativeDialogResult.failed(NativeDialogResult.Failure.PATH_INVALID,
                    "系统返回的路径无法识别", null);
        }
    }

    /** 过滤器条目：显示名 + 通配符。 */
    record FilterSpec(String label, String pattern) {
    }
}
