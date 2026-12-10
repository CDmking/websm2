package top.cdmking.websm2.dialog;

import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import com.sun.jna.platform.win32.WinDef.HWND;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.List;

/**
 * Comdlg32 兜底路径（计划 9.1 / 9.3）：手写 {@code OPENFILENAME} 结构调用
 * {@code GetOpenFileNameW} / {@code GetSaveFileNameW}。
 * <p>
 * JNA 5.19.1 没有高层封装，所以这里自己定义结构体与 {@code comdlg32} 接口。只有在
 * {@link ExplorerDialogService} 的 COM 调用抛异常/返回失败时才使用；同样在 STA 线程执行。
 * 用户取消时 {@code CommDlgExtendedError()} 返回 0，映射为 {@code CANCELLED}，不是错误。
 */
@Component
public final class LegacyOpenDialogService implements NativeFileDialog {

    private static final Logger LOG = LoggerFactory.getLogger(LegacyOpenDialogService.class);

    private static final int MAX_FILE_CHARS = 32 * 1024;

    // OPENFILENAME.Flags（OFN_*）
    private static final int OFN_OVERWRITEPROMPT = 0x00000002;
    private static final int OFN_NOCHANGEDIR = 0x00000008;
    private static final int OFN_PATHMUSTEXIST = 0x00000800;
    private static final int OFN_FILEMUSTEXIST = 0x00001000;
    private static final int OFN_EXPLORER = 0x00080000;

    private static final int OPEN_FLAGS =
            OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    private static final int SAVE_FLAGS =
            OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;

    @Override
    public NativeDialogResult show(DialogRequest request, HWND owner) {
        if (request == null) {
            return NativeDialogResult.failed(NativeDialogResult.Failure.LEGACY_CALL,
                    "对话框请求为空", null);
        }
        Comdlg32 api = ComdlgHolder.INSTANCE;
        if (api == null) {
            return NativeDialogResult.failed(NativeDialogResult.Failure.NOT_SUPPORTED,
                    "无法加载 comdlg32 原生库", null);
        }
        try {
            List<DialogSupport.FilterSpec> specs = DialogSupport.filtersFor(request.purpose());
            Memory filters = buildFilterList(specs);
            Memory title = request.title() == null || request.title().isBlank()
                    ? null : wide(request.title());
            Memory defaultExtension = request.save() && request.defaultExtension() != null
                    && !request.defaultExtension().isBlank()
                    ? wide(request.defaultExtension()) : null;
            Memory fileBuffer = new Memory((long) MAX_FILE_CHARS * 2L);
            if (request.save() && request.suggestedName() != null
                    && !request.suggestedName().isBlank()) {
                fileBuffer.setWideString(0, request.suggestedName());
            }

            OPENFILENAME ofn = new OPENFILENAME();
            ofn.lStructSize = ofn.size();
            ofn.hwndOwner = owner == null ? Pointer.NULL : owner.getPointer();
            ofn.hInstance = Pointer.NULL;
            ofn.lpstrFilter = filters;
            ofn.nMaxCustFilter = 0;
            ofn.nFilterIndex = 1;
            ofn.lpstrFile = fileBuffer;
            ofn.nMaxFile = MAX_FILE_CHARS;
            ofn.lpstrFileTitle = Pointer.NULL;
            ofn.nMaxFileTitle = 0;
            ofn.lpstrInitialDir = Pointer.NULL;
            ofn.lpstrTitle = title == null ? Pointer.NULL : title;
            ofn.Flags = request.save() ? SAVE_FLAGS : OPEN_FLAGS;
            ofn.lpstrDefExt = defaultExtension == null ? Pointer.NULL : defaultExtension;
            ofn.write();

            boolean confirmed = request.save()
                    ? api.GetSaveFileNameW(ofn)
                    : api.GetOpenFileNameW(ofn);
            if (!confirmed) {
                int error = safeExtendedError(api);
                if (error == 0) {
                    return NativeDialogResult.cancelled();
                }
                String hresult = DialogSupport.hresultFromWin32(error);
                return NativeDialogResult.failed(NativeDialogResult.Failure.LEGACY_CALL,
                        "GetOpenFileName/GetSaveFileName 失败（CommDlgExtendedError=0x"
                                + String.format("%04X", error) + "）",
                        hresult.isBlank() ? null : hresult);
            }
            String raw = fileBuffer.getWideString(0);
            if (raw == null || raw.isBlank()) {
                return NativeDialogResult.failed(NativeDialogResult.Failure.PATH_INVALID,
                        "系统返回空文件路径", null);
            }
            if (raw.length() >= 2 && raw.startsWith("\"") && raw.endsWith("\"")) {
                raw = raw.substring(1, raw.length() - 1);
            }
            return DialogSupport.finishPath(Path.of(raw), request);
        } catch (InvalidPathException e) {
            return NativeDialogResult.failed(NativeDialogResult.Failure.PATH_INVALID,
                    "系统返回的路径无法识别", null);
        } catch (Throwable t) {
            LOG.debug("Comdlg32 兜底文件对话框调用异常：{}", t.getClass().getSimpleName());
            return NativeDialogResult.failed(NativeDialogResult.Failure.LEGACY_CALL,
                    "兜底调用异常：" + t.getClass().getSimpleName(), null);
        }
    }

    private static int safeExtendedError(Comdlg32 api) {
        try {
            return api.CommDlgExtendedError();
        } catch (Throwable t) {
            return 0;
        }
    }

    /**
     * 构造过滤器缓冲：{@code 描述\0通配符\0} 重复，最后以额外 {@code \0} 结束。
     * 使用原始 {@link Memory} 保证与 Common Dialog 要求的双 NUL 结尾一致。
     */
    private static Memory buildFilterList(List<DialogSupport.FilterSpec> specs) {
        long chars = 1L;
        for (DialogSupport.FilterSpec spec : specs) {
            chars += spec.label().length() + 1L + spec.pattern().length() + 1L;
        }
        Memory memory = new Memory(chars * 2L);
        long offset = 0L;
        for (DialogSupport.FilterSpec spec : specs) {
            memory.setWideString(offset, spec.label());
            offset += (spec.label().length() + 1L) * 2L;
            memory.setWideString(offset, spec.pattern());
            offset += (spec.pattern().length() + 1L) * 2L;
        }
        memory.setWideString(offset, "");
        return memory;
    }

    private static Memory wide(String value) {
        Memory memory = new Memory((value.length() + 1L) * 2L);
        memory.setWideString(0, value);
        return memory;
    }

    /** comdlg32 原生接口（仅 ANSI/Unicode 的 W 版本；不接受动态函数名）。 */
    interface Comdlg32 extends Library {

        boolean GetOpenFileNameW(OPENFILENAME ofn);

        boolean GetSaveFileNameW(OPENFILENAME ofn);

        int CommDlgExtendedError();
    }

    /** 延迟加载：在无桌面/非 Windows 环境只需返回可读错误，不能让类初始化直接抛 UnsatisfiedLinkError。 */
    private static final class ComdlgHolder {
        private static final Comdlg32 INSTANCE = load();

        private static Comdlg32 load() {
            try {
                return Native.load("comdlg32", Comdlg32.class);
            } catch (Throwable t) {
                LOG.warn("无法加载 comdlg32 原生库：{}", t.getClass().getSimpleName());
                return null;
            }
        }
    }

    /**
     * 手写 {@code OPENFILENAME}（Unicode 版 tagOFNW）。字段顺序/对齐与 Windows SDK 一致；
     * {@code lStructSize = size()} 由 JNA 按当前平台计算。
     */
    @Structure.FieldOrder({"lStructSize", "hwndOwner", "hInstance", "lpstrFilter", "lpstrCustomFilter",
            "nMaxCustFilter", "nFilterIndex", "lpstrFile", "nMaxFile", "lpstrFileTitle",
            "nMaxFileTitle", "lpstrInitialDir", "lpstrTitle", "Flags", "nFileOffset",
            "nFileExtension", "lpstrDefExt", "lCustData", "lpfnHook", "lpTemplateName",
            "pvReserved", "dwReserved", "FlagsEx"})
    public static final class OPENFILENAME extends Structure {
        public int lStructSize;
        public Pointer hwndOwner;
        public Pointer hInstance;
        public Pointer lpstrFilter;
        public Pointer lpstrCustomFilter;
        public int nMaxCustFilter;
        public int nFilterIndex;
        public Pointer lpstrFile;
        public int nMaxFile;
        public Pointer lpstrFileTitle;
        public int nMaxFileTitle;
        public Pointer lpstrInitialDir;
        public Pointer lpstrTitle;
        public int Flags;
        public short nFileOffset;
        public short nFileExtension;
        public Pointer lpstrDefExt;
        public Pointer lCustData;
        public Pointer lpfnHook;
        public Pointer lpTemplateName;
        public Pointer pvReserved;
        public int dwReserved;
        public int FlagsEx;
    }
}
