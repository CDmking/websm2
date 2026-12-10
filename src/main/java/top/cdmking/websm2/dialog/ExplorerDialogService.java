package top.cdmking.websm2.dialog;

import com.sun.jna.Function;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.platform.win32.Guid;
import com.sun.jna.platform.win32.Ole32;
import com.sun.jna.platform.win32.WinDef.HWND;
import com.sun.jna.platform.win32.WinNT.HRESULT;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Explorer 现代文件对话框主路径（计划 9.2）：JNA 手写 COM vtable 调用
 * {@code IFileOpenDialog} / {@code IFileSaveDialog}。
 * <p>
 * JNA 5.19.1 没有这些接口的高层封装，因此这里显式定义固定 CLSID/IID、vtable 索引与
 * {@code Show / SetOptions / SetTitle / SetFileTypes / SetFileName / SetDefaultExtension /
 * GetResults / GetResult / GetDisplayName} 调用；字符串用 {@code CoTaskMemFree} 释放，
 * 所有 COM 接口在 finally 中按 “字符串 → IShellItem → IShellItemArray → 对话框” 顺序 Release。
 * <p>
 * 本类只在 {@link ComWorker} 的专用 STA 线程上被调用，不做线程判断，也不接受前端传入的
 * CLSID/命令/路径。
 */
@Component
public final class ExplorerDialogService implements NativeFileDialog {

    private static final Logger LOG = LoggerFactory.getLogger(ExplorerDialogService.class);

    // 固定 CLSID/IID（计划 9.1 / 11.8）：绝不接受用户输入。
    private static final Guid.GUID CLSID_FILE_OPEN =
            new Guid.GUID("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7");
    private static final Guid.GUID IID_FILE_OPEN =
            new Guid.GUID("d57c7288-d4ad-4768-be02-9d969532d960");
    private static final Guid.GUID CLSID_FILE_SAVE =
            new Guid.GUID("C0A651F5-B48B-11d2-B5ED-006097C686F6");
    private static final Guid.GUID IID_FILE_SAVE =
            new Guid.GUID("84bcc473-f4a0-4e1e-8e4e-3ba0a4b8b9f5");

    /** CLSCTX_INPROC_SERVER：对话框是进程内 COM 组件。 */
    private static final int CLSCTX_INPROC_SERVER = 0x00000001;

    @Override
    public NativeDialogResult show(DialogRequest request, HWND owner) {
        if (request == null) {
            return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL, "对话框请求为空", null);
        }
        Pointer dialog = null;
        Pointer results = null;
        Pointer item = null;
        Pointer displayName = null;
        try {
            PointerByReference dialogRef = new PointerByReference();
            Guid.GUID clsid = request.save() ? CLSID_FILE_SAVE : CLSID_FILE_OPEN;
            Guid.GUID iid = request.save() ? IID_FILE_SAVE : IID_FILE_OPEN;
            clsid.write();
            iid.write();
            HRESULT createHr = Ole32.INSTANCE.CoCreateInstance(
                    clsid, Pointer.NULL, CLSCTX_INPROC_SERVER, iid, dialogRef);
            int createCode = createHr == null ? -1 : createHr.intValue();
            if (DialogSupport.failed(createCode) || dialogRef.getValue() == null) {
                return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                        "CoCreateInstance(IFileDialog) 失败", DialogSupport.hex(createCode));
            }
            dialog = dialogRef.getValue();

            int options = request.save() ? DialogSupport.SAVE_OPTIONS : DialogSupport.OPEN_OPTIONS;
            int hr = invoke(dialog, DialogSupport.VTBL_SET_OPTIONS, options);
            if (DialogSupport.failed(hr)) {
                return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                        "IFileDialog::SetOptions 失败", DialogSupport.hex(hr));
            }

            List<Memory> keepAlive = new ArrayList<>(8);
            int filterCount = setFileTypes(dialog, request, keepAlive);
            if (filterCount < 0) {
                return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                        "IFileDialog::SetFileTypes 失败", DialogSupport.hex(filterCount));
            }

            if (request.suggestedName() != null && !request.suggestedName().isBlank()) {
                hr = invoke(dialog, DialogSupport.VTBL_SET_FILE_NAME, new WString(request.suggestedName()));
                if (DialogSupport.failed(hr)) {
                    return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                            "IFileDialog::SetFileName 失败", DialogSupport.hex(hr));
                }
            }
            if (request.save() && request.defaultExtension() != null
                    && !request.defaultExtension().isBlank()) {
                hr = invoke(dialog, DialogSupport.VTBL_SET_DEFAULT_EXTENSION,
                        new WString(request.defaultExtension()));
                if (DialogSupport.failed(hr)) {
                    return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                            "IFileDialog::SetDefaultExtension 失败", DialogSupport.hex(hr));
                }
            }

            String title = request.title();
            if (title != null && !title.isBlank()) {
                hr = invoke(dialog, DialogSupport.VTBL_SET_TITLE, new WString(title));
                if (DialogSupport.failed(hr)) {
                    return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                            "IFileDialog::SetTitle 失败", DialogSupport.hex(hr));
                }
            }

            // 模态阻塞：在本 STA 线程的消息循环中等待用户操作。
            int showHr = invoke(dialog, DialogSupport.VTBL_SHOW, owner);
            if (showHr == DialogSupport.HRESULT_ERROR_CANCELLED) {
                return NativeDialogResult.cancelled();
            }
            if (DialogSupport.failed(showHr)) {
                return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                        "IFileDialog::Show 失败", DialogSupport.hex(showHr));
            }

            if (request.save()) {
                PointerByReference itemRef = new PointerByReference();
                hr = invoke(dialog, DialogSupport.VTBL_GET_RESULT, itemRef);
                if (DialogSupport.failed(hr) || itemRef.getValue() == null) {
                    return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                            "IFileSaveDialog::GetResult 失败", DialogSupport.hex(hr));
                }
                item = itemRef.getValue();
            } else {
                PointerByReference resultsRef = new PointerByReference();
                hr = invoke(dialog, DialogSupport.VTBL_OPEN_GET_RESULTS, resultsRef);
                if (DialogSupport.failed(hr) || resultsRef.getValue() == null) {
                    return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                            "IFileOpenDialog::GetResults 失败", DialogSupport.hex(hr));
                }
                results = resultsRef.getValue();
                IntByReference count = new IntByReference();
                hr = invoke(results, DialogSupport.VTBL_ARRAY_GET_COUNT, count);
                if (DialogSupport.failed(hr)) {
                    return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                            "IShellItemArray::GetCount 失败", DialogSupport.hex(hr));
                }
                // SetOptions 未设置 FOS_ALLOWMULTISELECT，预期恰好 1 个；多于 1 直接报错。
                if (count.getValue() != 1) {
                    return NativeDialogResult.failed(
                            count.getValue() > 1
                                    ? NativeDialogResult.Failure.MULTIPLE_FILES
                                    : NativeDialogResult.Failure.PATH_INVALID,
                            "GetResults 返回条目数=" + count.getValue(), null);
                }
                PointerByReference itemRef = new PointerByReference();
                hr = invoke(results, DialogSupport.VTBL_ARRAY_GET_ITEM_AT, 0, itemRef);
                if (DialogSupport.failed(hr) || itemRef.getValue() == null) {
                    return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                            "IShellItemArray::GetItemAt 失败", DialogSupport.hex(hr));
                }
                item = itemRef.getValue();
            }

            PointerByReference nameRef = new PointerByReference();
            hr = invoke(item, DialogSupport.VTBL_ITEM_GET_DISPLAY_NAME,
                    DialogSupport.SIGDN_FILESYSPATH, nameRef);
            if (DialogSupport.failed(hr) || nameRef.getValue() == null) {
                return NativeDialogResult.failed(NativeDialogResult.Failure.PATH_INVALID,
                        "IShellItem::GetDisplayName 失败", DialogSupport.hex(hr));
            }
            displayName = nameRef.getValue();
            String raw = displayName.getWideString(0);
            Ole32.INSTANCE.CoTaskMemFree(displayName);
            displayName = null;

            if (raw == null || raw.isBlank()) {
                return NativeDialogResult.failed(NativeDialogResult.Failure.PATH_INVALID,
                        "系统返回空文件路径", null);
            }
            // 少数第三方对话框会给路径加引号；防御性去掉（不拼接任何前端输入）。
            if (raw.length() >= 2 && raw.startsWith("\"") && raw.endsWith("\"")) {
                raw = raw.substring(1, raw.length() - 1);
            }
            return DialogSupport.finishPath(Path.of(raw), request);
        } catch (Throwable t) {
            // 任何异常路径都先释放（finally），再返回结构化失败；detail 不含堆栈/路径。
            LOG.debug("Explorer COM 文件对话框调用异常：{}", t.getClass().getSimpleName());
            return NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                    "COM 调用异常：" + t.getClass().getSimpleName(), null);
        } finally {
            if (displayName != null) {
                try {
                    Ole32.INSTANCE.CoTaskMemFree(displayName);
                } catch (Throwable ignored) {
                    // 释放失败不影响结果。
                }
            }
            release(item);
            release(results);
            release(dialog);
        }
    }

    /**
     * 设置过滤器。
     *
     * @return 过滤器数量；失败返回 HRESULT（负数）
     */
    private static int setFileTypes(Pointer dialog, DialogRequest request, List<Memory> keepAlive) {
        List<DialogSupport.FilterSpec> specs = DialogSupport.filtersFor(request.purpose());
        if (specs.isEmpty()) {
            return 0;
        }
        int pointerSize = Native.POINTER_SIZE;
        Memory memory = new Memory((long) specs.size() * 2L * pointerSize);
        for (int i = 0; i < specs.size(); i++) {
            // COMDLG_FILTERSPEC 是两个 LPCWSTR 的连续数组；这里用 Memory 手工布局，
            // 避免 WString 不是 PointerType、无法直接写入结构体的限制。
            Memory label = wide(specs.get(i).label());
            Memory pattern = wide(specs.get(i).pattern());
            keepAlive.add(label);
            keepAlive.add(pattern);
            long offset = (long) i * 2L * pointerSize;
            memory.setPointer(offset, label);
            memory.setPointer(offset + pointerSize, pattern);
        }
        return invoke(dialog, DialogSupport.VTBL_SET_FILE_TYPES, specs.size(), memory);
    }

    /** 分配 NUL 结尾的 UTF-16 缓冲区（调用方把它放进 keepAlive 列表保证存活）。 */
    private static Memory wide(String value) {
        Memory memory = new Memory((value.length() + 1L) * 2L);
        memory.setWideString(0, value);
        return memory;
    }

    /**
     * 调用 COM vtable：
     * <ol>
     *   <li>COM 对象首指针即 vtable 指针；</li>
     *   <li>vtable 中按 {@code Native.POINTER_SIZE} 取第 index 个函数指针；</li>
     *   <li>使用 {@link Function#ALT_CONVENTION}（stdcall；x64 上等同于 C 调用约定）。</li>
     * </ol>
     */
    private static int invoke(Pointer com, int index, Object... args) {
        if (com == null) {
            throw new IllegalStateException("COM 接口指针为空");
        }
        Pointer vtable = com.getPointer(0);
        if (vtable == null) {
            throw new IllegalStateException("COM vtable 为空");
        }
        Pointer slot = vtable.getPointer((long) index * Native.POINTER_SIZE);
        if (slot == null) {
            throw new IllegalStateException("COM vtable 槽位为空：" + index);
        }
        return Function.getFunction(slot, Function.ALT_CONVENTION).invokeInt(args);
    }

    private static void release(Pointer com) {
        if (com == null) {
            return;
        }
        try {
            invoke(com, DialogSupport.VTBL_RELEASE);
        } catch (Throwable ignored) {
            // Release 失败说明对象已失效，不值得传播。
        }
    }
}
