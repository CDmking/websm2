package top.cdmking.websm2.dialog;

import com.sun.jna.Pointer;
import com.sun.jna.platform.win32.COM.COMUtils;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.Ole32;
import com.sun.jna.platform.win32.User32;
import com.sun.jna.platform.win32.WinDef.HWND;
import com.sun.jna.platform.win32.WinDef.LPARAM;
import com.sun.jna.platform.win32.WinDef.WPARAM;
import com.sun.jna.platform.win32.WinNT.HANDLE;
import com.sun.jna.platform.win32.WinNT.HRESULT;
import com.sun.jna.platform.win32.WinUser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * 专用 STA 线程执行器（计划 9.2 / 9.3）：负责 COM 初始化、owner 置前、取消与 orphan 回收。
 * <p>
 * 每次弹窗使用一个独立的 daemon 线程：
 * <ol>
 *   <li>{@code CoInitializeEx(COINIT_APARTMENTTHREADED)}；失败也继续尝试 Comdlg32 兜底（兜底不依赖 COM）；</li>
 *   <li>用 {@code GetForegroundWindow()} 取 owner；为空则给出可读错误，不静默失败；</li>
 *   <li>先走 {@link ExplorerDialogService}（IFileOpenDialog / IFileSaveDialog），失败自动改用
 *       {@link LegacyOpenDialogService}（GetOpenFileNameW / GetSaveFileNameW）；</li>
 *   <li>Show 阻塞期间由独立的 promoter 线程尽力 {@code SetForegroundWindow}/{@code FlashWindowEx}；</li>
 *   <li>取消只通过 {@code EnumThreadWindows + PostMessage(WM_CLOSE)} 完成，绝不在非 STA 线程调用
 *       COM vtable 的 {@code Close}；等待 2 秒仍未退出则标记 orphan 并保留日志。</li>
 * </ol>
 */
@Component
public final class ComWorker implements DialogInvoker {

    private static final Logger LOG = LoggerFactory.getLogger(ComWorker.class);

    private static final int WM_CLOSE = 0x0010;
    private static final int FLASHW_ALL = 0x00000003;
    private static final int FLASHW_TIMERNOFG = 0x0000000C;
    private static final int POLL_MILLIS = 50;
    private static final long ASYNC_CLOSE_BUDGET_MILLIS = 2_000L;
    private static final long FOREGROUND_BUDGET_MILLIS = 3_000L;

    private final NativeFileDialog primary;
    private final NativeFileDialog fallback;
    private final AtomicInteger sequence = new AtomicInteger();

    /** 计划要求“最多保留一个 orphan”：这里只跟踪最新一个未退出的 STA 线程，其余线程仍为 daemon。 */
    private volatile Running trackedOrphan;

    public ComWorker(ExplorerDialogService primary, LegacyOpenDialogService fallback) {
        this.primary = primary;
        this.fallback = fallback;
    }

    @Override
    public Handle submit(DialogRequest request, Consumer<NativeDialogResult> completion) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(completion, "completion");
        if (!DialogSupport.isWindows()) {
            NativeDialogResult result = NativeDialogResult.failed(NativeDialogResult.Failure.NOT_SUPPORTED,
                    "当前系统不是 Windows，无法弹出系统文件选择窗口", null);
            completion.accept(result);
            Running completed = new Running(sequence.incrementAndGet());
            completed.done.set(true);
            completed.started.countDown();
            return completed;
        }
        Running running = new Running(sequence.incrementAndGet());
        Thread worker = new Thread(() -> run(running, request, completion),
                "websm2-dialog-sta-" + running.sequence);
        worker.setDaemon(true);
        worker.start();
        startPromoter(running);
        return running;
    }

    // ---- STA 线程主流程 ----

    private void run(Running running, DialogRequest request, Consumer<NativeDialogResult> completion) {
        NativeDialogResult result = NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                "原生调用没有返回结果", null);
        boolean comInitialized = false;
        try {
            running.threadId = Kernel32.INSTANCE.GetCurrentThreadId();
            running.started.countDown();

            HRESULT coInit = Ole32.INSTANCE.CoInitializeEx(Pointer.NULL, Ole32.COINIT_APARTMENTTHREADED);
            int coInitHr = coInit == null ? -1 : coInit.intValue();
            comInitialized = coInit != null && COMUtils.SUCCEEDED(coInit);

            HWND owner = User32.INSTANCE.GetForegroundWindow();
            if (isNull(owner)) {
                result = NativeDialogResult.failed(NativeDialogResult.Failure.NO_DESKTOP,
                        "GetForegroundWindow() 返回 NULL：当前不是交互式桌面会话", null);
                return;
            }
            // owner 先尽量置前，减少对话框落在浏览器后面的概率。
            try {
                User32.INSTANCE.SetForegroundWindow(owner);
            } catch (Throwable ignored) {
                // 置前失败不是致命错误，promoter 线程还会再尝试。
            }

            NativeDialogResult primaryResult;
            if (comInitialized) {
                try {
                    primaryResult = primary.show(request, owner);
                } catch (Throwable t) {
                    primaryResult = NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                            "COM 调用异常：" + t.getClass().getSimpleName(), null);
                    LOG.debug("Explorer COM 对话框抛出异常", t);
                }
            } else {
                primaryResult = NativeDialogResult.failed(NativeDialogResult.Failure.COM_INIT,
                        "CoInitializeEx(COINIT_APARTMENTTHREADED) 失败", DialogSupport.hex(coInitHr));
            }

            // 用户取消是正常结果，不降级重弹；只有失败才自动改用 Comdlg32 兜底。
            if (primaryResult.outcome() != NativeDialogResult.Outcome.FAILED) {
                result = primaryResult;
                return;
            }

            NativeDialogResult fallbackResult;
            try {
                fallbackResult = fallback.show(request, owner);
            } catch (Throwable t) {
                fallbackResult = NativeDialogResult.failed(NativeDialogResult.Failure.LEGACY_CALL,
                        "Comdlg32 兜底调用异常：" + t.getClass().getSimpleName(), null);
                LOG.debug("Comdlg32 兜底对话框抛出异常", t);
            }
            if (fallbackResult.outcome() != NativeDialogResult.Outcome.FAILED) {
                result = fallbackResult;
                return;
            }
            String hresult = primaryResult.hresult() != null && !primaryResult.hresult().isBlank()
                    ? primaryResult.hresult() : fallbackResult.hresult();
            result = NativeDialogResult.failed(primaryResult.failure(),
                    "COM 路径失败：" + primaryResult.message() + "；兜底路径失败：" + fallbackResult.message(),
                    hresult);
        } catch (Throwable t) {
            result = NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                    "原生调用异常：" + t.getClass().getSimpleName(), null);
            LOG.warn("STA 文件选择线程异常", t);
        } finally {
            if (comInitialized) {
                try {
                    Ole32.INSTANCE.CoUninitialize();
                } catch (Throwable ignored) {
                    // CoUninitialize 不应成为退出原因。
                }
            }
            running.done.set(true);
            running.started.countDown();
            if (trackedOrphan == running) {
                trackedOrphan = null;
            }
            try {
                completion.accept(result);
            } catch (Throwable t) {
                LOG.warn("文件选择完成回调执行失败：{}", t.getClass().getSimpleName());
            }
        }
    }

    // ---- 置前 / 取消 / orphan ----

    /** 尽力把刚出现的对话框置前；只尝试一次，用户之后切走不强行抢焦点。 */
    private void startPromoter(Running running) {
        Thread promoter = new Thread(() -> {
            try {
                if (!running.started.await(1, TimeUnit.SECONDS)) {
                    return;
                }
                long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(FOREGROUND_BUDGET_MILLIS);
                while (!running.done.get() && System.nanoTime() < deadline) {
                    HWND dialog = findDialogWindow(running.threadId);
                    if (dialog != null) {
                        HWND foreground = User32.INSTANCE.GetForegroundWindow();
                        if (isNull(foreground) || Pointer.nativeValue(foreground.getPointer())
                                != Pointer.nativeValue(dialog.getPointer())) {
                            try {
                                User32.INSTANCE.SetForegroundWindow(dialog);
                            } catch (Throwable ignored) {
                                // 置前可能被系统拒绝，继续用闪烁提示。
                            }
                            flash(dialog);
                        }
                        return;
                    }
                    Thread.sleep(POLL_MILLIS);
                }
            } catch (Throwable t) {
                LOG.debug("文件选择窗口置前失败：{}", t.getClass().getSimpleName());
            }
        }, "websm2-dialog-promote-" + running.sequence);
        promoter.setDaemon(true);
        promoter.start();
    }

    /** 枚举 STA 线程的窗口，优先 #32770（系统文件对话框窗口类）。 */
    private static HWND findDialogWindow(int threadId) {
        if (threadId == 0) {
            return null;
        }
        List<HWND> windows = new ArrayList<>(2);
        try {
            User32.INSTANCE.EnumThreadWindows(threadId, (hwnd, data) -> {
                try {
                    if (hwnd != null && hwnd.getPointer() != null && User32.INSTANCE.IsWindowVisible(hwnd)) {
                        windows.add(hwnd);
                    }
                } catch (Throwable ignored) {
                    // 单个窗口失败不影响枚举。
                }
                return true;
            }, Pointer.NULL);
        } catch (Throwable t) {
            LOG.debug("枚举 STA 线程窗口失败：{}", t.getClass().getSimpleName());
            return null;
        }
        for (HWND window : windows) {
            if ("#32770".equals(windowClass(window))) {
                return window;
            }
        }
        return windows.isEmpty() ? null : windows.get(0);
    }

    private static String windowClass(HWND window) {
        try {
            char[] name = new char[64];
            int length = User32.INSTANCE.GetClassName(window, name, name.length);
            if (length <= 0) {
                return "";
            }
            return new String(name, 0, Math.min(length, name.length));
        } catch (Throwable t) {
            return "";
        }
    }

    /** 只投递 WM_CLOSE；这是 Windows 认可的最低限度、跨线程安全的关闭方式。 */
    private static void postClose(HWND window) {
        try {
            User32.INSTANCE.PostMessage(window, WM_CLOSE, new WPARAM(0), new LPARAM(0));
        } catch (Throwable t) {
            LOG.debug("PostMessage(WM_CLOSE) 失败：{}", t.getClass().getSimpleName());
        }
    }

    private static void flash(HWND window) {
        try {
            WinUser.FLASHWINFO info = new WinUser.FLASHWINFO();
            info.hWnd = new HANDLE(window.getPointer());
            info.dwFlags = FLASHW_ALL | FLASHW_TIMERNOFG;
            info.uCount = 3;
            info.dwTimeout = 0;
            info.cbSize = info.size();
            info.write();
            User32.INSTANCE.FlashWindowEx(info);
        } catch (Throwable t) {
            LOG.debug("FlashWindowEx 失败：{}", t.getClass().getSimpleName());
        }
    }

    private static boolean isNull(HWND window) {
        return window == null || window.getPointer() == null
                || Pointer.nativeValue(window.getPointer()) == 0L;
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** 记录 orphan；计划要求最多保留一个 orphan 引用。 */
    private void markOrphan(Running running) {
        Running previous = trackedOrphan;
        if (previous != null && previous != running && !previous.isDone()) {
            LOG.warn("已有一个尚未退出的原生文件窗口线程（seq={}），只保留最新的 orphan 记录。",
                    previous.sequence);
        }
        trackedOrphan = running;
        LOG.warn("原生文件选择窗口在 2 秒内未响应 WM_CLOSE，已标记 orphan（seq={} threadId={}）。"
                        + "该线程保持 daemon，不阻塞后续对话框；请用户手动关闭系统窗口。",
                running.sequence, running.threadId);
    }

    /** 每次弹窗的后台任务句柄。 */
    private final class Running implements Handle {
        private final int sequence;
        private final CountDownLatch started = new CountDownLatch(1);
        private final AtomicBoolean done = new AtomicBoolean();
        private volatile int threadId;

        private Running(int sequence) {
            this.sequence = sequence;
        }

        @Override
        public boolean isDone() {
            return done.get();
        }

        @Override
        public boolean requestClose(long waitMillis) {
            if (done.get()) {
                return true;
            }
            try {
                started.await(DialogSupport.WINDOW_DISCOVER_MILLIS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return done.get();
            }
            if (waitMillis <= 0L) {
                startAsyncCloser();
                return done.get();
            }
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitMillis);
            boolean posted = false;
            while (!done.get() && System.nanoTime() < deadline) {
                if (!posted) {
                    HWND target = findDialogWindow(threadId);
                    if (target != null) {
                        postClose(target);
                        posted = true;
                    }
                }
                sleepQuietly(POLL_MILLIS);
            }
            boolean closed = done.get();
            if (!closed) {
                markOrphan(this);
            }
            return closed;
        }

        /** TTL 过期等非阻塞路径：后台尽力找窗口并投递 WM_CLOSE，不占用 HTTP 线程。 */
        private void startAsyncCloser() {
            Thread closer = new Thread(() -> {
                long deadline = System.nanoTime()
                        + TimeUnit.MILLISECONDS.toNanos(ASYNC_CLOSE_BUDGET_MILLIS);
                boolean posted = false;
                while (!done.get() && System.nanoTime() < deadline) {
                    if (!posted) {
                        HWND target = findDialogWindow(threadId);
                        if (target != null) {
                            postClose(target);
                            posted = true;
                        }
                    }
                    sleepQuietly(POLL_MILLIS);
                }
                if (!done.get()) {
                    markOrphan(this);
                }
            }, "websm2-dialog-closer-" + sequence);
            closer.setDaemon(true);
            closer.start();
        }
    }
}
