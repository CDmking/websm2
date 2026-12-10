package top.cdmking.websm2.dialog;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import top.cdmking.websm2.config.AppConfig;
import top.cdmking.websm2.error.AppException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import jakarta.annotation.PreDestroy;

/**
 * 文件选择对话框的全局单例（计划 9.3 / 9.4，契约 CONTRACTS §6）。
 * <p>
 * 关键行为：
 * <ul>
 *   <li>{@code open()/openSave()} 同步返回随机 UUID {@code dialogId}，原生窗口在专用 STA 线程中异步弹出，
 *       绝不阻塞 HTTP 请求线程；前端轮询 {@code get(id)}；</li>
 *   <li>同一时间只允许一个正在等待用户的对话框；忙时返回 409 {@code dialog_busy}；</li>
 *   <li>选择结果按 TTL（{@code AppConfig.getDialogTtl()}，默认 30 分钟）过期 → {@code EXPIRED}；</li>
 *   <li>{@code peekPath} 不消费，{@code consumePath} 消费；消费/取消/过期都会清理路径；</li>
 *   <li>只向前端暴露文件名、大小、修改时间、目录末级名，绝不返回绝对路径。</li>
 * </ul>
 */
@Service
public class DialogManager {

    private static final Logger LOG = LoggerFactory.getLogger(DialogManager.class);

    /** 取消时等待原生窗口退出的最长时间（计划 9.3：等待 2 秒）。 */
    private static final long CANCEL_WAIT_MILLIS = 2_000L;
    private static final long MIN_SWEEP_MILLIS = 5_000L;
    private static final long MAX_SWEEP_MILLIS = 30_000L;

    private final SelectionRegistry registry;
    private final DialogInvoker invoker;
    private final long ttlMillis;
    private final ConcurrentHashMap<String, DialogInvoker.Handle> handles = new ConcurrentHashMap<>();
    private volatile ScheduledExecutorService sweeper;

    /** Spring 注入：单例长度取 {@code AppConfig.getDialogTtl()}，并启动后台过期清扫。 */
    @Autowired
    public DialogManager(AppConfig appConfig, ComWorker worker) {
        this(appConfig == null ? Duration.ofMinutes(30) : appConfig.getDialogTtl(), worker, Clock.systemUTC());
        long period = Math.max(MIN_SWEEP_MILLIS, Math.min(MAX_SWEEP_MILLIS, this.ttlMillis / 4));
        ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "websm2-dialog-sweeper");
            thread.setDaemon(true);
            return thread;
        });
        executor.scheduleWithFixedDelay(this::expireQuietly, period, period, TimeUnit.MILLISECONDS);
        this.sweeper = executor;
    }

    /** 测试用：不启动后台线程，TTL/时钟可注入；到期通过查询时惰性判定。 */
    public DialogManager(Duration ttl, DialogInvoker invoker, Clock clock) {
        Duration effective = ttl == null || ttl.isNegative() || ttl.isZero() ? Duration.ofMinutes(30) : ttl;
        this.ttlMillis = effective.toMillis();
        this.registry = new SelectionRegistry(effective, clock == null ? Clock.systemUTC() : clock);
        this.invoker = invoker;
    }

    // ---- 对外接口（CONTRACTS §6）----

    /** 打开“选择文件”对话框并立即返回 dialogId；忙时抛 409 dialog_busy。 */
    public String open(DialogPurpose purpose) {
        requirePurpose(purpose);
        return begin(DialogRequest.open(purpose));
    }

    /** 打开“保存文件”对话框并立即返回 dialogId；建议文件名/扩展名在此完成服务端校验。 */
    public String openSave(DialogPurpose purpose, String suggestedName, String defaultExtension) {
        requirePurpose(purpose);
        String name = DialogSupport.validateSuggestedName(suggestedName);
        String ext = DialogSupport.normalizeDefaultExtension(purpose, defaultExtension);
        return begin(DialogRequest.save(purpose, name, ext));
    }

    /** 轮询状态；未知或已消费的 id 返回 410。 */
    public DialogInfo get(String dialogId) {
        expireIfNeeded();
        SelectionRegistry.Entry entry = registry.find(dialogId);
        return toInfo(entry);
    }

    /** 当前活动对话框/最近一次仍有效的文件选择；没有时返回 {@code {"state":"IDLE"}}。 */
    public DialogInfo current() {
        expireIfNeeded();
        SelectionRegistry.Entry entry = registry.current();
        return entry == null ? DialogInfo.idle() : toInfo(entry);
    }

    /** 取消等待：清理状态并尽力关闭原生窗口；unknown id 410，已是终态时幂等。 */
    public void cancel(String dialogId) {
        expireIfNeeded();
        SelectionRegistry.Entry entry = registry.find(dialogId);
        if (entry.state() == DialogState.OPENING) {
            DialogInvoker.Handle handle = handles.remove(dialogId);
            boolean closed = handle == null || handle.requestClose(CANCEL_WAIT_MILLIS);
            String note = closed
                    ? null
                    : "系统文件选择窗口没有响应关闭请求。请手动关闭系统窗口，然后重新选择文件。";
            registry.markCancelled(dialogId, note);
            if (!closed) {
                LOG.warn("取消文件选择时原生窗口未退出，已标记 orphan（请手动关闭系统窗口）：dialogId={}", dialogId);
            }
        } else if (entry.state() == DialogState.SELECTED) {
            registry.markCancelled(dialogId, null);
        }
        LOG.info("文件选择已取消：dialogId={} purpose={}", dialogId, entry.purpose());
    }

    /** 只读取选中路径，不消费（容器预览/预检使用）；不存在/未选中/过期 410。 */
    public Path peekPath(String dialogId) {
        expireIfNeeded();
        return registry.peekPath(dialogId);
    }

    /** 消费选中路径（任务被接受时调用）；不存在/已消费/过期 410。 */
    public Path consumePath(String dialogId) {
        expireIfNeeded();
        Path path = registry.consumePath(dialogId);
        handles.remove(dialogId);
        LOG.info("文件选择已被消费：dialogId={}", dialogId);
        return path;
    }

    /** 是否有原生对话框正在等待用户操作（用于页面置灰/拒绝并发操作）。 */
    public boolean isOpen() {
        expireIfNeeded();
        return registry.hasOpening();
    }

    /** 进程退出前停止后台清扫线程。 */
    @PreDestroy
    public void close() {
        ScheduledExecutorService executor = sweeper;
        sweeper = null;
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    // ---- 内部实现 ----

    private String begin(DialogRequest request) {
        expireIfNeeded();
        String dialogId = UUID.randomUUID().toString();
        // begin 内部的同一把锁保证“检查空闲 + 登记 OPENING”原子；忙时抛 409。
        registry.begin(dialogId, request.purpose());
        try {
            DialogInvoker.Handle handle = invoker.submit(request, result -> onCompletion(dialogId, result));
            SelectionRegistry.Entry entry = registry.findOrNull(dialogId);
            if (entry != null && entry.state() == DialogState.OPENING) {
                handles.put(dialogId, handle);
            }
            if (entry == null || entry.state() != DialogState.OPENING) {
                handles.remove(dialogId);
            }
        } catch (Throwable t) {
            registry.markError(dialogId, "无法启动文件选择窗口的后台线程。请重试或重启应用。");
            throw AppException.builder(500, "dialog_open_failed", "没有打开文件选择窗口",
                            "无法启动文件选择窗口的后台线程。请重试或重启应用。")
                    .reason("STA worker 启动失败")
                    .next("重试")
                    .retryable(true)
                    .throwable(t)
                    .build();
        }
        LOG.info("已请求文件选择：dialogId={} purpose={} save={}", dialogId, request.purpose(), request.save());
        return dialogId;
    }

    /** STA worker 完成回调：只有仍处于 OPENING 的结果才被采纳，避免取消/过期后的竞态覆盖。 */
    private void onCompletion(String dialogId, NativeDialogResult result) {
        handles.remove(dialogId);
        SelectionRegistry.Entry entry = registry.findOrNull(dialogId);
        if (entry == null || entry.state() != DialogState.OPENING) {
            LOG.debug("忽略迟到的文件选择结果：dialogId={} 当前状态={}",
                    dialogId, entry == null ? "UNKNOWN" : entry.state());
            return;
        }
        NativeDialogResult r = result == null
                ? NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL, "原生调用没有返回结果", null)
                : result;
        switch (r.outcome()) {
            case SELECTED -> registry.markSelected(dialogId, r.path());
            case CANCELLED -> registry.markCancelled(dialogId, null);
            case FAILED -> {
                String message = describeFailure(r);
                registry.markError(dialogId, message);
                LOG.warn("文件选择失败：dialogId={} failure={} hresult={} 说明={}",
                        dialogId, r.failure(), r.hresult(), r.message());
            }
        }
    }

    /** 把结构化失败翻译成前端可见的中文文案；技术细节只保留 HRESULT。 */
    private static String describeFailure(NativeDialogResult result) {
        String message = switch (result.failure()) {
            case NO_DESKTOP -> "当前不是交互式桌面会话或没有前台窗口，无法打开文件选择窗口。";
            case MULTIPLE_FILES -> "一次只能选择一个文件。请重新选择。";
            case PATH_INVALID -> "没有取得可用的文件路径。请重新选择文件。";
            case NOT_SUPPORTED -> "当前系统不是 Windows，无法打开系统文件选择窗口。";
            case COM_INIT -> "文件选择窗口的组件初始化失败。请重试，或重启应用。";
            case COM_CALL, LEGACY_CALL, NONE ->
                    "没有打开文件选择窗口。可能被其他窗口挡住，或系统拒绝。";
        };
        String hresult = result.hresult();
        if (hresult != null && !hresult.isBlank()) {
            message = message + "（HRESULT " + hresult + "）";
        }
        return message;
    }

    private void expireIfNeeded() {
        for (SelectionRegistry.Entry entry : registry.expireDue()) {
            DialogInvoker.Handle handle = handles.remove(entry.dialogId());
            if (handle != null && !handle.isDone()) {
                // 非阻塞：只投递关闭请求，避免 HTTP 线程被原生窗口拖住。
                handle.requestClose(0L);
            }
            LOG.info("文件选择已过期并清理：dialogId={} purpose={}", entry.dialogId(), entry.purpose());
        }
    }

    private void expireQuietly() {
        try {
            expireIfNeeded();
        } catch (Throwable t) {
            LOG.warn("清理过期文件选择时出现异常：{}", t.getClass().getSimpleName());
        }
    }

    private static DialogInfo toInfo(SelectionRegistry.Entry entry) {
        Path path = entry.path();
        String fileName = null;
        String modifiedAt = null;
        String directoryName = null;
        long size = 0L;
        if (entry.state() == DialogState.SELECTED && path != null) {
            Path file = path.getFileName();
            fileName = file == null ? null : file.toString();
            Path parent = path.getParent();
            if (parent != null && parent.getFileName() != null) {
                directoryName = parent.getFileName().toString();
            }
            // 只读取显示元数据；文件在选中后被移动/删除时也不回退成绝对路径，交给任务预检报错。
            try {
                if (Files.exists(path)) {
                    size = Files.size(path);
                    modifiedAt = Files.getLastModifiedTime(path).toInstant().toString();
                }
            } catch (IOException | SecurityException ignored) {
                size = 0L;
                modifiedAt = null;
            }
        }
        return new DialogInfo(entry.dialogId(), entry.state(), entry.purpose(),
                fileName, size, modifiedAt, directoryName, entry.error());
    }

    private static void requirePurpose(DialogPurpose purpose) {
        if (purpose == null) {
            throw AppException.badRequest("dialog_purpose_invalid", "没有指定对话框用途",
                    "请指定要打开的文件选择用途。");
        }
    }
}
