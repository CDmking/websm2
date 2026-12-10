package top.cdmking.websm2.dialog;

import top.cdmking.websm2.error.AppException;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 对话框选择登记表（计划 9.4）：{@code dialogId → Path}，带 TTL、peek/consume 分离与状态机。
 * <p>
 * 状态流转：{@code OPENING → SELECTED / CANCELLED / ERROR / EXPIRED}；{@code SELECTED → CONSUMED}。
 * <ul>
 *   <li>{@code peekPath} 只读取，不消费，供容器预览/预检使用；</li>
 *   <li>{@code consumePath} 在任务被接受时消费，消费后 {@code dialogId} 立即失效（后续查询 410）；</li>
 *   <li>取消/失败/过期都会清除路径；终态墓碑在 TTL 后清理，避免无限增长。</li>
 * </ul>
 * 所有方法都在同一把锁内完成，供 HTTP 线程与 STA worker 线程并发安全使用。
 */
public final class SelectionRegistry {

    /** 终态墓碑最多保留条数，超出时移除最旧的终态项。 */
    private static final int MAX_ENTRIES = 64;

    private final long ttlMillis;
    private final Clock clock;
    private final Object lock = new Object();
    private final Map<String, Entry> entries = new LinkedHashMap<>();

    public SelectionRegistry(Duration ttl, Clock clock) {
        Duration t = ttl == null || ttl.isNegative() || ttl.isZero() ? Duration.ofMinutes(30) : ttl;
        this.ttlMillis = t.toMillis();
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /** 登记一次新的对话框请求并置为 {@code OPENING}；已有 OPENING 时抛出 409 dialog_busy。 */
    public Entry begin(String dialogId, DialogPurpose purpose) {
        synchronized (lock) {
            long now = clock.millis();
            expireDueInternal(now, null);
            for (Entry e : entries.values()) {
                if (e.state == DialogState.OPENING) {
                    throw busy(e.dialogId);
                }
            }
            Entry entry = new Entry(dialogId, purpose, now, safeAdd(now, ttlMillis));
            entries.put(dialogId, entry);
            prune(now);
            return entry;
        }
    }

    /** 按 id 查找；未知或已消费返回 null。调用方负责先调用 {@link #expireDue()}。 */
    public Entry findOrNull(String dialogId) {
        if (dialogId == null) {
            return null;
        }
        synchronized (lock) {
            return entries.get(dialogId);
        }
    }

    /** 按 id 查找；未知或已消费抛出 410。 */
    public Entry find(String dialogId) {
        Entry entry = findOrNull(dialogId);
        if (entry == null) {
            throw gone();
        }
        return entry;
    }

    /** 当前活动项：优先 OPENING，否则返回最近一次仍为 SELECTED 的选择；都没有返回 null。 */
    public Entry current() {
        synchronized (lock) {
            Entry selected = null;
            for (Entry e : entries.values()) {
                if (e.state == DialogState.OPENING) {
                    return e;
                }
                if (e.state == DialogState.SELECTED
                        && (selected == null || e.createdAtMillis > selected.createdAtMillis)) {
                    selected = e;
                }
            }
            return selected;
        }
    }

    /** 是否存在正在等待用户操作的对话框（决定是否返回 409）。 */
    public boolean hasOpening() {
        synchronized (lock) {
            for (Entry e : entries.values()) {
                if (e.state == DialogState.OPENING) {
                    return true;
                }
            }
            return false;
        }
    }

    /** 当前 OPENING 的 dialogId；没有时返回 null（用于 409 响应里的“取消那个对话框”）。 */
    public String openingId() {
        synchronized (lock) {
            for (Entry e : entries.values()) {
                if (e.state == DialogState.OPENING) {
                    return e.dialogId;
                }
            }
            return null;
        }
    }

    /**
     * 把所有到期的 OPENING/SELECTED 置为 EXPIRED 并清空路径，同时清理过期墓碑。
     *
     * @return 本次刚被置为 EXPIRED 的条目，调用方据此尽力关闭原生窗口
     */
    public List<Entry> expireDue() {
        synchronized (lock) {
            return expireDueInternal(clock.millis(), new ArrayList<>());
        }
    }

    /** 原生窗口返回用户选择：OPENING → SELECTED（路径在任务被消费前保留）。 */
    public void markSelected(String dialogId, Path path) {
        synchronized (lock) {
            Entry e = entries.get(dialogId);
            if (e == null || e.state != DialogState.OPENING) {
                return;
            }
            if (path == null) {
                e.state = DialogState.ERROR;
                e.path = null;
                e.error = "系统没有返回可用的文件路径。请重新选择文件。";
                e.terminalAtMillis = clock.millis();
                return;
            }
            e.state = DialogState.SELECTED;
            e.path = path;
            e.error = null;
        }
    }

    /** 用户取消（或服务端取消等待）：清空路径并置为 CANCELLED；已是终态时保持原状态。 */
    public void markCancelled(String dialogId, String note) {
        synchronized (lock) {
            Entry e = entries.get(dialogId);
            if (e == null) {
                return;
            }
            if (e.state != DialogState.OPENING && e.state != DialogState.SELECTED) {
                return;
            }
            e.state = DialogState.CANCELLED;
            e.path = null;
            e.error = note == null || note.isBlank() ? null : note;
            e.terminalAtMillis = clock.millis();
        }
    }

    /** 原生调用失败：OPENING → ERROR。 */
    public void markError(String dialogId, String error) {
        synchronized (lock) {
            Entry e = entries.get(dialogId);
            if (e == null || e.state != DialogState.OPENING) {
                return;
            }
            e.state = DialogState.ERROR;
            e.path = null;
            e.error = error;
            e.terminalAtMillis = clock.millis();
        }
    }

    /** 只读取选中路径，不消费；未选中/已取消/失败/过期都抛出 410。 */
    public Path peekPath(String dialogId) {
        synchronized (lock) {
            Entry e = entries.get(dialogId);
            if (e == null) {
                throw gone();
            }
            if (e.state == DialogState.EXPIRED) {
                throw expired();
            }
            if (e.state != DialogState.SELECTED || e.path == null) {
                throw notSelected(e);
            }
            return e.path;
        }
    }

    /** 消费选中路径：状态置为 CONSUMED、清空路径并移除登记；再次访问返回 410。 */
    public Path consumePath(String dialogId) {
        synchronized (lock) {
            Entry e = entries.get(dialogId);
            if (e == null) {
                throw gone();
            }
            if (e.state == DialogState.EXPIRED) {
                throw expired();
            }
            if (e.state != DialogState.SELECTED || e.path == null) {
                throw notSelected(e);
            }
            Path path = e.path;
            e.state = DialogState.CONSUMED;
            e.path = null;
            e.error = null;
            e.terminalAtMillis = clock.millis();
            entries.remove(dialogId);
            return path;
        }
    }

    /** 当前进程内保留的登记数量（含终态墓碑），仅用于诊断/测试。 */
    public int size() {
        synchronized (lock) {
            return entries.size();
        }
    }

    // ---- 内部实现 ----

    private List<Entry> expireDueInternal(long now, List<Entry> sink) {
        List<Entry> expired = sink == null ? new ArrayList<>() : sink;
        for (Entry e : entries.values()) {
            if ((e.state == DialogState.OPENING || e.state == DialogState.SELECTED)
                    && now >= e.expiresAtMillis) {
                e.state = DialogState.EXPIRED;
                e.path = null;
                e.error = "这次选择已过期，请重新选择文件。";
                e.terminalAtMillis = now;
                expired.add(e);
            }
        }
        prune(now);
        return expired;
    }

    /** 清理超过 TTL 的终态墓碑，并限制总数；OPENING/SELECTED 永不被清理。 */
    private void prune(long now) {
        Iterator<Entry> it = entries.values().iterator();
        while (it.hasNext()) {
            Entry e = it.next();
            if (isTerminal(e.state) && e.terminalAtMillis > 0
                    && now - e.terminalAtMillis >= ttlMillis) {
                it.remove();
            }
        }
        if (entries.size() <= MAX_ENTRIES) {
            return;
        }
        Iterator<Entry> overflow = entries.values().iterator();
        while (entries.size() > MAX_ENTRIES && overflow.hasNext()) {
            Entry e = overflow.next();
            if (isTerminal(e.state)) {
                overflow.remove();
            }
        }
    }

    private static boolean isTerminal(DialogState state) {
        return state == DialogState.CANCELLED || state == DialogState.ERROR
                || state == DialogState.EXPIRED || state == DialogState.CONSUMED;
    }

    private static long safeAdd(long now, long ttl) {
        long sum = now + ttl;
        return sum < 0 ? Long.MAX_VALUE : sum;
    }

    private static AppException busy(String dialogId) {
        AppException.Builder builder = AppException.builder(409, "dialog_busy", "另一个窗口正在操作",
                        "另一个窗口正在选择文件。请先完成或取消它。")
                .reason("同一时间只允许一个文件选择对话框")
                .next("取消那个对话框");
        if (dialogId != null) {
            builder.data("dialogId", dialogId);
        }
        return builder.build();
    }

    private static AppException gone() {
        return AppException.builder(410, "dialog_not_found", "文件选择已结束",
                        "这个文件选择已经结束或已被使用。请重新选择文件。")
                .reason("dialogId 不存在或已经被消费")
                .next("重新选择文件")
                .build();
    }

    private static AppException expired() {
        return AppException.builder(410, "dialog_expired", "文件选择已过期",
                        "这次选择已过期，请重新选择文件。")
                .reason("超过对话框 TTL")
                .next("重新选择文件")
                .build();
    }

    private static AppException notSelected(Entry entry) {
        String message = switch (entry.state) {
            case CANCELLED -> "这次选择已取消，请重新选择文件。";
            case ERROR -> entry.error == null || entry.error.isBlank()
                    ? "文件选择没有成功，请重新选择文件。" : entry.error;
            default -> "文件选择窗口还没有返回结果。";
        };
        return AppException.builder(410, "dialog_not_selected", "还没有可用的文件选择", message)
                .reason("对话框状态为 " + entry.state)
                .next("完成或取消当前选择")
                .build();
    }

    /**
     * 一条对话框登记。可变字段只在 {@link SelectionRegistry} 的锁内修改；读方通过
     * {@code volatile} 看到最新值。
     */
    public static final class Entry {
        private final String dialogId;
        private final DialogPurpose purpose;
        private final long createdAtMillis;
        private final long expiresAtMillis;
        private volatile DialogState state;
        private volatile Path path;
        private volatile String error;
        private volatile long terminalAtMillis;

        private Entry(String dialogId, DialogPurpose purpose, long createdAtMillis, long expiresAtMillis) {
            this.dialogId = dialogId;
            this.purpose = purpose;
            this.createdAtMillis = createdAtMillis;
            this.expiresAtMillis = expiresAtMillis;
            this.state = DialogState.OPENING;
        }

        public String dialogId() {
            return dialogId;
        }

        public DialogPurpose purpose() {
            return purpose;
        }

        public DialogState state() {
            return state;
        }

        public Path path() {
            return path;
        }

        public String error() {
            return error;
        }

        public long createdAtMillis() {
            return createdAtMillis;
        }

        public long expiresAtMillis() {
            return expiresAtMillis;
        }
    }
}
