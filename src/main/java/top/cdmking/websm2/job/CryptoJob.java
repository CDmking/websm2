package top.cdmking.websm2.job;

import top.cdmking.websm2.crypto.CryptoException;
import top.cdmking.websm2.crypto.JobProgress;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.windows.FileChangeGuard;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 单个文件任务的运行状态（计划 10.8）。
 * <p>
 * 同时实现 {@link JobProgress}：郭密服务在每个分块边界调用 {@link #checkCanceled()}，
 * 因此取消无需中断线程，任务总能在分块边界干净停止并清理 {@code .part}。
 * <p>
 * 本类只保存内存状态：不缓存明文、不保存私钥副本；密钥只持有任务开始时的 {@link KeyMaterial} 快照。
 * 所有可变的对外状态均在 {@code synchronized} 下读写，{@link #view()} 是唯一的读出口。
 * 不返回绝对路径：结果里只有文件名与输出目录末级名。
 */
final class CryptoJob implements JobProgress {

    private final String id;
    private final JobKind kind;
    private final Path input;
    private final Path part;
    private final KeyMaterial recipient;
    private final KeyMaterial signer;
    private final String recipientAlias;
    private final String signerAlias;
    private final int chunkSize;
    private final long createdAt;
    private final String idempotencyKey;
    private final FileChangeGuard.Snapshot inputSnapshot;
    private final List<String> warnings = new ArrayList<>(2);

    private JobState state = JobState.QUEUED;
    private JobPhase phase = JobPhase.QUEUED;
    private long processedBytes;
    private long totalBytes;
    private long rateBytesPerSec;
    private long lastRateAt;
    private long lastRateBytes;
    private long startedAt;
    private long finishedAt;
    private Path target;
    private JobView.JobResult result;
    private JobView.JobError error;

    private final AtomicBoolean cancelRequested = new AtomicBoolean(false);

    CryptoJob(String id, JobKind kind, Path input, Path part, Path target,
              KeyMaterial recipient, KeyMaterial signer, String recipientAlias, String signerAlias,
              int chunkSize, long createdAt, String idempotencyKey,
              FileChangeGuard.Snapshot inputSnapshot) {
        this.id = Objects.requireNonNull(id, "id");
        this.kind = Objects.requireNonNull(kind, "kind");
        this.input = Objects.requireNonNull(input, "input");
        this.part = Objects.requireNonNull(part, "part");
        this.target = Objects.requireNonNull(target, "target");
        this.recipient = recipient;
        this.signer = signer;
        this.recipientAlias = recipientAlias;
        this.signerAlias = signerAlias;
        this.chunkSize = chunkSize;
        this.createdAt = createdAt;
        this.idempotencyKey = idempotencyKey;
        this.inputSnapshot = inputSnapshot;
        this.totalBytes = inputSnapshot == null ? 0 : inputSnapshot.size();
    }

    // ------------------------------------------------------------ 不可变信息

    String id() {
        return id;
    }

    JobKind kind() {
        return kind;
    }

    Path input() {
        return input;
    }

    Path part() {
        return part;
    }

    KeyMaterial recipient() {
        return recipient;
    }

    KeyMaterial signer() {
        return signer;
    }

    String recipientAlias() {
        return recipientAlias;
    }

    String signerAlias() {
        return signerAlias;
    }

    int chunkSize() {
        return chunkSize;
    }

    long createdAt() {
        return createdAt;
    }

    String idempotencyKey() {
        return idempotencyKey;
    }

    FileChangeGuard.Snapshot inputSnapshot() {
        return inputSnapshot;
    }

    // ------------------------------------------------------------ 状态读写

    synchronized Path target() {
        return target;
    }

    synchronized void target(Path newTarget) {
        this.target = Objects.requireNonNull(newTarget, "newTarget");
    }

    synchronized JobState state() {
        return state;
    }

    synchronized boolean isActive() {
        return state == JobState.QUEUED || state == JobState.RUNNING;
    }

    synchronized boolean isTerminal() {
        return state == JobState.SUCCEEDED || state == JobState.FAILED
                || state == JobState.CANCELED || state == JobState.EXPIRED;
    }

    synchronized long finishedAt() {
        return finishedAt;
    }

    synchronized void markStarted() {
        if (state != JobState.QUEUED) {
            return;
        }
        state = JobState.RUNNING;
        phase = JobPhase.QUEUED;
        startedAt = System.currentTimeMillis();
    }

    synchronized void markSuccess(JobView.JobResult jobResult) {
        if (state != JobState.RUNNING) {
            return;
        }
        state = JobState.SUCCEEDED;
        phase = JobPhase.DONE;
        result = jobResult;
        error = null;
        finishedAt = System.currentTimeMillis();
        if (totalBytes > 0) {
            processedBytes = totalBytes;
        }
    }

    /** 从 RUNNING 开始到结束（或现在）的耗时；未开始时返回 0。 */
    synchronized long elapsedMillis() {
        if (startedAt <= 0) {
            return 0;
        }
        long end = finishedAt > 0 ? finishedAt : System.currentTimeMillis();
        return Math.max(0, end - startedAt);
    }

    synchronized void markFailed(JobView.JobError jobError) {
        if (state != JobState.RUNNING && state != JobState.QUEUED) {
            return;
        }
        state = JobState.FAILED;
        error = jobError;
        result = null;
        finishedAt = System.currentTimeMillis();
    }

    synchronized void markCanceled() {
        if (isTerminal()) {
            return;
        }
        state = JobState.CANCELED;
        result = null;
        error = null;
        finishedAt = System.currentTimeMillis();
    }

    synchronized void markExpired() {
        state = JobState.EXPIRED;
        result = null;
        finishedAt = System.currentTimeMillis();
    }

    boolean requestCancel() {
        if (!isActive()) {
            return false;
        }
        cancelRequested.set(true);
        return true;
    }

    synchronized boolean cancelRequested() {
        return cancelRequested.get();
    }

    synchronized boolean cancelable() {
        return isActive() && !cancelRequested.get();
    }

    // ------------------------------------------------------------ 警告（ACL 等）

    synchronized void addWarning(String warning) {
        if (warning != null && !warning.isBlank() && warnings.size() < 8) {
            warnings.add(warning);
        }
    }

    synchronized List<String> warnings() {
        return List.copyOf(warnings);
    }

    // ------------------------------------------------------------ JobProgress

    @Override
    public synchronized void phase(JobPhase next) {
        if (next == null || state == JobState.CANCELED || state == JobState.EXPIRED) {
            return;
        }
        // 两个数据读取阶段各自从 0 计起：解密/加密都是“多遍读取”，进度按阶段展示。
        if (next == JobPhase.READ || next == JobPhase.VERIFY
                || next == JobPhase.ENCRYPT || next == JobPhase.DECRYPT) {
            processedBytes = 0;
            lastRateAt = 0;
            lastRateBytes = 0;
        }
        this.phase = next;
    }

    @Override
    public synchronized void bytes(long processed, long total) {
        if (processed >= 0) {
            this.processedBytes = processed;
        }
        if (total > 0) {
            this.totalBytes = total;
        }
        long now = System.currentTimeMillis();
        if (lastRateAt == 0) {
            lastRateAt = now;
            lastRateBytes = this.processedBytes;
            return;
        }
        long elapsed = now - lastRateAt;
        if (elapsed >= 100) {
            long delta = this.processedBytes - lastRateBytes;
            long instant = Math.max(0, delta) * 1000L / elapsed;
            // 平滑一下，避免小分块抖动导致前端数字乱跳
            rateBytesPerSec = rateBytesPerSec <= 0 ? instant : (rateBytesPerSec * 3 + instant) / 4;
            lastRateAt = now;
            lastRateBytes = this.processedBytes;
        }
    }

    @Override
    public boolean canceled() {
        return cancelRequested.get();
    }

    @Override
    public void checkCanceled() throws CryptoException {
        if (cancelRequested.get()) {
            throw JobProgress.canceledException();
        }
    }

    // ------------------------------------------------------------ 对外视图

    /** 生成前端可见视图：percent/rate/eta 由真实进度计算；不含绝对路径。 */
    synchronized JobView view() {
        long total = Math.max(0, totalBytes);
        long elapsedMillis = startedAt > 0 ? Math.max(1, (finishedAt > 0 ? finishedAt : System.currentTimeMillis()) - startedAt) : 0;
        int percent;
        if (state == JobState.SUCCEEDED) {
            percent = 100;
        } else if (total > 0) {
            percent = (int) Math.min(100L, Math.max(0L, processedBytes * 100L / total));
        } else {
            percent = 0;
        }
        Long etaSeconds = null;
        long rate = rateBytesPerSec;
        if (isActive() && rate > 0 && total > processedBytes) {
            long remaining = total - processedBytes;
            etaSeconds = Math.max(1L, (remaining + rate - 1) / rate);
        }
        if (state == JobState.SUCCEEDED && elapsedMillis >= 1000 && total > 0) {
            rate = rate > 0 ? rate : total * 1000L / elapsedMillis;
        }
        return new JobView(id, kind, state, phase, processedBytes, total, percent,
                Math.max(0, rate), etaSeconds, cancelable(), result, error);
    }

    /** 诊断用：不含路径，只保留任务 ID/类型/状态/耗时。 */
    synchronized String diagnosticText(long now) {
        long end = finishedAt > 0 ? finishedAt : now;
        return "job=" + id + " kind=" + kind + " state=" + state + " phase=" + phase
                + " ageMs=" + Math.max(0, end - createdAt);
    }
}
