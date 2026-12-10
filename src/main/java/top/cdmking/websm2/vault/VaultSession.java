package top.cdmking.websm2.vault;

import top.cdmking.websm2.error.AppException;

import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * 进程级密钥库会话（计划 7.5 / 7.6）。
 * <p>
 * 解锁后持有 KEK 与 macKey，只在内存中；锁定即清零。文件状态（{@link VaultFileState}）不在这里，
 * 由 {@link VaultService} 负责，两者正交。
 * <p>
 * 并发约定：
 * <ul>
 *   <li>KEK 等秘密字段的读取用读锁、写入/清零用写锁（{@link ReentrantReadWriteLock} 公平模式）；</li>
 *   <li>自动锁定定时器在写锁内判定并清零，判定期间与 {@link #beginTask()} 互斥，
 *       因此「任务运行期间暂停自动锁定」不会在任务中途清掉 KEK；</li>
 *   <li>锁前 60 秒提示由 UI 通过 {@link #autoLockRemainingSeconds()} / {@link #inGracePeriod()} 读取，
 *       会话本身不主动弹窗。</li>
 * </ul>
 */
public final class VaultSession {

    /** 默认自动锁定时间：15 分钟无操作。 */
    public static final Duration DEFAULT_AUTO_LOCK = Duration.ofMinutes(15);

    /** 锁前提示窗口：60 秒。 */
    public static final Duration GRACE_PERIOD = Duration.ofSeconds(60);

    public static final Duration MIN_AUTO_LOCK = Duration.ofSeconds(1);
    public static final Duration MAX_AUTO_LOCK = Duration.ofMinutes(120);

    private static final long TICK_MILLIS = 1000L;

    private static volatile VaultSession shared;

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock(true);

    private volatile VaultSessionState state = VaultSessionState.LOCKED;
    private volatile Duration autoLock = DEFAULT_AUTO_LOCK;
    private volatile long lastActivityNanos = System.nanoTime();
    private volatile int activeTasks;

    /** 以下字段只在写锁内赋值/清零；读锁内读取引用（数组内容发布后不再修改）。 */
    private byte[] kek;
    private byte[] macKey;
    private byte[] kdfSalt;
    private int kdfIterations;
    private long generation;

    private ScheduledExecutorService tickerExecutor;
    private ScheduledFuture<?> tickerFuture;

    /** 测试/嵌入用构造器；生产环境使用 {@link #shared()}。 */
    public VaultSession() {
    }

    /** 进程内唯一会话；由 {@code @Service VaultService} 单例持有，但会话本身也提供单例入口。 */
    public static VaultSession shared() {
        VaultSession current = shared;
        if (current == null) {
            synchronized (VaultSession.class) {
                current = shared;
                if (current == null) {
                    current = new VaultSession();
                    shared = current;
                }
            }
        }
        return current;
    }

    /** 会话材料快照；数组引用与会话内一致，调用方只读、不修改。 */
    public record Material(byte[] kek, byte[] macKey, byte[] kdfSalt, int kdfIterations, long generation) {
    }

    // ---- 状态 ----

    public VaultSessionState state() {
        return state;
    }

    /** 是否已解锁（同时做一次自动锁定惰性判定）。 */
    public boolean isUnlocked() {
        checkAutoLock();
        return state == VaultSessionState.UNLOCKED && kek != null;
    }

    public boolean isLocked() {
        return !isUnlocked();
    }

    /**
     * 取当前会话材料；未解锁时抛出 423 {@code vault_locked}。
     * <p>
     * 返回的数组与会话内是同一引用：调用方只能读，不能清零或修改。
     */
    public Material requireMaterial() {
        lock.readLock().lock();
        try {
            if (state != VaultSessionState.UNLOCKED || kek == null || macKey == null || kdfSalt == null) {
                throw AppException.locked();
            }
            return new Material(kek, macKey, kdfSalt, kdfIterations, generation);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * 在持有会话读锁的期间执行需要 KEK 的操作。
     * <p>
     * 自动锁定必须取写锁，因此整个操作期间不会被「事务中途清 KEK」打断；
     * 操作内部不得再申请会话写锁（{@code open/close/updateGeneration}），避免锁升级死锁。
     */
    public <T> T withMaterial(java.util.function.Function<Material, T> action) {
        if (action == null) {
            throw new IllegalArgumentException("操作不能为空");
        }
        lock.readLock().lock();
        try {
            if (state != VaultSessionState.UNLOCKED || kek == null || macKey == null || kdfSalt == null) {
                throw AppException.locked();
            }
            return action.apply(new Material(kek, macKey, kdfSalt, kdfIterations, generation));
        } finally {
            lock.readLock().unlock();
        }
    }

    // ---- 打开 / 锁定 ----

    /**
     * 解锁：接管调用方传入的 KEK / macKey / kdfSalt（调用方随后不得再使用或清零这些数组）。
     */
    public void open(byte[] kek, byte[] macKey, byte[] kdfSalt, int kdfIterations, long generation) {
        if (kek == null || kek.length != VaultCrypto.KEK_BYTES) {
            throw new IllegalArgumentException("KEK 长度非法");
        }
        if (macKey == null || macKey.length != VaultCrypto.MAC_KEY_BYTES) {
            throw new IllegalArgumentException("macKey 长度非法");
        }
        if (kdfSalt == null || kdfSalt.length != VaultFormat.KDF_SALT_BYTES) {
            throw new IllegalArgumentException("kdfSalt 长度非法");
        }
        lock.writeLock().lock();
        try {
            wipeSecretsLocked();
            stopTickerLocked();
            this.kek = kek;
            this.macKey = macKey;
            this.kdfSalt = kdfSalt;
            this.kdfIterations = kdfIterations;
            this.generation = generation;
            this.lastActivityNanos = System.nanoTime();
            this.state = VaultSessionState.UNLOCKED;
            startTickerLocked();
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** 锁定：清零 KEK/macKey，停止自动锁定定时器；重复调用安全。 */
    public void close() {
        lock.writeLock().lock();
        try {
            wipeSecretsLocked();
            stopTickerLocked();
            state = VaultSessionState.LOCKED;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** 卫士方法：供应用退出时显式清零（与 {@link #close()} 等价）。 */
    public void wipeForExit() {
        close();
    }

    /** 每次成功写库后推进 generation（写锁内）。 */
    public void updateGeneration(long generation) {
        lock.writeLock().lock();
        try {
            this.generation = generation;
        } finally {
            lock.writeLock().unlock();
        }
    }

    public long generation() {
        lock.readLock().lock();
        try {
            return generation;
        } finally {
            lock.readLock().unlock();
        }
    }

    public int kdfIterations() {
        lock.readLock().lock();
        try {
            return kdfIterations;
        } finally {
            lock.readLock().unlock();
        }
    }

    // ---- 活动时间 / 自动锁定 ----

    /** 任意密钥操作刷新计时；未解锁时无意义。 */
    public void touchActivity() {
        if (state == VaultSessionState.UNLOCKED) {
            lastActivityNanos = System.nanoTime();
        }
    }

    public Duration autoLockDuration() {
        return autoLock;
    }

    public long autoLockSeconds() {
        return autoLock.getSeconds();
    }

    /** 剩余秒数；未解锁返回 0，任务运行期间显示满额（不递减）。 */
    public long autoLockRemainingSeconds() {
        if (state != VaultSessionState.UNLOCKED) {
            return 0;
        }
        if (activeTasks > 0) {
            return autoLock.getSeconds();
        }
        long remaining = autoLock.toMillis() - idleMillis();
        return remaining <= 0 ? 0 : (remaining + 999) / 1000;
    }

    /** 是否处于「锁前 60 秒提示」窗口。 */
    public boolean inGracePeriod() {
        if (state != VaultSessionState.UNLOCKED || activeTasks > 0) {
            return false;
        }
        long remaining = autoLock.toMillis() - idleMillis();
        return remaining > 0 && remaining <= GRACE_PERIOD.toMillis();
    }

    public int activeTaskCount() {
        return activeTasks;
    }

    /** 设置自动锁定时间；线性重置活动计时，令新值立即生效。 */
    public void setAutoLockDuration(Duration duration) {
        if (duration == null) {
            throw new IllegalArgumentException("自动锁定时间不能为空");
        }
        if (duration.compareTo(MIN_AUTO_LOCK) < 0 || duration.compareTo(MAX_AUTO_LOCK) > 0) {
            throw new IllegalArgumentException("自动锁定时间必须在 1 秒到 120 分钟之间");
        }
        lock.writeLock().lock();
        try {
            this.autoLock = duration;
            this.lastActivityNanos = System.nanoTime();
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** 文件任务开始时调用：暂停自动锁定（活动任务计数 + 1）。 */
    public void beginTask() {
        lock.writeLock().lock();
        try {
            activeTasks++;
            lastActivityNanos = System.nanoTime();
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** 文件任务结束时调用：恢复自动锁定计时。 */
    public void endTask() {
        lock.writeLock().lock();
        try {
            if (activeTasks > 0) {
                activeTasks--;
            }
            lastActivityNanos = System.nanoTime();
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** 惰性自动锁定判定；定时器与普通操作都会调用，重复调用安全。 */
    public void checkAutoLock() {
        if (state != VaultSessionState.UNLOCKED) {
            return;
        }
        boolean lockNow = false;
        lock.writeLock().lock();
        try {
            if (state == VaultSessionState.UNLOCKED && activeTasks == 0
                    && idleMillis() >= autoLock.toMillis()) {
                wipeSecretsLocked();
                stopTickerLocked();
                state = VaultSessionState.LOCKED;
                lockNow = true;
            }
        } finally {
            lock.writeLock().unlock();
        }
        if (lockNow) {
            // 定时器已停止；不在这里启动新任务，避免在自己线程上调用 shutdownNow。
        }
    }

    private long idleMillis() {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - lastActivityNanos);
    }

    // ---- 内部 ----

    private void wipeSecretsLocked() {
        VaultCrypto.wipe(kek);
        VaultCrypto.wipe(macKey);
        VaultCrypto.wipe(kdfSalt);
        kek = null;
        macKey = null;
        kdfSalt = null;
        kdfIterations = 0;
        generation = 0;
    }

    private void startTickerLocked() {
        stopTickerLocked();
        tickerExecutor = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "websm2-vault-autolock");
            thread.setDaemon(true);
            return thread;
        });
        tickerFuture = tickerExecutor.scheduleWithFixedDelay(this::tick, TICK_MILLIS, TICK_MILLIS,
                TimeUnit.MILLISECONDS);
    }

    private void stopTickerLocked() {
        if (tickerFuture != null) {
            tickerFuture.cancel(false);
            tickerFuture = null;
        }
        if (tickerExecutor != null) {
            tickerExecutor.shutdown();
            tickerExecutor = null;
        }
    }

    private void tick() {
        try {
            checkAutoLock();
        } catch (RuntimeException ignored) {
            // 定时器失败不能影响主流程；下一次 tick 或普通操作会再次尝试。
        }
    }
}
