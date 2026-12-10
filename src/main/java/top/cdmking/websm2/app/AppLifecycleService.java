package top.cdmking.websm2.app;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import top.cdmking.websm2.config.ActualPort;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.job.JobManager;
import top.cdmking.websm2.job.JobView;
import top.cdmking.websm2.job.PendingFileRegistry;
import top.cdmking.websm2.vault.VaultService;
import top.cdmking.websm2.vault.VaultStatus;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 生命周期（计划 10.10 / 14.4）：应用内退出、清理 VaultSession/executor/{@code .part}/instance.json/锁。
 * <p>
 * 退出是**异步**的：先返回 202，再由后台线程取消任务、等待清理、删除实例文件并锁定密钥库，
 * 最后 {@code System.exit(0)}。有活动任务且未强制时返回 409 {@code quit_blocked}。
 * 诊断信息只含版本/端口/显示标签/文件状态/活动任务数，不含口令、私钥与绝对路径。
 */
@Service
public class AppLifecycleService {

    private static final Logger log = LoggerFactory.getLogger(AppLifecycleService.class);

    /** 等待活动任务停止的上限（毫秒）；超过则强制退出，残留 {@code .part} 由下次启动清理。 */
    private static final long QUIET_WAIT_MILLIS = 5_000;

    private final ActualPort actualPort;
    private final JobManager jobManager;
    private final PendingFileRegistry pendingFileRegistry;
    private final ObjectProvider<VaultService> vaultProvider;
    private final AtomicBoolean quitting = new AtomicBoolean(false);

    public AppLifecycleService(ActualPort actualPort, JobManager jobManager,
                               PendingFileRegistry pendingFileRegistry,
                               ObjectProvider<VaultService> vaultProvider) {
        this.actualPort = actualPort;
        this.jobManager = jobManager;
        this.pendingFileRegistry = pendingFileRegistry;
        this.vaultProvider = vaultProvider;
    }

    public boolean hasActiveJobs() {
        return jobManager != null && jobManager.activeCount() > 0;
    }

    /** 有活动任务且 {@code force=false} 时抛 409 {@code quit_blocked}；否则异步优雅退出。 */
    public void requestQuit(boolean force) {
        if (!force && hasActiveJobs()) {
            throw AppException.builder(409, "quit_blocked", "还有文件任务在进行",
                            "现在退出会中断正在处理的文件。请等它完成或先取消任务；也可以强制退出。")
                    .reason("存在活动文件任务且未强制退出")
                    .next("等待任务完成")
                    .next("取消当前任务")
                    .next("强制退出")
                    .retryable(true)
                    .build();
        }
        if (!quitting.compareAndSet(false, true)) {
            // 已经在退出流程中：重复请求直接接受，不做第二次清理。
            return;
        }
        Thread thread = new Thread(this::exitProcess, "websm2-quit");
        thread.setDaemon(true);
        thread.start();
    }

    public String version() {
        return AppInfoService.version();
    }

    /** 诊断信息：版本、端口、文件状态、最近任务错误码、日志标签；不含口令/绝对路径/私钥。 */
    public Map<String, Object> diagnostics() {
        AppPaths paths = AppPaths.get();
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("version", version());
        info.put("port", actualPort == null ? 0 : actualPort.value());
        info.put("url", actualPort == null ? "http://127.0.0.1:10030" : actualPort.baseUrl());
        info.put("keyringLabel", paths.keyringLabel());
        info.put("logLabel", paths.logLabel());
        info.put("dataDirLabel", paths.dataDirLabel());
        info.put("logDirLabel", paths.logDirLabel());
        info.put("activeJobs", jobManager == null ? 0 : jobManager.activeCount());
        info.put("pendingParts", pendingFileRegistry == null ? 0 : pendingFileRegistry.pending().size());
        info.put("keyringPresent", Files.isRegularFile(paths.keyringFile()));
        info.put("keyringSizeBytes", sizeOrZero(paths.keyringFile()));
        info.put("backupPresent", Files.isRegularFile(paths.keyringBackupFile()));
        info.put("instancePresent", Files.isRegularFile(paths.instanceFile()));
        info.put("logSizeBytes", sizeOrZero(paths.logFile()));
        putVaultState(info);
        if (jobManager != null) {
            List<String> active = jobManager.activeDiagnostics();
            if (!active.isEmpty()) {
                info.put("activeJobSummary", active);
            }
            putLastJobError(info);
        }
        return info;
    }

    /** 只记录错误码（不含任务详情/路径），用于帮助页“复制诊断信息”。 */
    private void putLastJobError(Map<String, Object> info) {
        for (JobView job : jobManager.recent()) {
            if (job.error() != null) {
                info.put("lastJobErrorCode", job.error().code());
                return;
            }
        }
    }

    /**
     * 启动时清理上次崩溃/异常退出留下的 {@code .part}（计划 8.3 / 11.5：清单只记路径，
     * 由本服务在启动与退出时负责清理）。
     */
    @PostConstruct
    public void cleanupOnStartup() {
        if (pendingFileRegistry == null) {
            return;
        }
        try {
            pendingFileRegistry.cleanupOnStartup();
        } catch (RuntimeException e) {
            log.warn("启动清理临时文件失败（{}）", e.getClass().getSimpleName());
        }
    }

    /** 退出前的清理：取消并等待任务、清理 {@code .part}、锁定密钥库、删除实例文件与残留锁文件。 */
    @PreDestroy
    public void cleanupOnShutdown() {
        cleanUp();
    }

    private void exitProcess() {
        try {
            cleanUp();
        } catch (RuntimeException e) {
            log.warn("退出清理失败（{}），仍将退出", e.getClass().getSimpleName());
        } finally {
            log.info("应用退出");
            System.exit(0);
        }
    }

    private void cleanUp() {
        try {
            if (jobManager != null) {
                jobManager.cancelActive();
                jobManager.awaitIdle(QUIET_WAIT_MILLIS);
            }
        } catch (RuntimeException e) {
            log.warn("等待文件任务停止失败（{}）", e.getClass().getSimpleName());
        }
        try {
            if (pendingFileRegistry != null) {
                pendingFileRegistry.cleanupAll();
            }
        } catch (RuntimeException e) {
            log.warn("清理临时文件失败（{}）", e.getClass().getSimpleName());
        }
        try {
            VaultService vault = vaultProvider == null ? null : vaultProvider.getIfAvailable();
            if (vault != null && vault.isUnlocked()) {
                vault.lock();
            }
        } catch (RuntimeException e) {
            log.warn("锁定密钥库失败（{}）", e.getClass().getSimpleName());
        }
        AppPaths paths = AppPaths.get();
        deleteQuietly(paths.instanceFile());
        // 进程还在时文件锁通常删不掉（被自己持有），删除失败不影响：OS 会在进程结束时释放。
        deleteQuietly(paths.keyringLockFile());
    }

    private void putVaultState(Map<String, Object> info) {
        info.put("vaultState", "UNKNOWN");
        info.put("vaultFileState", "UNKNOWN");
        try {
            VaultService vault = vaultProvider == null ? null : vaultProvider.getIfAvailable();
            if (vault == null) {
                info.put("vaultState", "UNINITIALIZED");
                info.put("vaultFileState", "MISSING");
                return;
            }
            VaultStatus status = vault.status();
            if (status != null) {
                info.put("vaultState", status.sessionState() == null ? "UNKNOWN" : status.sessionState().name());
                info.put("vaultFileState", status.fileState() == null ? "UNKNOWN" : status.fileState().name());
            }
        } catch (RuntimeException e) {
            log.warn("诊断时读取密钥库状态失败（{}）", e.getClass().getSimpleName());
        }
    }

    private static long sizeOrZero(Path file) {
        try {
            return Files.isRegularFile(file) ? Files.size(file) : 0L;
        } catch (IOException | RuntimeException e) {
            return 0L;
        }
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException | RuntimeException e) {
            // 退出路径上不因清理失败而阻塞；下次启动会再清理。
        }
    }
}
