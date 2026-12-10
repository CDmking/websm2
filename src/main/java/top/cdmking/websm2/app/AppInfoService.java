package top.cdmking.websm2.app;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import top.cdmking.websm2.config.ActualPort;
import top.cdmking.websm2.job.JobManager;
import top.cdmking.websm2.vault.VaultService;
import top.cdmking.websm2.vault.VaultStatus;

/**
 * 应用信息（计划 10.10）：版本、实际端口、URL、密钥库/日志**显示标签**（不含绝对路径）。
 * <p>
 * 密钥库状态通过 {@link ObjectProvider} 可选获取：密钥库未装配、锁定或状态读取异常时降级为
 * {@code UNKNOWN}/{@code UNINITIALIZED}，本接口永远不抛 500。
 */
@Service
public class AppInfoService {

    private static final Logger log = LoggerFactory.getLogger(AppInfoService.class);

    /** 版本号回退值（开发态没有 MANIFEST 时使用）。 */
    private static final String FALLBACK_VERSION = "0.0.1";

    private final ActualPort actualPort;
    private final JobManager jobManager;
    private final ObjectProvider<VaultService> vaultProvider;

    public AppInfoService(ActualPort actualPort, JobManager jobManager,
                          ObjectProvider<VaultService> vaultProvider) {
        this.actualPort = actualPort;
        this.jobManager = jobManager;
        this.vaultProvider = vaultProvider;
    }

    public record AppInfo(
            String version,
            int port,
            String url,
            String keyringLabel,
            String logLabel,
            int activeJobs,
            String vaultState,
            String vaultFileState) {
    }

    public AppInfo info() {
        AppPaths paths = AppPaths.get();
        int port = actualPort == null ? 0 : actualPort.value();
        String url = actualPort == null ? "http://127.0.0.1:10030" : actualPort.baseUrl();
        String vaultState = "UNKNOWN";
        String vaultFileState = "UNKNOWN";
        try {
            VaultService vault = vaultProvider == null ? null : vaultProvider.getIfAvailable();
            if (vault == null) {
                vaultState = "UNINITIALIZED";
                vaultFileState = "MISSING";
            } else {
                VaultStatus status = vault.status();
                if (status != null) {
                    vaultState = status.sessionState() == null ? "UNKNOWN" : status.sessionState().name();
                    vaultFileState = status.fileState() == null ? "UNKNOWN" : status.fileState().name();
                }
            }
        } catch (RuntimeException e) {
            // 状态读取失败不能影响 /api/app/info：降级显示，不返回 500。
            log.warn("读取密钥库状态失败（{}），已降级显示", e.getClass().getSimpleName());
        }
        return new AppInfo(version(), port, url, paths.keyringLabel(), paths.logLabel(),
                jobManager == null ? 0 : jobManager.activeCount(), vaultState, vaultFileState);
    }

    /** 版本号取 MANIFEST 的 Implementation-Version，开发态回退 {@code 0.0.1}。 */
    public static String version() {
        Package pkg = AppInfoService.class.getPackage();
        String version = pkg == null ? null : pkg.getImplementationVersion();
        return version == null || version.isBlank() ? FALLBACK_VERSION : version;
    }
}
