package top.cdmking.websm2.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * {@code app.*} 配置项（计划 6.3）。默认值与内置 {@code application.yml} 模板一致；
 * 运行时以 {@code <程序目录>/config/application.yml} 覆盖，重启生效。
 */
@Component
@ConfigurationProperties(prefix = "app")
public class AppConfig {

    private boolean openBrowser = true;
    private boolean portFallback = true;
    private String dataDir = "data";
    private String logDir = "logs";
    private String keyringPath = "${websm2.home}/data/keyring.wsk";
    private String instanceFile = "${websm2.home}/data/instance.json";
    private String pendingPartsFile = "${websm2.home}/data/pending-parts.json";
    private Duration dialogTtl = Duration.ofMinutes(30);
    private Duration jobTtl = Duration.ofMinutes(30);
    private int maxFiles = 1;
    private long maxTextBytes = 1024L * 1024L;
    private long maxRequestBytes = 2L * 1024L * 1024L;
    private int vaultKdfIterations = 200_000;
    private Duration vaultAutoLock = Duration.ofMinutes(15);
    private Duration vaultAutoLockGrace = Duration.ofSeconds(60);
    private int chunkSize = 1024 * 1024;

    public boolean isOpenBrowser() {
        return openBrowser;
    }

    public void setOpenBrowser(boolean openBrowser) {
        this.openBrowser = openBrowser;
    }

    public boolean isPortFallback() {
        return portFallback;
    }

    public void setPortFallback(boolean portFallback) {
        this.portFallback = portFallback;
    }

    public String getDataDir() {
        return dataDir;
    }

    public void setDataDir(String dataDir) {
        this.dataDir = dataDir;
    }

    public String getLogDir() {
        return logDir;
    }

    public void setLogDir(String logDir) {
        this.logDir = logDir;
    }

    public String getKeyringPath() {
        return keyringPath;
    }

    public void setKeyringPath(String keyringPath) {
        this.keyringPath = keyringPath;
    }

    public String getInstanceFile() {
        return instanceFile;
    }

    public void setInstanceFile(String instanceFile) {
        this.instanceFile = instanceFile;
    }

    public String getPendingPartsFile() {
        return pendingPartsFile;
    }

    public void setPendingPartsFile(String pendingPartsFile) {
        this.pendingPartsFile = pendingPartsFile;
    }

    public Duration getDialogTtl() {
        return dialogTtl;
    }

    public void setDialogTtl(Duration dialogTtl) {
        this.dialogTtl = dialogTtl;
    }

    public Duration getJobTtl() {
        return jobTtl;
    }

    public void setJobTtl(Duration jobTtl) {
        this.jobTtl = jobTtl;
    }

    public int getMaxFiles() {
        return maxFiles;
    }

    public void setMaxFiles(int maxFiles) {
        this.maxFiles = maxFiles;
    }

    public long getMaxTextBytes() {
        return maxTextBytes;
    }

    public void setMaxTextBytes(long maxTextBytes) {
        this.maxTextBytes = maxTextBytes;
    }

    public long getMaxRequestBytes() {
        return maxRequestBytes;
    }

    public void setMaxRequestBytes(long maxRequestBytes) {
        this.maxRequestBytes = maxRequestBytes;
    }

    public int getVaultKdfIterations() {
        return vaultKdfIterations;
    }

    public void setVaultKdfIterations(int vaultKdfIterations) {
        this.vaultKdfIterations = vaultKdfIterations;
    }

    public Duration getVaultAutoLock() {
        return vaultAutoLock;
    }

    public void setVaultAutoLock(Duration vaultAutoLock) {
        this.vaultAutoLock = vaultAutoLock;
    }

    public Duration getVaultAutoLockGrace() {
        return vaultAutoLockGrace;
    }

    public void setVaultAutoLockGrace(Duration vaultAutoLockGrace) {
        this.vaultAutoLockGrace = vaultAutoLockGrace;
    }

    public int getChunkSize() {
        return chunkSize;
    }

    public void setChunkSize(int chunkSize) {
        this.chunkSize = chunkSize;
    }
}
