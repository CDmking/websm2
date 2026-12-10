package top.cdmking.websm2.app;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * 程序相对目录解析（计划 5 / 6.2 / 14.4）。
 * <p>
 * 程序目录优先级：{@code -Dwebsm2.home} → jpackage 的 {@code jpackage.app-path} 父目录 →
 * jar / classes 所在目录 → {@code user.dir}。
 * 所有运行时状态都在 {@code <home>/data}、{@code <home>/logs}、{@code <home>/config}，
 * 不使用 {@code %LOCALAPPDATA%}、用户主目录或注册表。
 */
public final class AppPaths {

    private static volatile AppPaths instance;

    private final Path home;
    private final Path configDir;
    private final Path dataDir;
    private final Path logDir;
    private final Path configFile;
    private final String dataDirLabel;
    private final String logDirLabel;

    private AppPaths(Path home, String dataDirName, String logDirName) {
        this.home = home.toAbsolutePath().normalize();
        this.dataDirLabel = validateRelativeDirName(dataDirName, "data");
        this.logDirLabel = validateRelativeDirName(logDirName, "logs");
        this.configDir = this.home.resolve("config");
        this.dataDir = this.home.resolve(this.dataDirLabel);
        this.logDir = this.home.resolve(this.logDirLabel);
        this.configFile = this.configDir.resolve("application.yml");
    }

    /** 初始化（幂等）；返回进程内唯一实例。 */
    public static synchronized AppPaths init(String dataDirName, String logDirName) {
        if (instance == null) {
            instance = new AppPaths(resolveHome(), dataDirName, logDirName);
        }
        return instance;
    }

    /** 首次使用时的懒初始化（测试或未走 AppBootstrap 的场景）。 */
    public static AppPaths get() {
        AppPaths current = instance;
        if (current == null) {
            synchronized (AppPaths.class) {
                current = instance;
                if (current == null) {
                    current = init(null, null);
                }
            }
        }
        return current;
    }

    public static boolean initialized() {
        return instance != null;
    }

    public static Path resolveHome() {
        String explicit = System.getProperty("websm2.home");
        if (explicit != null && !explicit.isBlank()) {
            return Paths.get(explicit).toAbsolutePath().normalize();
        }
        String appPath = System.getProperty("jpackage.app-path");
        if (appPath != null && !appPath.isBlank()) {
            Path exe = Paths.get(appPath).toAbsolutePath().normalize();
            Path parent = exe.getParent();
            if (parent != null) {
                return parent;
            }
        }
        Path codeSource = codeSourceLocation();
        if (codeSource != null) {
            String name = codeSource.getFileName() == null ? "" : codeSource.getFileName().toString();
            if (Files.isRegularFile(codeSource) && name.toLowerCase(java.util.Locale.ROOT).endsWith(".jar")) {
                Path parent = codeSource.getParent();
                if (parent != null) {
                    return parent;
                }
            } else if (Files.isDirectory(codeSource)) {
                // 开发态：.../target/classes → 程序目录仍以 user.dir 为准，避免把 data/ 写进 target/
                return Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
            }
        }
        return Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
    }

    private static Path codeSourceLocation() {
        try {
            var location = AppPaths.class.getProtectionDomain().getCodeSource().getLocation();
            return Paths.get(location.toURI());
        } catch (URISyntaxException | RuntimeException e) {
            return null;
        }
    }

    /** 只接受单个相对目录名（例如 {@code data}），拒绝绝对路径、盘符、UNC、{@code ..}。 */
    public static String validateRelativeDirName(String name, String fallback) {
        if (name == null || name.isBlank()) {
            return fallback;
        }
        String value = name.trim();
        if (value.contains("..") || value.contains("/") || value.contains("\\")
                || value.contains(":") || value.startsWith("~")) {
            throw new IllegalArgumentException("app 目录名必须是单个相对目录名：" + name);
        }
        return value;
    }

    /** 创建 {@code config/}、{@code data/}、{@code logs/}；程序目录不可写时抛出异常。 */
    public void ensureDirectories() throws IOException {
        Files.createDirectories(configDir);
        Files.createDirectories(dataDir);
        Files.createDirectories(logDir);
        // 用探针文件判定可写，而不是 Files.isWritable：后者在 ACL 受限/沙箱环境下会误报只读
        requireWritable(dataDir);
    }

    private static void requireWritable(Path dir) throws IOException {
        Path probe = dir.resolve(".websm2-write-probe-" + java.util.UUID.randomUUID());
        try {
            Files.createFile(probe);
        } catch (IOException e) {
            throw new IOException("程序目录不可写：" + dir.toAbsolutePath()
                    + "（请把程序放到可写目录，例如便携目录，而不是 Program Files）", e);
        } finally {
            try {
                Files.deleteIfExists(probe);
            } catch (IOException ignored) {
                // 清理失败不影响可写性结论
            }
        }
    }

    public Path home() {
        return home;
    }

    public Path configDir() {
        return configDir;
    }

    public Path dataDir() {
        return dataDir;
    }

    /**
     * JVM 临时目录（{@code java.io.tmpdir}）的落点：{@code <home>/data/tmp}。
     * <p>
     * 便携应用不能依赖 {@code %TEMP%}：Tomcat 启动时会在这里创建
     * {@code tomcat.<port>.<uuid>} / {@code tomcat-docbase.<port>.<uuid>}。
     */
    public Path tempDir() {
        return dataDir.resolve("tmp");
    }

    public Path logDir() {
        return logDir;
    }

    public Path configFile() {
        return configFile;
    }

    public Path keyringFile() {
        return dataDir.resolve("keyring.wsk");
    }

    public Path keyringBackupFile() {
        return dataDir.resolve("keyring.wsk.bak");
    }

    public Path keyringLockFile() {
        return dataDir.resolve("keyring.wsk.lock");
    }

    public Path instanceFile() {
        return dataDir.resolve("instance.json");
    }

    public Path pendingPartsFile() {
        return dataDir.resolve("pending-parts.json");
    }

    public Path logFile() {
        return logDir.resolve("websm2.log");
    }

    /** 前端可见的密钥库标签，例如 {@code data/keyring.wsk}；不暴露绝对路径。 */
    public String keyringLabel() {
        return dataDirLabel + "/keyring.wsk";
    }

    /** 前端可见的日志标签，例如 {@code logs/websm2.log}。 */
    public String logLabel() {
        return logDirLabel + "/websm2.log";
    }

    /** 前端/提示框可见的临时目录标签，例如 {@code data/tmp}。 */
    public String tempDirLabel() {
        return dataDirLabel + "/tmp";
    }

    public String dataDirLabel() {
        return dataDirLabel;
    }

    public String logDirLabel() {
        return logDirLabel;
    }
}
