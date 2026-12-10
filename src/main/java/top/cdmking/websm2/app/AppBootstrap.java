package top.cdmking.websm2.app;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.core.env.Environment;
import top.cdmking.websm2.Websm2Application;
import top.cdmking.websm2.config.CryptoProviders;
import top.cdmking.websm2.windows.MessageBox;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 启动编排（计划 6.2 / 12 M0 / 14.4）：
 * <ol>
 *   <li>解析程序目录，创建 {@code data/}、{@code logs/}、{@code config/}，生成外部配置；</li>
 *   <li>确保 JVM 临时目录 {@code <程序目录>/data/tmp} 存在（由启动参数 {@code -Djava.io.tmpdir} 指定）；</li>
 *   <li>在 Spring 启动前安装 {@code KonaCryptoProvider}；</li>
 *   <li>获取单实例文件锁；失败时打开已有实例或提示并退出；</li>
 *   <li>解析端口（默认 10030，被占用时按配置换临时端口）；</li>
 *   <li>运行 Spring，{@code ApplicationReadyEvent} 后写 {@code instance.json} 并打开浏览器；</li>
 *   <li>启动失败时 {@code MessageBox} 显示摘要与日志标签。</li>
 * </ol>
 */
public final class AppBootstrap {

    private static final Logger log = LoggerFactory.getLogger(AppBootstrap.class);
    private static final String TITLE = "websm2";

    private static InstanceLock instanceLock;
    private static boolean headless = false;

    private AppBootstrap() {
    }

    /** 供集成测试使用：不弹 MessageBox、不开浏览器。 */
    public static void setHeadless(boolean value) {
        headless = value;
    }

    public static void start(String[] args) {
        // CI/冒烟测试：-Dwebsm2.headless=true 或 --websm2.headless=true 时不弹 MessageBox、不打开浏览器
        applyLauncherArgs(args);
        headless = Boolean.getBoolean("websm2.headless");
        installShutdownHook();
        try {
            AppPaths paths = AppPaths.init(null, null);
            paths.ensureDirectories();
            pinTempDir(paths.tempDir());

            ConfigService config = ConfigService.init(paths);
            System.setProperty("websm2.home", paths.home().toString());
            System.setProperty("logging.file.name", paths.logFile().toString());

            requireLoopbackBind(config);
            CryptoProviders.install();

            if (!acquireInstanceLock(paths, config)) {
                System.exit(0);
                return;
            }

            int preferred = config.intValue("server.port", 10030);
            boolean fallback = config.boolValue("app.port-fallback", true);
            int port = PortResolver.resolve(preferred, fallback);
            if (port < 0) {
                fail("端口 " + preferred + " 已被占用",
                        "应用端口被占用，且配置里不允许自动换端口。\n"
                                + "请关闭占用该端口的程序，或在 config/application.yml 里把 app.port-fallback 设为 true。");
                return;
            }
            System.setProperty("server.port", String.valueOf(port));
            System.setProperty("spring.config.additional-location",
                    "optional:file:" + paths.configDir().toAbsolutePath() + "/");

            SpringApplication application = new SpringApplication(Websm2Application.class);
            application.addListeners(new ReadyListener(config, paths));
            application.run(args);
        } catch (Throwable t) {
            log.error("启动失败", t);
            startupFailure(t);
        }
    }

    /**
     * 解析仅供启动编排使用的应用参数（计划 14.3）。
     * <p>
     * jpackage 的 app-image 启动器只把命令行参数转给 {@code main}，无法传 {@code -D}，
     * 所以这两个开关也要认作应用参数：
     * <ul>
     *   <li>{@code --websm2.home=<dir>}：指定程序目录（dev/CI 用它隔离 data/logs/config）；</li>
     *   <li>{@code --websm2.headless=true}：不弹 MessageBox、不打开浏览器。</li>
     * </ul>
     * 值同时会作为 Spring 命令行属性出现，与系统属性取值一致，不产生歧义。
     */
    static void applyLauncherArgs(String[] args) {
        if (args == null) {
            return;
        }
        for (String arg : args) {
            if (arg == null || !arg.startsWith("--")) {
                continue;
            }
            int eq = arg.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String key = arg.substring(2, eq);
            String value = arg.substring(eq + 1).trim();
            if (value.isEmpty()) {
                continue;
            }
            if ("websm2.home".equals(key) || "websm2.headless".equals(key)) {
                System.setProperty(key, value);
            }
        }
    }

    /**
     * 准备 JVM 临时目录 {@code <程序目录>/data/tmp} 并校验启动参数（计划 14.4）。
     * <p>
     * 便携应用不能依赖 {@code %TEMP%}：Spring Boot 4.1 的 Tomcat 工厂启动时会用
     * {@code java.io.tmpdir} 创建 {@code tomcat.<port>.<uuid>} 和
     * {@code tomcat-docbase.<port>.<uuid>}（{@code server.tomcat.basedir} 只影响前者，
     * 单独设置它并不能绕过 docbase 临时目录）。只要 %TEMP% 不可写——受限沙箱、
     * 企业策略、杀毒软件、TEMP 被重定向到只读/不存在路径——启动就会抛
     * {@code AccessDeniedException} 并显示“启动失败”，且日志里的目录与程序目录无关，很容易误判。
     * <p>
     * 注意 <b>不能</b>在运行期用 {@code System.setProperty("java.io.tmpdir", ...)} 修：
     * JDK 的 {@code TempFileHelper} 在 JVM 启动阶段就把该属性缓存成静态字段，
     * 之后的 {@code Files.createTempDirectory} 仍然用旧值。所以临时目录必须由启动参数
     * {@code -Djava.io.tmpdir=$APPDIR/../data/tmp} 指定（见
     * {@code scripts/package-app-image.cmd} 与 {@code scripts/run.cmd}）。
     * 这里只负责建好目录，并在参数缺失/未展开时留下可诊断的告警。
     */
    static void pinTempDir(Path tempDir) throws IOException {
        Files.createDirectories(tempDir);
        Path expected = tempDir.toAbsolutePath().normalize();
        String configured = System.getProperty("java.io.tmpdir");
        Path effective = (configured == null || configured.isBlank())
                ? null
                : Path.of(configured).toAbsolutePath().normalize();
        if (!expected.equals(effective)) {
            log.warn("JVM 临时目录未指向程序目录：期望 {}，实际 {}；"
                    + "%TEMP% 不可写时 Tomcat 会在启动阶段失败，请检查启动参数 -Djava.io.tmpdir", expected, effective);
        }
    }

    private static boolean acquireInstanceLock(AppPaths paths, ConfigService config) {
        try {
            instanceLock = InstanceLock.tryAcquire(paths.keyringLockFile());
        } catch (IOException e) {
            log.warn("无法创建实例锁文件：{}", e.getMessage());
            return true;
        }
        if (instanceLock != null) {
            return true;
        }
        Integer existingPort = readInstancePort(paths.instanceFile());
        if (existingPort != null && existingPort > 0 && !headless) {
            openBrowser("http://127.0.0.1:" + existingPort);
            return false;
        }
        if (!headless) {
            MessageBox.info(TITLE, "websm2 已在运行。\n请查看任务栏/浏览器中已打开的页面。");
        }
        return false;
    }

    private static Integer readInstancePort(Path instanceFile) {
        try {
            if (!Files.exists(instanceFile)) {
                return null;
            }
            String text = Files.readString(instanceFile, StandardCharsets.UTF_8);
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"port\"\\s*:\\s*(\\d+)").matcher(text);
            return m.find() ? Integer.valueOf(m.group(1)) : null;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static void writeInstanceFile(Path instanceFile, int port) {
        String json = "{\"port\":" + port
                + ",\"startedAt\":\"" + java.time.Instant.now()
                + "\",\"pid\":" + ProcessHandle.current().pid() + "}";
        try {
            Files.writeString(instanceFile, json, StandardCharsets.UTF_8);
        } catch (IOException e) {
            log.warn("无法写入 instance.json：{}", e.getMessage());
        }
    }

    public static void openBrowser(String url) {
        if (headless) {
            return;
        }
        try {
            new ProcessBuilder("rundll32.exe", "url.dll,FileProtocolHandler", url).start();
        } catch (IOException e) {
            log.warn("无法自动打开浏览器：{}", e.getMessage());
        }
    }

    private static void startupFailure(Throwable t) {
        String summary = "websm2 启动失败。\n\n" + rootMessage(t)
                + "\n\n程序目录：" + homeLabel()
                + "\n临时目录：" + tempLabel()
                + "\n日志：" + logLabel() + "\n"
                + "程序目录与临时目录都必须可写；如果程序放在 Program Files 等只读位置，"
                + "请把整个程序目录移动到可写目录（例如便携目录）后重试。";
        appendFailureLog("启动失败", summary, t);
        if (!headless) {
            MessageBox.error(TITLE, summary);
        }
        System.exit(1);
    }

    /** 可预期的启动失败：写日志、提示、退出（不打印堆栈给用户）。 */
    private static void fail(String title, String message) {
        log.error("{}：{}", title, message);
        appendFailureLog(title, title + "\n\n" + message, null);
        if (!headless) {
            MessageBox.error(TITLE, title + "\n\n" + message + "\n\n日志：" + logLabel());
        }
        System.exit(1);
    }

    /**
     * 直接落盘一条失败记录（计划 6.2 / 14.4）。
     * <p>
     * 启动早期（Spring 的 logging 系统初始化之前）失败时 logback 还没有文件 appender，
     * 提示框里的日志路径会指向一个不存在的文件；这里用最基础的 NIO 追加写，保证
     * 提示里给的 {@code logs/websm2.log} 真实存在。任何异常都吞掉，不能掩盖原始失败。
     */
    private static void appendFailureLog(String title, String summary, Throwable t) {
        if (!AppPaths.initialized()) {
            return;
        }
        Path logFile = AppPaths.get().logFile();
        StringBuilder text = new StringBuilder(System.lineSeparator())
                .append("===== ").append(OffsetDateTime.now()).append(' ').append(title).append(" =====")
                .append(System.lineSeparator())
                .append(summary)
                .append(System.lineSeparator());
        if (t != null) {
            StringWriter stack = new StringWriter();
            t.printStackTrace(new PrintWriter(stack));
            text.append(stack).append(System.lineSeparator());
        }
        try {
            Files.createDirectories(logFile.getParent());
            Files.writeString(logFile, text.toString(), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException | RuntimeException e) {
            // 失败路径：日志写不进去也不能改变原始启动失败的处理
        }
    }

    /** 程序目录绝对路径（仅本地提示框使用，不进前端诊断 JSON）。 */
    private static String homeLabel() {
        try {
            return AppPaths.get().home().toString();
        } catch (RuntimeException e) {
            return "(无法解析)";
        }
    }

    /** 日志标签；程序目录解析失败时退回约定的相对路径，保证提示框始终可读。 */
    private static String logLabel() {
        try {
            return AppPaths.get().logLabel();
        } catch (RuntimeException e) {
            return "logs/websm2.log";
        }
    }

    /** 临时目录标签；程序目录解析失败时退回约定的相对路径。 */
    private static String tempLabel() {
        try {
            return AppPaths.get().tempDirLabel();
        } catch (RuntimeException e) {
            return "data/tmp";
        }
    }

    private static String rootMessage(Throwable t) {
        Throwable current = t;
        while (current.getCause() != null && current.getCause() != current) {
            current = current.getCause();
        }
        String message = current.getMessage();
        return message == null || message.isBlank() ? current.getClass().getSimpleName() : message;
    }

    private static void installShutdownHook() {
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                Files.deleteIfExists(AppPaths.get().instanceFile());
            } catch (Exception ignored) {
                // 退出路径，忽略
            }
            if (instanceLock != null) {
                instanceLock.close();
            }
        }, "websm2-shutdown"));
    }

    /**
     * 网络边界（计划 11.1 / 16.1）：只允许监听 loopback；配置被改成外部地址时直接拒绝启动，
     * 不提供 {@code app.allow-remote} 之类的危险开关。
     */
    private static void requireLoopbackBind(ConfigService config) {
        String address = config.stringValue("server.address", "127.0.0.1");
        try {
            java.net.InetAddress resolved = java.net.InetAddress.getByName(address);
            if (!resolved.isLoopbackAddress()) {
                fail("拒绝启动：只允许本机访问",
                        "server.address 当前是 " + address + "，它不是本机回环地址。\n"
                                + "本工具只允许监听 127.0.0.1 / localhost；请修改 config/application.yml 后重试。");
            }
        } catch (java.net.UnknownHostException e) {
            fail("拒绝启动：监听地址无法解析",
                    "server.address = " + address + " 无法解析。请改成本机回环地址 127.0.0.1。");
        }
    }

    /** {@code ApplicationReadyEvent}：写 instance.json、打开浏览器、记录实际 URL。 */
    static final class ReadyListener implements ApplicationListener<ApplicationReadyEvent> {

        private final ConfigService config;
        private final AppPaths paths;

        ReadyListener(ConfigService config, AppPaths paths) {
            this.config = config;
            this.paths = paths;
        }

        @Override
        public void onApplicationEvent(ApplicationReadyEvent event) {
            Environment env = event.getApplicationContext().getEnvironment();
            int port = resolvePort(event, env);
            String url = "http://127.0.0.1:" + port;
            writeInstanceFile(paths.instanceFile(), port);
            log.info("websm2 已启动：{} （密钥库 {}，日志 {}）", url, paths.keyringLabel(), paths.logLabel());
            System.setProperty("websm2.url", url);
            System.setProperty("local.server.port", String.valueOf(port));
            if (config.boolValue("app.open-browser", true)) {
                openBrowser(url);
            }
        }

        private int resolvePort(ApplicationReadyEvent event, Environment env) {
            if (event.getApplicationContext()
                    instanceof org.springframework.boot.web.server.context.WebServerApplicationContext web) {
                return web.getWebServer().getPort();
            }
            String value = env.getProperty("local.server.port");
            if (value != null) {
                try {
                    return Integer.parseInt(value);
                } catch (NumberFormatException ignored) {
                    // 回退默认端口
                }
            }
            return 8080;
        }
    }

    /** 诊断信息（计划 10.10 / 14.5）：不含口令与绝对路径。 */
    public static Map<String, Object> diagnostics(String version, int port, String vaultFileState,
                                                  String vaultSessionState, int activeJobs) {
        Map<String, Object> map = new LinkedHashMap<>();
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("version", version);
        info.put("port", port);
        info.put("url", "http://127.0.0.1:" + port);
        info.put("keyringLabel", AppPaths.get().keyringLabel());
        info.put("logLabel", AppPaths.get().logLabel());
        info.put("activeJobs", activeJobs);
        info.put("vaultFileState", vaultFileState);
        info.put("vaultState", vaultSessionState);
        map.putAll(info);
        return map;
    }

    /** 当前实例的自动锁定剩余时间格式（诊断/帮助页用）。 */
    public static String formatRemaining(Duration duration) {
        long seconds = Math.max(0, duration.getSeconds());
        return String.format("%d:%02d", seconds / 60, seconds % 60);
    }
}
