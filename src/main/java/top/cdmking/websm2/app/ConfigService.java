package top.cdmking.websm2.app;

import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * {@code <程序目录>/config/application.yml} 的唯一读写入口（计划 6.3）。
 * <p>
 * 首次启动从内置模板生成；修改设置时用「临时文件 + .bak + 原子替换」写回；
 * 不使用浏览器存储，也不写 {@code %LOCALAPPDATA%}。
 */
public final class ConfigService {

    private static final String TEMPLATE_RESOURCE = "application.yml";
    private static volatile ConfigService instance;

    private final AppPaths paths;
    private final Map<String, Object> root;

    private ConfigService(AppPaths paths) {
        this.paths = paths;
        this.root = loadRoot(paths.configFile());
    }

    /** 初始化（幂等）：确保配置文件存在并读入内存。 */
    public static synchronized ConfigService init(AppPaths paths) {
        if (instance == null) {
            seedConfigFile(paths);
            cleanupTempFiles(paths);
            instance = new ConfigService(paths);
            applyAcl(paths.configFile());
        }
        return instance;
    }

    /** 启动时清理 {@code config/} 下残留的 {@code .tmp-*}（计划 M0）。 */
    private static void cleanupTempFiles(AppPaths paths) {
        Path dir = paths.configDir();
        if (!Files.isDirectory(dir)) {
            return;
        }
        try (var stream = Files.list(dir)) {
            stream.filter(p -> {
                String name = p.getFileName().toString();
                return name.startsWith("application.yml.tmp-") && Files.isRegularFile(p);
            }).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // 清理失败不影响启动
                }
            });
        } catch (IOException ignored) {
            // 目录不可读：由启动提示暴露
        }
    }

    /** 配置文件只对当前用户可读写；不支持 ACL 的文件系统静默降级（密钥库会给出警告）。 */
    private static void applyAcl(Path file) {
        try {
            Class.forName("top.cdmking.websm2.windows.AclService")
                    .getMethod("restrictToCurrentUser", Path.class)
                    .invoke(null, file);
        } catch (Throwable ignored) {
            // 反射调用避免 app 包对 windows 包的编译期依赖；失败不阻断启动
        }
    }

    public static ConfigService get() {
        ConfigService current = instance;
        if (current == null) {
            synchronized (ConfigService.class) {
                current = instance;
                if (current == null) {
                    current = init(AppPaths.get());
                }
            }
        }
        return current;
    }

    /** 首次运行：把 classpath 的默认模板复制到 {@code config/application.yml}。 */
    private static void seedConfigFile(AppPaths paths) {
        Path target = paths.configFile();
        try {
            Files.createDirectories(target.getParent());
            if (Files.exists(target)) {
                return;
            }
            try (InputStream in = ConfigService.class.getClassLoader().getResourceAsStream(TEMPLATE_RESOURCE)) {
                if (in == null) {
                    Files.writeString(target, "", StandardCharsets.UTF_8);
                    return;
                }
                Path tmp = target.resolveSibling(target.getFileName() + ".tmp-" + UUID.randomUUID());
                Files.copy(in, tmp, StandardCopyOption.REPLACE_EXISTING);
                moveReplacing(tmp, target);
            }
        } catch (IOException e) {
            // 生成失败不阻断启动：后续以内存默认值运行，由启动提示与帮助页暴露问题
            System.err.println("[websm2] 无法生成 config/application.yml: " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> loadRoot(Path file) {
        if (!Files.exists(file)) {
            return new LinkedHashMap<>();
        }
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            Object loaded = new Yaml().load(reader);
            if (loaded instanceof Map<?, ?> map) {
                return deepCopy((Map<String, Object>) map);
            }
        } catch (IOException | RuntimeException e) {
            System.err.println("[websm2] 配置文件解析失败，回退内置默认值: " + e.getMessage());
        }
        return new LinkedHashMap<>();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> deepCopy(Map<String, Object> src) {
        Map<String, Object> copy = new LinkedHashMap<>();
        src.forEach((k, v) -> {
            if (v instanceof Map<?, ?> nested) {
                copy.put(String.valueOf(k), deepCopy((Map<String, Object>) nested));
            } else {
                copy.put(String.valueOf(k), v);
            }
        });
        return copy;
    }

    // ---- 读取 ----

    public synchronized String stringValue(String key, String defaultValue) {
        Object value = lookup(key);
        return value == null ? defaultValue : String.valueOf(value);
    }

    public synchronized int intValue(String key, int defaultValue) {
        Object value = lookup(key);
        if (value instanceof Number n) {
            return n.intValue();
        }
        if (value instanceof String s) {
            try {
                return Integer.parseInt(s.trim());
            } catch (NumberFormatException ignored) {
                return defaultValue;
            }
        }
        return defaultValue;
    }

    public synchronized long longValue(String key, long defaultValue) {
        Object value = lookup(key);
        if (value instanceof Number n) {
            return n.longValue();
        }
        if (value instanceof String s) {
            try {
                return Long.parseLong(s.trim());
            } catch (NumberFormatException ignored) {
                return defaultValue;
            }
        }
        return defaultValue;
    }

    public synchronized boolean boolValue(String key, boolean defaultValue) {
        Object value = lookup(key);
        if (value instanceof Boolean b) {
            return b;
        }
        if (value instanceof String s) {
            return Boolean.parseBoolean(s.trim());
        }
        return defaultValue;
    }

    public synchronized Duration durationValue(String key, Duration defaultValue) {
        Object value = lookup(key);
        if (value == null) {
            return defaultValue;
        }
        return parseDuration(String.valueOf(value), defaultValue);
    }

    /** 解析 {@code 30m} / {@code 60s} / {@code 15m} / {@code 3600}（秒）。 */
    public static Duration parseDuration(String text, Duration defaultValue) {
        if (text == null || text.isBlank()) {
            return defaultValue;
        }
        String value = text.trim().toLowerCase(java.util.Locale.ROOT);
        try {
            if (value.endsWith("ms")) {
                return Duration.ofMillis(Long.parseLong(value.substring(0, value.length() - 2)));
            }
            if (value.endsWith("s")) {
                return Duration.ofSeconds(Long.parseLong(value.substring(0, value.length() - 1)));
            }
            if (value.endsWith("m")) {
                return Duration.ofMinutes(Long.parseLong(value.substring(0, value.length() - 1)));
            }
            if (value.endsWith("h")) {
                return Duration.ofHours(Long.parseLong(value.substring(0, value.length() - 1)));
            }
            if (value.endsWith("d")) {
                return Duration.ofDays(Long.parseLong(value.substring(0, value.length() - 1)));
            }
            return Duration.ofSeconds(Long.parseLong(value));
        } catch (RuntimeException e) {
            return defaultValue;
        }
    }

    /** 格式化为配置文件里使用的形式，例如 {@code 900s}。 */
    public static String formatDuration(Duration duration) {
        long seconds = Math.max(1, duration.getSeconds());
        if (seconds % 3600 == 0 && seconds >= 3600) {
            return (seconds / 3600) + "h";
        }
        if (seconds % 60 == 0 && seconds >= 60) {
            return (seconds / 60) + "m";
        }
        return seconds + "s";
    }

    private Object lookup(String key) {
        String[] parts = key.split("\\.");
        Object current = root;
        for (String part : parts) {
            if (!(current instanceof Map<?, ?> map)) {
                return null;
            }
            current = map.get(part);
            if (current == null) {
                return null;
            }
        }
        return current;
    }

    // ---- 写回 ----

    /**
     * 修改一个配置项并原子写回 {@code config/application.yml}。
     * 当前进程内立即生效；容器内需要重启生效的项由调用方文案说明。
     */
    public synchronized void update(String key, Object value) {
        String[] parts = key.split("\\.");
        @SuppressWarnings("unchecked")
        Map<String, Object> current = root;
        for (int i = 0; i < parts.length - 1; i++) {
            Object next = current.get(parts[i]);
            if (!(next instanceof Map<?, ?>)) {
                Map<String, Object> created = new LinkedHashMap<>();
                current.put(parts[i], created);
                current = created;
            } else {
                @SuppressWarnings("unchecked")
                Map<String, Object> nested = (Map<String, Object>) next;
                current = nested;
            }
        }
        current.put(parts[parts.length - 1], value);
        persist();
    }

    private void persist() {
        Path target = paths.configFile();
        Path tmp = target.resolveSibling(target.getFileName() + ".tmp-" + UUID.randomUUID());
        Path bak = target.resolveSibling(target.getFileName() + ".bak");
        try {
            Files.createDirectories(target.getParent());
            String yaml = new Yaml().dump(root);
            try (Writer writer = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
                writer.write(yaml);
            }
            if (Files.exists(target)) {
                Files.copy(target, bak, StandardCopyOption.REPLACE_EXISTING);
            }
            moveReplacing(tmp, target);
            applyAcl(target);
        } catch (IOException e) {
            throw new IllegalStateException("无法写回配置：" + e.getMessage(), e);
        } finally {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
                // 清理失败不影响主流程
            }
        }
    }

    private static void moveReplacing(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    public Path configFile() {
        return paths.configFile();
    }

    /** 配置快照（只读副本），用于诊断（不含口令）。 */
    public synchronized Map<String, Object> snapshot() {
        return deepCopy(root);
    }
}
