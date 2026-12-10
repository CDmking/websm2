package top.cdmking.websm2.job;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import top.cdmking.websm2.app.AppPaths;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code .part} 登记表（计划 8.3 / 11.5）：清单写在程序目录 {@code data/pending-parts.json}，
 * 只登记路径用于崩溃清理；损坏时安全降级，不删除无法识别的文件。
 * <p>
 * 清单格式固定为 {@code {"version":1,"updatedAt":"...","parts":["<绝对路径>",...]}}。
 * 因为 Spring Boot 4 的默认 JSON 实现是 Jackson 3，本类不引入任何 JSON 库，只做与自身写出格式
 * 严格对应的极简读写：能解析就解析，解析不了就按空清单处理（不删除任何文件）。
 * <p>
 * 安全策略：
 * <ul>
 *   <li>删除前严格校验文件名是 {@code .<UUID>.part}（本程序命名），且必须是普通文件、非符号链接；</li>
 *   <li>清单损坏/无法解析时只按空清单处理，不删除任何文件；</li>
 *   <li>清单原子写入（先写同目录临时文件，再 {@code ATOMIC_MOVE} 覆盖）；</li>
 *   <li>清理失败的文件保留在清单里，下次启动再试。</li>
 * </ul>
 */
@Service
public class PendingFileRegistry {

    private static final Logger log = LoggerFactory.getLogger(PendingFileRegistry.class);
    private static final Pattern PART_NAME = Pattern.compile(
            "^\\.([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\\.part$");
    private static final Pattern STRING_LITERAL = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"");
    private static final int MANIFEST_VERSION = 1;

    private final Path manifestOverride;
    private final Object lock = new Object();
    private final List<Path> entries = new ArrayList<>();
    private volatile boolean loaded;

    /** Spring 构造：清单路径取自 {@link AppPaths#pendingPartsFile()}（延迟解析，避免过早初始化程序目录）。 */
    public PendingFileRegistry() {
        this(null);
    }

    /** 测试/嵌入构造：显式清单路径，绝不写程序目录。 */
    PendingFileRegistry(Path manifestOverride) {
        this.manifestOverride = manifestOverride;
    }

    /** 登记一个 {@code .part} 路径；写清单失败只记录警告，不影响进行中的任务。 */
    public void register(Path part) {
        if (part == null) {
            return;
        }
        Path normalized = part.toAbsolutePath().normalize();
        synchronized (lock) {
            ensureLoaded();
            if (entries.contains(normalized)) {
                return;
            }
            entries.add(normalized);
            persistQuietly("登记临时文件失败（继续执行任务，崩溃清理可能遗漏）");
        }
    }

    /** 清除一个已转正或已删除的 {@code .part} 路径。 */
    public void clear(Path part) {
        if (part == null) {
            return;
        }
        Path normalized = part.toAbsolutePath().normalize();
        synchronized (lock) {
            ensureLoaded();
            if (!entries.remove(normalized)) {
                return;
            }
            persistQuietly("更新临时文件清单失败");
        }
    }

    /** 启动时清理残留 {@code .part}（以磁盘清单为准）。 */
    public void cleanupOnStartup() {
        List<Path> all;
        synchronized (lock) {
            all = readManifest();
            entries.clear();
            entries.addAll(all);
            loaded = true;
        }
        cleanup("启动清理", all);
    }

    /** 正常退出时清理（内存登记 + 磁盘清单的并集）。 */
    public void cleanupAll() {
        Set<Path> all = new LinkedHashSet<>();
        synchronized (lock) {
            ensureLoaded();
            all.addAll(entries);
            all.addAll(readManifest());
        }
        cleanup("退出清理", new ArrayList<>(all));
    }

    /** 当前登记的路径（读快照，调用方不应修改）。 */
    public List<Path> pending() {
        synchronized (lock) {
            ensureLoaded();
            return List.copyOf(entries);
        }
    }

    // ---------------------------------------------------------------- 内部

    private void cleanup(String reason, List<Path> candidates) {
        List<Path> remaining = new ArrayList<>();
        for (Path candidate : candidates) {
            if (!isRecognizablePart(candidate)) {
                log.warn("{}：清单中有无法识别的路径，已跳过（不删除）", reason);
                continue;
            }
            try {
                boolean deleted = Files.deleteIfExists(candidate);
                if (!deleted && Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
                    remaining.add(candidate);
                }
            } catch (IOException | SecurityException e) {
                log.warn("{}：临时文件删除失败（{}），保留到下次启动", reason, e.getClass().getSimpleName());
                remaining.add(candidate);
            }
        }
        synchronized (lock) {
            entries.clear();
            entries.addAll(remaining);
            try {
                persist();
            } catch (IOException e) {
                log.warn("{}：更新临时文件清单失败（{}）", reason, e.getClass().getSimpleName());
            }
        }
        if (!candidates.isEmpty()) {
            log.info("{}：候选 {} 个临时文件，剩余 {} 个", reason, candidates.size(), remaining.size());
        }
    }

    /** 只认本程序的 {@code .<UUID>.part} 命名，且必须是普通文件（不跟随符号链接）。 */
    static boolean isRecognizablePart(Path path) {
        if (path == null || path.getFileName() == null) {
            return false;
        }
        if (!PART_NAME.matcher(path.getFileName().toString()).matches()) {
            return false;
        }
        try {
            return Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void ensureLoaded() {
        if (loaded) {
            return;
        }
        entries.clear();
        entries.addAll(readManifest());
        loaded = true;
    }

    /** 读取磁盘清单；文件不存在返回空；损坏时记录警告并降级为空（不删除任何文件）。 */
    private List<Path> readManifest() {
        Path manifest = manifestPath();
        List<Path> result = new ArrayList<>();
        if (!Files.isRegularFile(manifest)) {
            return result;
        }
        String text;
        try {
            text = Files.readString(manifest, StandardCharsets.UTF_8);
        } catch (IOException | RuntimeException e) {
            log.warn("临时文件清单无法读取（{}），已按空清单处理（不删除任何文件）",
                    e.getClass().getSimpleName());
            return result;
        }
        try {
            for (String raw : parseParts(text)) {
                if (raw.isBlank()) {
                    log.warn("临时文件清单中有空路径条目，已跳过");
                    continue;
                }
                try {
                    result.add(Paths.get(raw).toAbsolutePath().normalize());
                } catch (RuntimeException e) {
                    log.warn("临时文件清单中有无法解析的路径，已跳过");
                }
            }
        } catch (IllegalArgumentException e) {
            log.warn("临时文件清单格式异常，已按空清单处理（不删除任何文件）");
            result.clear();
        }
        return result;
    }

    private void persistQuietly(String message) {
        try {
            persist();
        } catch (IOException e) {
            log.warn("{}（{}）", message, e.getClass().getSimpleName());
        }
    }

    /** 原子写入清单：同目录临时文件 + REPLACE_EXISTING|ATOMIC_MOVE。 */
    private void persist() throws IOException {
        Path manifest = manifestPath();
        Path parent = manifest.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        byte[] content = serializeManifest(entries).getBytes(StandardCharsets.UTF_8);
        Path temp = (parent == null ? Paths.get(".") : parent)
                .resolve(manifest.getFileName() + ".tmp-" + UUID.randomUUID());
        Files.write(temp, content, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        try {
            Files.move(temp, manifest, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temp, manifest, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    // ---------------------------------------------------------------- 极简 JSON

    /** 只写本程序自己能读回的固定结构。 */
    static String serializeManifest(List<Path> parts) {
        StringBuilder sb = new StringBuilder(64 + parts.size() * 64);
        sb.append("{\"version\":").append(MANIFEST_VERSION)
                .append(",\"updatedAt\":\"").append(Instant.now().toString()).append('"')
                .append(",\"parts\":[");
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(quote(parts.get(i).toString()));
        }
        sb.append("]}");
        return sb.toString();
    }

    /** 解析本程序写出的清单；结构不符（缺 parts、括号不配对、夹带非法字符）时抛 IllegalArgumentException。 */
    static List<String> parseParts(String text) {
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException("空清单");
        }
        int key = text.indexOf("\"parts\"");
        if (key < 0) {
            throw new IllegalArgumentException("缺少 parts 字段");
        }
        int open = text.indexOf('[', key);
        int close = text.lastIndexOf(']');
        if (open < 0 || close <= open) {
            throw new IllegalArgumentException("parts 数组不完整");
        }
        String body = text.substring(open + 1, close);
        List<String> values = new ArrayList<>();
        Matcher matcher = STRING_LITERAL.matcher(body);
        int consumed = 0;
        while (matcher.find()) {
            if (!onlySeparators(body.substring(consumed, matcher.start()))) {
                throw new IllegalArgumentException("数组元素之间有多余内容");
            }
            values.add(unescape(matcher.group(1)));
            consumed = matcher.end();
        }
        if (!onlySeparators(body.substring(consumed))) {
            throw new IllegalArgumentException("数组尾部有多余内容");
        }
        return values;
    }

    private static boolean onlySeparators(String between) {
        for (int i = 0; i < between.length(); i++) {
            char c = between.charAt(i);
            if (c != ',' && !Character.isWhitespace(c)) {
                return false;
            }
        }
        return true;
    }

    private static String quote(String value) {
        StringBuilder sb = new StringBuilder(value.length() + 2);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.append('"').toString();
    }

    private static String unescape(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            if (i + 1 >= value.length()) {
                throw new IllegalArgumentException("转义不完整");
            }
            char next = value.charAt(++i);
            switch (next) {
                case '"' -> sb.append('"');
                case '\\' -> sb.append('\\');
                case '/' -> sb.append('/');
                case 'b' -> sb.append('\b');
                case 'f' -> sb.append('\f');
                case 'n' -> sb.append('\n');
                case 'r' -> sb.append('\r');
                case 't' -> sb.append('\t');
                case 'u' -> {
                    if (i + 4 >= value.length()) {
                        throw new IllegalArgumentException("\\u 转义不完整");
                    }
                    String hex = value.substring(i + 1, i + 5);
                    try {
                        sb.append((char) Integer.parseInt(hex, 16));
                    } catch (NumberFormatException e) {
                        throw new IllegalArgumentException("\\u 转义非法");
                    }
                    i += 4;
                }
                default -> throw new IllegalArgumentException("未知转义");
            }
        }
        return sb.toString();
    }

    private Path manifestPath() {
        return manifestOverride != null ? manifestOverride.toAbsolutePath().normalize()
                : AppPaths.get().pendingPartsFile();
    }
}
