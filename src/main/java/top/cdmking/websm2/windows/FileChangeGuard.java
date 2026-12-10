package top.cdmking.websm2.windows;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import top.cdmking.websm2.error.AppException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Objects;

/**
 * 输入变更检测与空间预检（计划 8.1 / 8.3 / 13.3）：加密前后、解密两遍之间比较 size/mtime/fileKey。
 * <p>
 * 只做判断，不修改任何文件；错误码固定为 {@code file_changed}（422）与 {@code disk_full}（507）。
 */
public final class FileChangeGuard {

    private static final Logger log = LoggerFactory.getLogger(FileChangeGuard.class);

    /** 剩余空间在“需要量”之外再留的比例（10%）。 */
    private static final int FREE_SPACE_MARGIN_PERCENT = 10;

    private FileChangeGuard() {
    }

    /** 输入快照：大小、修改时间、文件标识（可用 {@code BasicFileAttributes.fileKey()} 字符串）。 */
    public record Snapshot(long size, long modifiedMillis, String fileKey) {
    }

    public static Snapshot capture(Path file) throws IOException {
        Objects.requireNonNull(file, "file");
        BasicFileAttributes attributes = Files.readAttributes(file, BasicFileAttributes.class);
        return new Snapshot(attributes.size(), attributes.lastModifiedTime().toMillis(),
                fileKeyOf(attributes));
    }

    /** 与快照不一致时抛 422 {@code file_changed}；文件消失也算变化。 */
    public static void requireUnchanged(Path file, Snapshot before) {
        if (before == null) {
            throw unchanged();
        }
        Snapshot now;
        try {
            now = capture(file);
        } catch (IOException | RuntimeException e) {
            throw unchanged();
        }
        if (now.size() != before.size()
                || now.modifiedMillis() != before.modifiedMillis()
                || !Objects.equals(now.fileKey(), before.fileKey())) {
            throw unchanged();
        }
    }

    /**
     * 剩余空间不足时抛 507 {@code disk_full}；在需要量之外再留 10% 余量。
     * <p>
     * 无法读取文件系统信息时放行并记录警告：真正的写满会在写入阶段失败，任务仍会清理 {@code .part}。
     */
    public static void requireFreeSpace(Path dir, long requiredBytes) {
        if (dir == null) {
            return;
        }
        long required = Math.max(0, requiredBytes);
        long margin = required / FREE_SPACE_MARGIN_PERCENT;
        long need = required + margin;
        long usable;
        try {
            usable = Files.getFileStore(dir).getUsableSpace();
        } catch (IOException | RuntimeException e) {
            log.warn("无法读取目标磁盘剩余空间（{}），跳过空间预检", e.getClass().getSimpleName());
            return;
        }
        if (usable < need) {
            throw AppException.builder(507, "disk_full", "磁盘空间不足",
                            "目标位置的剩余空间不足以完成这次写入，没有产生最终文件。")
                    .reason("剩余空间低于所需大小（另留 10% 余量）")
                    .detail("need=" + need + " usable=" + usable)
                    .next("清理目标磁盘空间")
                    .next("使用「另存为」换到空间更大的磁盘")
                    .retryable(true)
                    .data("requiredBytes", need)
                    .data("usableBytes", usable)
                    .build();
        }
    }

    /** 与快照不一致时抛 422 {@code file_changed}（调用方也可直接用该异常构造）。 */
    static AppException unchanged() {
        return AppException.builder(422, "file_changed", "文件已变化",
                        "处理过程中源文件被修改，任务已中止，没有产生输出。")
                .reason("输入文件的 size/mtime/文件标识发生变化")
                .detail("size/mtime/fileKey 不一致")
                .next("重新选择文件")
                .build();
    }

    private static String fileKeyOf(BasicFileAttributes attributes) {
        Object key = attributes.fileKey();
        return key == null ? null : key.toString();
    }
}
