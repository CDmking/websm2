package top.cdmking.websm2.windows;

import org.springframework.stereotype.Component;
import top.cdmking.websm2.error.AppException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Objects;

/**
 * 资源管理器定位（计划 9.5）。
 * <p>
 * 只接受服务端生成的输出路径：HTTP 层（W3）必须把 {@code jobId} 映射为任务输出路径后调用本类，
 * 绝不把前端字符串直接传进来。命令只用 {@code explorer.exe} 加固定参数，不经过 shell，
 * 也不使用 {@code rundll32}。
 */
@Component
public final class ExplorerService {

    public ExplorerService() {
    }

    /**
     * 在资源管理器中选中指定文件。
     * <p>
     * 使用两个参数：{@code explorer.exe} 与 {@code "/select,<path>"}（{@code /select,} 与路径
     * 拼成一个参数），这样含空格、逗号、中文或 UNC 的路径不会被拆成多个参数。
     *
     * @param output 服务端生成的任务输出路径
     */
    public void reveal(Path output) throws IOException {
        requireWindows();
        Path target = requireExistingFile(output);
        launch("explorer.exe", "/select," + target);
    }

    /** 打开指定目录。 */
    public void openDirectory(Path dir) throws IOException {
        requireWindows();
        Path target = requireExistingDirectory(dir);
        launch("explorer.exe", target.toString());
    }

    // ---- 内部实现 ----

    private static Path requireExistingFile(Path output) {
        Objects.requireNonNull(output, "output");
        Path target = output.toAbsolutePath().normalize();
        if (!Files.exists(target)) {
            throw AppException.builder(404, "reveal_target_missing", "找不到要定位的文件",
                            "文件可能已被移动或删除。")
                    .reason("任务输出不存在")
                    .next("打开所在目录")
                    .next("重新选择输出")
                    .build();
        }
        if (!Files.isRegularFile(target)) {
            throw AppException.badRequest("reveal_target_invalid", "要定位的不是文件",
                    "任务输出已变化，无法在资源管理器中定位它。");
        }
        return target;
    }

    private static Path requireExistingDirectory(Path dir) {
        Objects.requireNonNull(dir, "dir");
        Path target = dir.toAbsolutePath().normalize();
        if (!Files.isDirectory(target)) {
            throw AppException.builder(404, "directory_missing", "找不到要打开的目录",
                            "目录可能已被移动或删除。")
                    .reason("目录不存在")
                    .next("重新选择输出")
                    .build();
        }
        return target;
    }

    private static void launch(String... command) throws IOException {
        ProcessBuilder builder = new ProcessBuilder(command);
        // explorer.exe 常驻不退出；丢弃输出并立即返回，不等待进程结束。
        builder.redirectErrorStream(true);
        builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        builder.redirectError(ProcessBuilder.Redirect.DISCARD);
        builder.start();
    }

    private static void requireWindows() {
        if (!isWindows()) {
            throw AppException.builder(500, "not_windows", "无法打开资源管理器",
                            "当前系统不是 Windows，无法使用资源管理器定位文件。")
                    .reason("资源管理器定位仅在 Windows 可用")
                    .next("手动打开文件所在目录")
                    .build();
        }
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }
}
