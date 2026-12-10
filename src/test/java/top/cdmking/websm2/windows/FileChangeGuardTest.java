package top.cdmking.websm2.windows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.error.AppException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** 输入变更检测与磁盘空间预检（计划 8.3）。 */
class FileChangeGuardTest {

    @TempDir
    Path tempDir;

    @Test
    void 未变化时通过检测() throws IOException {
        Path file = tempDir.resolve("a.txt");
        Files.writeString(file, "内容", StandardCharsets.UTF_8);
        FileChangeGuard.Snapshot snapshot = FileChangeGuard.capture(file);

        assertDoesNotThrow(() -> FileChangeGuard.requireUnchanged(file, snapshot));
        assertEquals(Files.size(file), snapshot.size());
    }

    @Test
    void 大小变化抛出422file_changed() throws IOException {
        Path file = tempDir.resolve("a.txt");
        Files.writeString(file, "内容", StandardCharsets.UTF_8);
        FileChangeGuard.Snapshot snapshot = FileChangeGuard.capture(file);

        Files.writeString(file, "内容更多字节", StandardCharsets.UTF_8);

        AppException error = assertThrows(AppException.class,
                () -> FileChangeGuard.requireUnchanged(file, snapshot));
        assertEquals(422, error.status());
        assertEquals("file_changed", error.code());
    }

    @Test
    void 修改时间变化抛出422file_changed() throws IOException {
        Path file = tempDir.resolve("a.txt");
        Files.writeString(file, "x", StandardCharsets.UTF_8);
        FileChangeGuard.Snapshot snapshot = FileChangeGuard.capture(file);

        Files.setLastModifiedTime(file, FileTime.fromMillis(snapshot.modifiedMillis() + 5000));

        AppException error = assertThrows(AppException.class,
                () -> FileChangeGuard.requireUnchanged(file, snapshot));
        assertEquals("file_changed", error.code());
    }

    @Test
    void 文件被删除也视为变化() throws IOException {
        Path file = tempDir.resolve("a.txt");
        Files.writeString(file, "x", StandardCharsets.UTF_8);
        FileChangeGuard.Snapshot snapshot = FileChangeGuard.capture(file);
        Files.delete(file);

        AppException error = assertThrows(AppException.class,
                () -> FileChangeGuard.requireUnchanged(file, snapshot));
        assertEquals("file_changed", error.code());
    }

    @Test
    void 空间充足时通过预检() {
        assertDoesNotThrow(() -> FileChangeGuard.requireFreeSpace(tempDir, 1024));
        assertDoesNotThrow(() -> FileChangeGuard.requireFreeSpace(tempDir, 0));
    }

    @Test
    void 空间不足抛出507disk_full() {
        AppException error = assertThrows(AppException.class,
                () -> FileChangeGuard.requireFreeSpace(tempDir, Long.MAX_VALUE / 2));
        assertEquals(507, error.status());
        assertEquals("disk_full", error.code());
    }
}
