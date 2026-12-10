package top.cdmking.websm2.job;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@code .part} 清单：登记/清除、原子写、损坏降级、只清理可识别文件。 */
class PendingFileRegistryTest {

    @TempDir
    Path tempDir;

    private Path manifest() {
        return tempDir.resolve("data/pending-parts.json");
    }

    private Path createPart() throws IOException {
        Files.createDirectories(tempDir);
        return Files.writeString(tempDir.resolve("." + UUID.randomUUID() + ".part"), "partial",
                StandardCharsets.UTF_8);
    }

    /** 直接按本程序格式写清单（父目录先建好）。 */
    private void writeManifest(Path... parts) throws IOException {
        Files.createDirectories(manifest().getParent());
        StringBuilder sb = new StringBuilder("{\"version\":1,\"parts\":[");
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(parts[i].toString().replace("\\", "\\\\")).append('"');
        }
        Files.writeString(manifest(), sb.append("]}").toString(), StandardCharsets.UTF_8);
    }

    private PendingFileRegistry newRegistry() {
        return new PendingFileRegistry(manifest());
    }

    @Test
    void 登记与清除会原子写清单() throws IOException {
        PendingFileRegistry registry = newRegistry();
        Path part = createPart();

        registry.register(part);
        assertEquals(List.of(part.toAbsolutePath().normalize()), registry.pending());
        String json = Files.readString(manifest(), StandardCharsets.UTF_8);
        assertTrue(json.contains("\"version\":1"));
        assertTrue(json.contains(part.getFileName().toString()), "清单里应包含 .part 路径");

        registry.clear(part);
        assertTrue(registry.pending().isEmpty());
        assertTrue(Files.readString(manifest(), StandardCharsets.UTF_8).contains("\"parts\":[]"));
    }

    @Test
    void 启动清理只删除清单里可识别的part() throws IOException {
        Path valid = createPart();
        Path unrelated = Files.writeString(tempDir.resolve("notes.txt"), "keep", StandardCharsets.UTF_8);
        Path notPart = Files.writeString(tempDir.resolve("普通.part"), "keep", StandardCharsets.UTF_8);
        writeManifest(valid, unrelated, notPart);

        PendingFileRegistry registry = newRegistry();
        registry.cleanupOnStartup();

        assertFalse(Files.exists(valid), "本程序的 .<UUID>.part 应被清理");
        assertTrue(Files.exists(unrelated), "无法识别的文件不能被删除");
        assertTrue(Files.exists(notPart), "不符合命名的 .part 不能被删除");
        assertTrue(registry.pending().isEmpty());
    }

    @Test
    void 损坏清单安全降级且不删除任何文件() throws IOException {
        Path part = createPart();
        Files.createDirectories(manifest().getParent());
        Files.writeString(manifest(), "{这不是 JSON", StandardCharsets.UTF_8);

        PendingFileRegistry registry = newRegistry();
        registry.cleanupOnStartup();

        assertTrue(Files.exists(part), "清单损坏时不得删除任何文件");
        assertTrue(registry.pending().isEmpty());
        assertEquals("[]", registry.pending().toString());
    }

    @Test
    void 清单缺少parts字段也降级为空() throws IOException {
        Path part = createPart();
        Files.createDirectories(manifest().getParent());
        Files.writeString(manifest(), "{\"version\":2}", StandardCharsets.UTF_8);

        PendingFileRegistry registry = newRegistry();
        registry.cleanupAll();

        assertTrue(Files.exists(part), "结构不符时不得删除任何文件");
        assertTrue(registry.pending().isEmpty());
    }

    @Test
    void 目录形态的同名part不会被删除() throws IOException {
        Path dirPart = tempDir.resolve("." + UUID.randomUUID() + ".part");
        Files.createDirectory(dirPart);
        writeManifest(dirPart);

        assertFalse(PendingFileRegistry.isRecognizablePart(dirPart));
        PendingFileRegistry registry = newRegistry();
        registry.cleanupOnStartup();
        assertTrue(Files.isDirectory(dirPart));
    }

    @Test
    void 退出清理删除内存登记的文件() throws IOException {
        PendingFileRegistry registry = newRegistry();
        Path part = createPart();
        registry.register(part);

        registry.cleanupAll();

        assertFalse(Files.exists(part));
        assertTrue(registry.pending().isEmpty());
    }

    @Test
    void 清单路径中的反斜杠与引号能往返() {
        Path tricky = Paths.get("C:\\Users\\测试 用户\\a b.part");
        String json = PendingFileRegistry.serializeManifest(List.of(tricky));
        List<String> parsed = PendingFileRegistry.parseParts(json);
        assertEquals(List.of(tricky.toString()), parsed);
    }

    @Test
    void 非法清单结构抛出可降级的解析错误() {
        assertTrue(throwsIllegal("{\"parts\":[1,2]}"));
        assertTrue(throwsIllegal("{\"parts\":[\"a\"extra]}"));
        assertTrue(throwsIllegal("{\"other\":[]}"));
    }

    private static boolean throwsIllegal(String text) {
        try {
            PendingFileRegistry.parseParts(text);
            return false;
        } catch (IllegalArgumentException expected) {
            return true;
        }
    }
}
