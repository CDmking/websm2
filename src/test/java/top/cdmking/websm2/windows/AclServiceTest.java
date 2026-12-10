package top.cdmking.websm2.windows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryType;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 仅当前用户 ACL：不支持时返回 false，任何情况都不抛异常。 */
class AclServiceTest {

    @TempDir
    Path tempDir;

    @Test
    void 收紧临时文件权限不抛异常() throws IOException {
        Path file = Files.writeString(tempDir.resolve("secret.part"), "数据", StandardCharsets.UTF_8);

        boolean restricted = assertDoesNotThrow(() -> AclService.restrictToCurrentUser(file));
        if (restricted) {
            AclFileAttributeView view = Files.getFileAttributeView(file, AclFileAttributeView.class);
            assertNotNull(view, "报告成功时应当能读到 ACL");
            assertFalse(view.getAcl().isEmpty(), "收紧后 ACL 不应为空");
            for (AclEntry entry : view.getAcl()) {
                if (entry.type() == AclEntryType.ALLOW) {
                    assertNotNull(entry.principal());
                }
            }
        }
    }

    @Test
    void 目录也能尝试收紧() throws IOException {
        Path dir = Files.createDirectory(tempDir.resolve("新建目录"));
        assertDoesNotThrow(() -> AclService.restrictToCurrentUser(dir));
        assertTrue(Files.isDirectory(dir));
    }

    @Test
    void 不存在的路径返回false() {
        assertFalse(AclService.restrictToCurrentUser(tempDir.resolve("不存在")));
        assertFalse(AclService.restrictToCurrentUser(null));
    }

    @Test
    void 支持性检查返回布尔值不抛异常() throws IOException {
        Path file = Files.writeString(tempDir.resolve("plain.txt"), "x", StandardCharsets.UTF_8);
        assertDoesNotThrow(() -> AclService.supportsAcl(file));
    }
}
