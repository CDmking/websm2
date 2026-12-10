package top.cdmking.websm2.job;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.error.AppException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 输出名推导与重名编号（计划 8.3）。 */
class OutputNamingTest {

    @TempDir
    Path tempDir;

    @Test
    void 加密输出名追加smc后缀() {
        assertEquals("报告.pdf.smc", OutputNaming.encryptFileName("报告.pdf"));
        assertEquals("README.smc", OutputNaming.encryptFileName("README"));
    }

    @Test
    void 解密输出名去掉smc后缀() {
        assertEquals("报告.pdf", OutputNaming.decryptFileName("报告.pdf.smc"));
        assertEquals("文件", OutputNaming.decryptFileName("文件.smc"));
    }

    @Test
    void 非smc解密输入按计划直接拒绝() {
        AppException error = assertThrows(AppException.class,
                () -> OutputNaming.decryptFileName("普通文件.txt"));
        assertEquals(422, error.status());
        assertEquals("not_container", error.code());
    }

    @Test
    void 默认输出路径与输入同目录() throws IOException {
        Path input = tempDir.resolve("报告.pdf");
        Files.writeString(input, "x", StandardCharsets.UTF_8);

        Path encrypted = OutputNaming.defaultEncryptTarget(input);
        Path decrypted = OutputNaming.defaultDecryptTarget(tempDir.resolve("报告.pdf.smc"));

        assertEquals(tempDir.resolve("报告.pdf.smc"), encrypted);
        assertEquals(tempDir.resolve("报告.pdf"), decrypted);
    }

    @Test
    void 重名在目标扩展名前插入编号() throws IOException {
        Files.writeString(tempDir.resolve("报告.pdf.smc"), "old", StandardCharsets.UTF_8);
        Path first = OutputNaming.unique(tempDir.resolve("报告.pdf.smc"));
        assertEquals("报告 (1).pdf.smc", first.getFileName().toString());

        Files.writeString(first, "old1", StandardCharsets.UTF_8);
        Path second = OutputNaming.unique(tempDir.resolve("报告.pdf.smc"));
        assertEquals("报告 (2).pdf.smc", second.getFileName().toString());
    }

    @Test
    void 解密重名编号同样插在扩展名前() throws IOException {
        Files.writeString(tempDir.resolve("报告.pdf"), "old", StandardCharsets.UTF_8);
        assertEquals("报告 (1).pdf",
                OutputNaming.unique(tempDir.resolve("报告.pdf")).getFileName().toString());
    }

    @Test
    void 没有扩展名与隐藏文件名也能编号() {
        assertEquals("README (1)", OutputNaming.numberedName("README", 1));
        assertEquals(".bashrc (1)", OutputNaming.numberedName(".bashrc", 1));
        assertEquals("a.b (3).c", OutputNaming.numberedName("a.b.c", 3));
    }

    @Test
    void 不存在的期望路径原样返回() {
        Path desired = tempDir.resolve("新文件.txt");
        assertEquals(desired.toAbsolutePath().normalize(), OutputNaming.unique(desired));
        assertTrue(!Files.exists(desired), "unique 只判断名字，不创建文件");
    }
}
