package top.cdmking.websm2.app;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 启动编排的可测试部分（计划 14.3 / 14.4）：
 * app-image 没有控制台，启动参数与临时目录是「打包后能否启动」的关键。
 */
class AppBootstrapTest {

    @TempDir
    Path tempDir;

    @Test
    void 识别冒烟启动参数() {
        String home = System.getProperty("websm2.home");
        String headless = System.getProperty("websm2.headless");
        try {
            System.clearProperty("websm2.home");
            System.clearProperty("websm2.headless");

            AppBootstrap.applyLauncherArgs(new String[] {
                    "--websm2.headless=true",
                    "--websm2.home=C:\\temp\\websm2",
                    "--server.port=0"
            });

            assertEquals("true", System.getProperty("websm2.headless"));
            assertEquals("C:\\temp\\websm2", System.getProperty("websm2.home"));
            assertNull(System.getProperty("server.port"), "非启动参数不能写进系统属性");
        } finally {
            restore("websm2.home", home);
            restore("websm2.headless", headless);
        }
    }

    @Test
    void 忽略无等号或空值的参数() {
        String home = System.getProperty("websm2.home");
        try {
            System.clearProperty("websm2.home");

            AppBootstrap.applyLauncherArgs(new String[] { "--websm2.home", "--websm2.home=", "--other=1", null });

            assertNull(System.getProperty("websm2.home"));
        } finally {
            restore("websm2.home", home);
        }
    }

    /**
     * Tomcat 会在 {@code java.io.tmpdir} 下建 {@code tomcat.<port>.<uuid>} 与
     * {@code tomcat-docbase.<port>.<uuid>}；临时目录必须在 Spring 启动前就存在且可写。
     * <p>
     * 这里故意不改 {@code java.io.tmpdir}：JDK 的 {@code TempFileHelper} 在启动阶段就缓存了它，
     * 改属性既不影响被测行为，又会污染 JUnit 自己的临时目录。
     */
    @Test
    void 临时目录会被创建且可写() throws IOException {
        Path tmp = tempDir.resolve("data").resolve("tmp");

        AppBootstrap.pinTempDir(tmp);

        assertTrue(Files.isDirectory(tmp), "临时目录必须被创建");
        Path probe = tmp.resolve("probe.txt");
        Files.writeString(probe, "ok");
        assertTrue(Files.exists(probe), "临时目录必须可写");
        Files.delete(probe);
    }

    /** 启动参数缺失或未展开时只告警，不能中断启动（否则连日志都写不出来）。 */
    @Test
    void 临时目录与启动参数不一致时不中断启动() throws IOException {
        Path tmp = tempDir.resolve("other-home").resolve("data").resolve("tmp");

        AppBootstrap.pinTempDir(tmp);

        assertTrue(Files.isDirectory(tmp));
    }

    private static void restore(String key, String value) {
        if (value == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, value);
        }
    }
}
