package top.cdmking.websm2.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 测试用程序目录：把 {@code websm2.home} 指到临时目录，避免测试把 data/logs/config 写进源码树。
 * <p>
 * 必须在 Spring 上下文创建之前调用（测试类的 static 初始化块）。
 */
public final class TestHome {

    private static Path home;

    private TestHome() {
    }

    public static synchronized Path ensure() {
        if (home == null) {
            try {
                home = Files.createTempDirectory("websm2-test-home-");
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            System.setProperty("websm2.home", home.toString());
            System.setProperty("logging.file.name", home.resolve("logs/websm2.log").toString());
        }
        return home;
    }
}
