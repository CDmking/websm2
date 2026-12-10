package top.cdmking.websm2;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import top.cdmking.websm2.app.AppBootstrap;

/**
 * 入口：委托 {@link AppBootstrap} 完成程序目录/配置、Provider、单实例、端口与启动失败提示。
 */
@SpringBootApplication
public class Websm2Application {

    public static void main(String[] args) {
        AppBootstrap.start(args);
    }
}
