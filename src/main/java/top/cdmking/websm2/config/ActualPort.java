package top.cdmking.websm2.config;

import org.springframework.boot.web.server.context.WebServerInitializedEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.stereotype.Component;

/**
 * 记录实际监听端口（{@code server.port=0} 时由容器分配）。
 */
@Component
public class ActualPort implements ApplicationListener<WebServerInitializedEvent> {

    private volatile int port = 0;

    @Override
    public void onApplicationEvent(WebServerInitializedEvent event) {
        this.port = event.getWebServer().getPort();
    }

    public int value() {
        return port;
    }

    public String baseUrl() {
        int current = port;
        return "http://127.0.0.1:" + (current > 0 ? current : 10030);
    }
}
