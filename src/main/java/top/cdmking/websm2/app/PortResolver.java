package top.cdmking.websm2.app;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;

/**
 * 端口解析：默认 10030；被占用时按 {@code app.port-fallback} 决定「改用临时端口」或「提示后退出」。
 */
public final class PortResolver {

    private PortResolver() {
    }

    public static boolean isLoopbackAvailable(int port) {
        try (ServerSocket socket = new ServerSocket()) {
            socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), port));
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * @return 建议的 {@code server.port}；{@code 0} 表示由系统分配临时端口，{@code -1} 表示应提示后退出
     */
    public static int resolve(int preferredPort, boolean fallbackToRandom) {
        if (preferredPort > 0 && isLoopbackAvailable(preferredPort)) {
            return preferredPort;
        }
        if (fallbackToRandom) {
            return 0;
        }
        return -1;
    }
}
