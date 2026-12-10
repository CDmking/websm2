package top.cdmking.websm2.windows;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.win32.W32APIOptions;

/**
 * 最小 JNA {@code MessageBox}（计划 6.6 冒烟）：启动失败/第二实例等无控制台场景的可见提示。
 * <p>
 * 任何异常都必须吞掉：提示框不能成为启动失败的原因。
 */
public final class MessageBox {

    private static final int MB_OK = 0x00000000;
    private static final int MB_ICONERROR = 0x00000010;
    private static final int MB_ICONINFORMATION = 0x00000040;
    private static final int MB_SETFOREGROUND = 0x00010000;

    private static volatile boolean unavailable;

    private MessageBox() {
    }

    interface User32Box extends Library {
        int MessageBoxW(Pointer hWnd, String text, String caption, int type);
    }

    static final class Holder {
        static final User32Box INSTANCE;

        static {
            User32Box loaded = null;
            try {
                // 必须用 UNICODE_OPTIONS：String → wchar_t*，否则中文会变成乱码（MessageBoxW 收到 ANSI 字节）
                loaded = Native.load("user32", User32Box.class, W32APIOptions.UNICODE_OPTIONS);
            } catch (Throwable t) {
                unavailable = true;
            }
            INSTANCE = loaded;
        }
    }

    public static void info(String title, String text) {
        show(title, text, MB_ICONINFORMATION);
    }

    public static void error(String title, String text) {
        show(title, text, MB_ICONERROR);
    }

    public static boolean available() {
        return !unavailable && Holder.INSTANCE != null;
    }

    private static void show(String title, String text, int icon) {
        if (!isWindows()) {
            System.err.println("[" + title + "] " + text);
            return;
        }
        try {
            User32Box api = Holder.INSTANCE;
            if (api == null) {
                System.err.println("[" + title + "] " + text);
                return;
            }
            api.MessageBoxW(Pointer.NULL, text, title, MB_OK | icon | MB_SETFOREGROUND);
        } catch (Throwable t) {
            System.err.println("[" + title + "] " + text);
        }
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
    }
}
