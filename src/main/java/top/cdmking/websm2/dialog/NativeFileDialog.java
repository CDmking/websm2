package top.cdmking.websm2.dialog;

import com.sun.jna.platform.win32.WinDef.HWND;

/**
 * 原生文件选择窗口的最小抽象：生产环境由 {@link ExplorerDialogService}（COM 主路径）与
 * {@link LegacyOpenDialogService}（Comdlg32 兜底）实现；单元测试使用 fake 实现，
 * 从而无需真实桌面即可验证状态机。
 * <p>
 * 实现必须只在专用 STA 线程上被调用：{@code Show} 是模态阻塞调用，会跑自己的消息循环。
 * 取消通过外部线程 {@code EnumThreadWindows + PostMessage(WM_CLOSE)} 尽力完成，
 * 不允许在非 STA 线程直接调用 COM vtable 的 {@code Close}。
 */
public interface NativeFileDialog {

    /**
     * 弹出窗口并阻塞到用户选择/取消（或调用失败）。
     *
     * @param request 已由服务端构造的请求（标题/过滤器/建议文件名均已归一化）
     * @param owner   对话框 owner，由 STA 线程取得的 {@code GetForegroundWindow()}
     */
    NativeDialogResult show(DialogRequest request, HWND owner);
}
