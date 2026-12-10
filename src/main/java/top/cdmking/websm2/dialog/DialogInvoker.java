package top.cdmking.websm2.dialog;

import java.util.function.Consumer;

/**
 * 对话框执行器抽象：{@link DialogManager} 只依赖本接口，从而在无桌面/CI 环境下用 fake
 * 实现验证状态机；生产实现 {@link ComWorker} 在专用 STA 线程上执行 JNA 原生调用。
 * <p>
 * {@code submit} 必须立即返回，原生窗口在后台线程中弹出；完成时调用 {@code completion}。
 */
public interface DialogInvoker {

    /**
     * 提交一次原生弹窗请求。
     *
     * @param request    已归一化的服务端请求
     * @param completion 完成回调（可能在后台线程触发，必须线程安全）
     * @return 取消/状态句柄
     */
    Handle submit(DialogRequest request, Consumer<NativeDialogResult> completion);

    /** 一次后台弹窗的句柄。 */
    interface Handle {

        /** 后台任务是否已经结束（含失败/取消）。 */
        boolean isDone();

        /**
         * 请求关闭原生窗口并等待退出。
         *
         * @param waitMillis 最多等待毫秒数；{@code 0} 表示只投递关闭请求、立即返回
         * @return {@code true} 表示已在等待时间内结束；{@code false} 表示仍未退出（可能是 orphan）
         */
        boolean requestClose(long waitMillis);
    }
}
