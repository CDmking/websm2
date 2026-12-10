package top.cdmking.websm2.dialog;

/** 对话框状态机（计划 9.4）。 */
public enum DialogState {
    /** 没有活动对话框。 */
    IDLE,
    /** 已请求，STA worker 正在打开原生窗口。 */
    OPENING,
    /** 用户确认选择。 */
    SELECTED,
    /** 用户取消。 */
    CANCELLED,
    /** 原生调用失败。 */
    ERROR,
    /** TTL 到期或超时。 */
    EXPIRED,
    /** 选择已被任务消费。 */
    CONSUMED
}
