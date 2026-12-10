package top.cdmking.websm2.dialog;

/**
 * 对话框对前端的视图（计划 10.3）：只含显示元数据，不含绝对路径。
 *
 * @param directoryName 目录末级名，仅用于区分同名文件
 */
public record DialogInfo(
        String dialogId,
        DialogState state,
        DialogPurpose purpose,
        String fileName,
        long size,
        String modifiedAt,
        String directoryName,
        String error) {

    public static DialogInfo idle() {
        return new DialogInfo(null, DialogState.IDLE, null, null, 0, null, null, null);
    }
}
