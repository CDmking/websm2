package top.cdmking.websm2.job;

/**
 * 任务对外视图（计划 10.8）。不含绝对路径、不缓存明文。
 *
 * @param result 完成时的结果元数据；其他状态为 null
 * @param error  失败时的错误摘要；其他状态为 null
 */
public record JobView(
        String id,
        JobKind kind,
        JobState state,
        JobPhase phase,
        long processedBytes,
        long totalBytes,
        int percent,
        long rateBytesPerSec,
        Long etaSeconds,
        boolean cancelable,
        JobResult result,
        JobError error) {

    /** 完成结果：谁能打开、谁签的、保存在哪（只有目录末级名与文件名）。 */
    public record JobResult(
            String fileName,
            String outputDirectoryName,
            long size,
            String signedByAlias,
            String recipientAlias,
            long durationMillis,
            boolean revealable) {
    }

    /** 失败摘要。 */
    public record JobError(String code, String title, String message, String detail) {
    }
}
