package top.cdmking.websm2.job;

/** 任务状态。 */
public enum JobState {
    QUEUED,
    RUNNING,
    SUCCEEDED,
    FAILED,
    CANCELED,
    EXPIRED
}
