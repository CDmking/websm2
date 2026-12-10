package top.cdmking.websm2.job;

/** 任务阶段（计划 10.8）。 */
public enum JobPhase {
    QUEUED,
    READ,
    VERIFY,
    ENCRYPT,
    DECRYPT,
    WRITE,
    MOVE,
    DONE
}
