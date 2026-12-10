package top.cdmking.websm2.vault;

/** 密钥库状态快照（计划 10.4；JSON 字段与前端契约一致）。 */
public record VaultStatus(VaultFileState fileState, VaultSessionState sessionState,
                          int recordCount, long autoLockSeconds, long autoLockRemainingSeconds,
                          String keyringLabel, boolean backupAvailable, boolean backupVisible,
                          Long currentGeneration) {
}
