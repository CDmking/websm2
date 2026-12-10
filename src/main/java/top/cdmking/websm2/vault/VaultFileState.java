package top.cdmking.websm2.vault;

/** 密钥库文件状态（计划 7.5），与会话状态正交。 */
public enum VaultFileState {
    /** 主文件不存在且 .bak 不存在：只允许首次初始化。 */
    MISSING,
    /** 主文件结构可解析且 structureHash 匹配：允许解锁。 */
    OK,
    /** 主文件结构损坏，或主文件缺失且 .bak 不可读：只允许恢复。 */
    CORRUPT,
    /** 主文件缺失、.bak 可读：只允许从备份恢复。 */
    BACKUP_ONLY,
    /** version 高于当前支持：拒绝加载。 */
    NEWER_VERSION,
    /** 权限/占用/磁盘错误。 */
    IO_ERROR
}
