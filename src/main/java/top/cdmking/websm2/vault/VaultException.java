package top.cdmking.websm2.vault;

import top.cdmking.websm2.error.AppException;

/**
 * 密钥库业务异常（计划 7.5 / 9.2 / 10.4）。
 * <p>
 * 与 {@link AppException} 一样由 {@code web.GlobalExceptionHandler} 统一转换成 {@code ErrorResponse}；
 * 文案不包含口令、KEK、私钥、堆栈与绝对路径。
 * <p>
 * 解锁失败时对外只给一个笼统的 {@code vault_unlock_failed}，不区分“口令错误”与“文件被篡改”；
 * 结构损坏（{@code structureHash} 不匹配）则明确为 {@code vault_corrupt}，便于 UI 引导用户从备份恢复。
 */
public class VaultException extends AppException {

    /** 解锁/恢复时口令错误或 MAC 不匹配的延迟（毫秒），用于降低暴力尝试速度。 */
    static final long DEFAULT_UNLOCK_DELAY_MILLIS = 1000L;

    private VaultException(AppException.Builder builder) {
        super(builder);
    }

    /** 通用构造：调用方负责给出状态码/错误码/中文标题与文案。 */
    public static VaultException of(int status, String code, String title, String message) {
        return new VaultException(AppException.builder(status, code, title, message));
    }

    /** 可继续补充原因/下一步/详情的构造器。 */
    public static Builder create(int status, String code, String title, String message) {
        return new Builder(status, code, title, message);
    }

    /** 401：口令错误或 fileMac 校验失败（两者合并，避免口令 oracle）。 */
    public static VaultException unlockFailed() {
        return create(401, "vault_unlock_failed", "无法解锁密钥库",
                "主口令不正确，或密钥库文件已被改动。为安全起见，两种情况不做区分。")
                .reason("PBKDF2 派生出的密钥无法通过 fileMac 校验")
                .next("重新输入主口令")
                .next("若反复失败，请从备份恢复密钥库")
                .retryable(true)
                .build();
    }

    /** 422：结构/长度/摘要损坏；只允许从备份恢复，不得初始化。 */
    public static VaultException corrupt() {
        return create(422, "vault_corrupt", "密钥库文件已损坏",
                "密钥库的结构或完整性摘要不匹配，程序不会把它当作新库，也不会覆盖原文件。")
                .reason("WSK1 结构解析或 structureHash 校验失败")
                .next("从备份恢复密钥库")
                .next("打开程序数据目录，保留现场后请联系支持")
                .build();
    }

    /** 422：只剩备份文件。 */
    public static VaultException backupOnly() {
        return create(422, "vault_backup_only", "只找到密钥库备份",
                "主密钥库文件不存在，但找到上一份备份。程序不会直接初始化新库，以免丢失已有密钥。")
                .reason("主文件缺失，仅 .bak 可读")
                .next("从备份恢复密钥库")
                .build();
    }

    /** 422：文件版本高于当前程序支持。 */
    public static VaultException newerVersion() {
        return create(422, "vault_newer_version", "密钥库版本较新",
                "该密钥库由更新版本的 websm2 创建，当前程序不会读取或覆盖它。")
                .reason("WSK1 version 高于当前支持版本")
                .next("升级 websm2 后再打开")
                .build();
    }

    /** 422：本机没有可用的 .bak 备份。 */
    public static VaultException backupMissing() {
        return create(422, "vault_backup_missing", "没有可用的本机备份",
                "数据目录中不存在 keyring.wsk.bak，无法从备份恢复。")
                .reason(".bak 文件不存在或不可读")
                .next("改用“从备份文件恢复”选择此前手动导出的 .wsk 备份")
                .build();
    }

    /** 500：权限/占用/磁盘等输入输出错误，文件未被修改。 */
    public static VaultException ioError(Throwable cause) {
        return create(500, "vault_io_error", "无法读取或写入密钥库",
                "密钥库文件所在的目录出现权限、占用或磁盘错误，本次操作没有修改文件。")
                .reason("文件系统操作失败")
                .next("检查程序目录是否可写、文件是否被其他程序占用")
                .next("查看诊断信息与日志")
                .throwable(cause)
                .build();
    }

    /** 409：尚未初始化，不能解锁。 */
    public static VaultException notInitialized() {
        return create(409, "vault_not_initialized", "密钥库尚未初始化",
                "当前还没有密钥库文件，请先完成首次初始化。")
                .reason("主文件与备份均不存在")
                .next("打开首次初始化向导")
                .build();
    }

    /** 409：已经初始化，不能重复初始化。 */
    public static VaultException alreadyInitialized() {
        return create(409, "vault_already_initialized", "密钥库已存在",
                "当前已存在密钥库文件，请直接解锁；如需重建，请先自行备份并移走现有文件。")
                .reason("初始化只允许在文件状态为 MISSING 时执行")
                .next("输入主口令解锁")
                .build();
    }

    /** 400：新旧口令校验失败（改口令场景）。 */
    public static VaultException invalidPassword() {
        return create(400, "invalid_password", "口令不正确",
                "旧口令不正确，或新口令不符合要求。请检查后重试。")
                .reason("旧口令派生出的 KEK 与当前会话不一致")
                .next("重新输入旧口令")
                .build();
    }

    /** 400：口令确认不一致。 */
    public static VaultException passwordMismatch() {
        return create(400, "password_mismatch", "两次输入的口令不一致",
                "请重新输入并确认两次口令完全一致。")
                .reason("两次口令不一致")
                .next("核对两次输入")
                .build();
    }

    /** 400：口令长度/字符不满足要求。 */
    public static VaultException weakPassword(String message) {
        return create(400, "invalid_password", "口令不符合要求", message)
                .reason("主口令长度不足或包含不可接受的字符")
                .next("使用至少 8 个字符的主口令")
                .build();
    }

    /** 404：密钥记录不存在。 */
    public static VaultException keyNotFound() {
        return create(404, "key_not_found", "找不到该密钥",
                "密钥库中不存在该密钥记录，可能已被删除。")
                .reason("keyId 未命中任何记录")
                .next("刷新密钥列表")
                .build();
    }

    /** 409：同一 keyId 已存在。 */
    public static VaultException keyExists() {
        return create(409, "key_exists", "该密钥已存在",
                "密钥库中已有相同的密钥，未重复导入。")
                .reason("规范化 SPKI 计算的 keyId 已存在")
                .next("在密钥列表中查看已有记录")
                .build();
    }

    /** 409：别名冲突（忽略大小写）。 */
    public static VaultException aliasConflict(String alias) {
        return create(409, "key_alias_conflict", "别名已被占用",
                "该别名在密钥库中已存在，请换一个名称。")
                .reason("别名必须唯一（忽略大小写）")
                .detail("alias=" + alias)
                .next("修改别名后重试")
                .build();
    }

    /** 422：OWN 记录不允许撤销信任。 */
    public static VaultException trustOwnImmutable() {
        return create(422, "key_trust_immutable", "不能撤销自己的密钥",
                "本机生成的密钥记录始终属于你本人，不能撤销信任；如不再需要请删除该记录。")
                .reason("OWN 记录的信任状态不可撤销")
                .next("如需移除，请删除该密钥记录")
                .build();
    }

    /** 422：恢复文件不可用（不是本工具的密钥库或已损坏）。 */
    public static VaultException restoreInvalid() {
        return create(422, "vault_restore_invalid", "备份文件不可用",
                "所选文件不是可识别的 websm2 密钥库备份，或结构已损坏。")
                .reason("恢复文件未通过 WSK1 结构或口令校验")
                .next("重新选择 .wsk 备份文件")
                .build();
    }

    /** 422：记录内容不合法（密钥/公钥/别名/备注等）。 */
    public static VaultException invalidRecord(String message) {
        return create(422, "vault_invalid_record", "密钥记录不合法", message)
                .reason("记录字段未通过格式或一致性校验")
                .build();
    }

    /** 400：输入路径不合法（例如备份目标与主文件相同）。 */
    public static VaultException invalidPath(String message) {
        return create(400, "vault_invalid_path", "文件路径不可用", message)
                .reason("备份/恢复目标路径为空或与密钥库文件冲突")
                .build();
    }

    /** 便捷构造器：支持 reason/next/detail/data/retryable/throwable。 */
    public static final class Builder {
        private final AppException.Builder delegate;

        private Builder(int status, String code, String title, String message) {
            this.delegate = AppException.builder(status, code, title, message);
        }

        public Builder reason(String reason) {
            delegate.reason(reason);
            return this;
        }

        public Builder next(String action) {
            delegate.next(action);
            return this;
        }

        public Builder detail(String detail) {
            delegate.detail(detail);
            return this;
        }

        public Builder retryable(boolean retryable) {
            delegate.retryable(retryable);
            return this;
        }

        public Builder data(String key, Object value) {
            delegate.data(key, value);
            return this;
        }

        public Builder throwable(Throwable throwable) {
            delegate.throwable(throwable);
            return this;
        }

        public VaultException build() {
            return new VaultException(delegate);
        }
    }
}
