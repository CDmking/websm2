package top.cdmking.websm2.vault;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import top.cdmking.websm2.app.AppPaths;
import top.cdmking.websm2.app.ConfigService;
import top.cdmking.websm2.crypto.KeyLookup;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.crypto.Sm2KeyService;

import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * 密钥库服务（计划 7 / 10.4 / 10.5；契约见 CONTRACTS §4）。
 * <p>
 * 文件格式、KDF、状态机、会话与恢复分别由 {@link VaultFormat}/{@link VaultCrypto}/
 * {@link VaultStore}/{@link VaultSession}/{@link VaultRecoveryService} 实现；本类负责编排：
 * <ul>
 *   <li>文件状态 {@link VaultFileState} 与会话状态 {@link VaultSessionState} 正交；</li>
 *   <li>所有变更操作共用同一把公平读写锁（写锁），读操作/查表用读锁；</li>
 *   <li>口令、KEK、解包后的 PKCS#8 在 finally 中 best-effort 清零；日志不打印秘密；</li>
 *   <li>实现 {@link KeyLookup}，供 crypto 包解密/验签时按 keyId 取密钥。</li>
 * </ul>
 * 生产环境路径与配置来自 {@link AppPaths}/{@link ConfigService}；测试/嵌入场景可使用显式路径构造器
 * （不读写 {@code config/application.yml}）。
 */
@Service
public class VaultService implements KeyLookup {

    private static final Logger log = LoggerFactory.getLogger(VaultService.class);

    /** 面向用户的默认别名（计划 10.5）。 */
    private static final String DEFAULT_ALIAS = "我的密钥";

    /** 导入公钥时默认用途：发给对方（加密）+ 验证对方签名。 */
    private static final int PUBLIC_USAGE_MASK = Usage.SEND.bit() | Usage.VERIFY.bit();

    /** 主口令长度（计划 11.3：10–1024 字符，允许长 passphrase）。 */
    private static final int MIN_PASSWORD_CHARS = 10;
    private static final int MAX_PASSWORD_CHARS = 1024;
    private static final int MAX_SPKI_BYTES = 1024;
    private static final int MAX_PKCS8_BYTES = 2048;

    private final VaultStore store;
    private final VaultSession session;
    private final VaultRecoveryService recovery;
    private final Path configFile;
    private final String keyringLabel;
    private final int defaultKdfIterations;
    private final long unlockFailureDelayMillis;
    private final Sm2KeyService sm2KeyService = new Sm2KeyService();

    /** 密钥库数据锁：写操作互斥（公平），读操作共享。 */
    private final ReentrantReadWriteLock vaultLock = new ReentrantReadWriteLock(true);

    private volatile List<KeyRecord> records;
    private volatile VaultFileState fileState;
    private volatile int structureRecordCount;
    private volatile Long structureGeneration;

    /**
     * 生产构造：路径与配置来自 {@link AppPaths}/{@link ConfigService}，
     * 会话为进程级单例 {@link VaultSession#shared()}。
     */
    public VaultService() {
        this(AppPaths.get().keyringFile(), AppPaths.get().keyringBackupFile(),
                AppPaths.get().keyringLabel(),
                ConfigService.get().intValue("app.vault-kdf-iterations", VaultFormat.DEFAULT_KDF_ITERATIONS),
                ConfigService.get().durationValue("app.vault-auto-lock", VaultSession.DEFAULT_AUTO_LOCK),
                ConfigService.get().configFile(),
                VaultException.DEFAULT_UNLOCK_DELAY_MILLIS,
                VaultSession.shared());
    }

    /**
     * 嵌入/测试构造：显式主文件与备份路径；不读写外部配置文件（自动锁定只保留在内存中）。
     *
     * @param autoLock          自动锁定时间（可短于生产下限，便于测试）
     * @param unlockFailureDelayMillis 解锁失败延迟（毫秒）；0 表示不延迟（仅测试使用）
     */
    public VaultService(Path keyringFile, Path keyringBackupFile, Duration autoLock,
                        int kdfIterations, long unlockFailureDelayMillis) {
        this(keyringFile, keyringBackupFile, "data/keyring.wsk", kdfIterations, autoLock,
                null, unlockFailureDelayMillis, new VaultSession());
    }

    /** 便捷测试构造：默认 20 万次 PBKDF2、无失败延迟。 */
    public VaultService(Path keyringFile, Path keyringBackupFile, Duration autoLock) {
        this(keyringFile, keyringBackupFile, autoLock, VaultFormat.DEFAULT_KDF_ITERATIONS, 0L);
    }

    private VaultService(Path keyringFile, Path keyringBackupFile, String keyringLabel,
                         int kdfIterations, Duration autoLock, Path configFile,
                         long unlockFailureDelayMillis, VaultSession session) {
        this.store = new VaultStore(keyringFile, keyringBackupFile);
        this.recovery = new VaultRecoveryService(store);
        this.session = session;
        this.configFile = configFile;
        this.keyringLabel = keyringLabel;
        int iterations = kdfIterations;
        if (iterations < VaultFormat.MIN_KDF_ITERATIONS || iterations > VaultFormat.MAX_KDF_ITERATIONS) {
            log.warn("配置中的 PBKDF2 迭代次数非法（{}），回退默认 {}", iterations, VaultFormat.DEFAULT_KDF_ITERATIONS);
            iterations = VaultFormat.DEFAULT_KDF_ITERATIONS;
        }
        this.defaultKdfIterations = iterations;
        Duration lockDuration = autoLock == null ? VaultSession.DEFAULT_AUTO_LOCK : autoLock;
        if (lockDuration.compareTo(VaultSession.MIN_AUTO_LOCK) < 0) {
            lockDuration = VaultSession.MIN_AUTO_LOCK;
        }
        this.session.setAutoLockDuration(lockDuration);
        this.unlockFailureDelayMillis = Math.max(0, unlockFailureDelayMillis);
        refreshFileState();
    }

    // ================= 状态 =================

    /** 当前状态快照（前端 {@code /api/vault/status}；JSON 字段见契约 §9.2）。 */
    public VaultStatus status() {
        VaultFileState state = refreshFileState();
        boolean unlocked = session.isUnlocked();
        VaultSessionState sessionState = state == VaultFileState.MISSING
                ? VaultSessionState.UNINITIALIZED
                : (unlocked ? VaultSessionState.UNLOCKED : VaultSessionState.LOCKED);
        List<KeyRecord> current = records;
        int recordCount = unlocked && current != null ? current.size() : structureRecordCount;
        Long generation;
        if (unlocked) {
            generation = Long.valueOf(session.generation());
        } else {
            generation = structureGeneration;
        }
        boolean backupAvailable = store.backupExists();
        return new VaultStatus(state, sessionState, recordCount, session.autoLockSeconds(),
                session.autoLockRemainingSeconds(), keyringLabel, backupAvailable,
                backupAvailable && state != VaultFileState.MISSING, generation);
    }

    /** 重新探测文件状态（供状态页/诊断调用）。 */
    public VaultFileState refreshFileState() {
        if (session.isUnlocked()) {
            fileState = VaultFileState.OK;
            return fileState;
        }
        VaultFileState detected = store.detectFileState();
        VaultFormat.Header header = store.lastHeader();
        structureRecordCount = header == null ? 0 : header.recordCount();
        structureGeneration = header == null ? null : header.generation();
        fileState = detected;
        return detected;
    }

    public VaultFileState fileState() {
        return refreshFileState();
    }

    public boolean isUnlocked() {
        return session.isUnlocked();
    }

    // ================= 初始化 / 解锁 / 锁定 =================

    /** 首次初始化：只允许文件状态 MISSING（且无 .bak）。 */
    public void init(char[] password, char[] confirm) {
        vaultLock.writeLock().lock();
        try {
            VaultFileState state = refreshFileState();
            switch (state) {
                case MISSING -> {
                    // 允许初始化
                }
                case OK -> throw VaultException.alreadyInitialized();
                case CORRUPT -> throw VaultException.corrupt();
                case BACKUP_ONLY -> throw VaultException.backupOnly();
                case NEWER_VERSION -> throw VaultException.newerVersion();
                case IO_ERROR -> throw VaultException.ioError(null);
            }
            validateNewPassword(password, confirm);
            int iterations = defaultKdfIterations;
            byte[] salt = VaultCrypto.randomBytes(VaultFormat.KDF_SALT_BYTES);
            byte[] kek = VaultCrypto.pbkdf2HmacSm3(password, salt, iterations, VaultCrypto.KEK_BYTES);
            byte[] macKey = VaultCrypto.hkdfSm3(kek, salt, VaultCrypto.HKDF_INFO_MAC,
                    VaultCrypto.MAC_KEY_BYTES);
            try {
                VaultFormat.Header header = new VaultFormat.Header(VaultFormat.CURRENT_VERSION,
                        VaultFormat.FLAG_HAS_MAC, VaultFormat.KDF_ALG_PBKDF2_HMAC_SM3, iterations,
                        salt, 1L, 0);
                store.writeMain(header, List.of(), macKey);
                session.open(kek, macKey, salt, iterations, 1L);
                kek = null;
                macKey = null;
                salt = null;
                records = List.of();
                structureRecordCount = 0;
                structureGeneration = 1L;
                fileState = VaultFileState.OK;
                log.info("密钥库初始化完成（generation=1）");
            } finally {
                VaultCrypto.wipe(kek);
                VaultCrypto.wipe(macKey);
                VaultCrypto.wipe(salt);
            }
        } finally {
            VaultCrypto.wipe(password);
            VaultCrypto.wipe(confirm);
            vaultLock.writeLock().unlock();
        }
    }

    /** 解锁：失败统一 401 {@code vault_unlock_failed} 并延迟 1 秒。 */
    public void unlock(char[] password) {
        vaultLock.writeLock().lock();
        try {
            VaultFileState state = refreshFileState();
            switch (state) {
                case MISSING -> throw VaultException.notInitialized();
                case CORRUPT -> throw VaultException.corrupt();
                case BACKUP_ONLY -> throw VaultException.backupOnly();
                case NEWER_VERSION -> throw VaultException.newerVersion();
                case IO_ERROR -> throw VaultException.ioError(null);
                case OK -> {
                    // 继续
                }
            }
            if (password == null || password.length == 0) {
                VaultRecoveryService.delay(unlockFailureDelayMillis);
                throw VaultException.unlockFailed();
            }
            VaultFormat.Contents contents = store.readMainStructure();
            VaultFormat.Header header = contents.header();
            byte[] kek = null;
            byte[] macKey = null;
            try {
                kek = VaultCrypto.pbkdf2HmacSm3(password, header.kdfSalt(), header.kdfIterations(),
                        VaultCrypto.KEK_BYTES);
                macKey = VaultCrypto.hkdfSm3(kek, header.kdfSalt(), VaultCrypto.HKDF_INFO_MAC,
                        VaultCrypto.MAC_KEY_BYTES);
                if (!VaultFormat.verifyMac(contents, macKey)) {
                    VaultRecoveryService.delay(unlockFailureDelayMillis);
                    throw VaultException.unlockFailed();
                }
                session.open(kek, macKey, header.kdfSalt(), header.kdfIterations(), header.generation());
                kek = null;
                macKey = null;
                records = copyRecords(contents.records());
                structureRecordCount = header.recordCount();
                structureGeneration = header.generation();
                fileState = VaultFileState.OK;
                log.info("密钥库已解锁：记录数={}，generation={}", records.size(), header.generation());
            } finally {
                VaultCrypto.wipe(kek);
                VaultCrypto.wipe(macKey);
            }
        } finally {
            VaultCrypto.wipe(password);
            vaultLock.writeLock().unlock();
        }
    }

    /** 手动锁定：清零 KEK/macKey，下次操作需重新解锁。 */
    public void lock() {
        vaultLock.writeLock().lock();
        try {
            session.close();
            records = null;
            structureRecordCount = 0;
            structureGeneration = null;
            refreshFileState();
            log.info("密钥库已锁定");
        } finally {
            vaultLock.writeLock().unlock();
        }
    }

    /** 文件任务开始时调用（W3 使用）：暂停自动锁定。 */
    public void beginTask() {
        session.beginTask();
    }

    /** 文件任务结束时调用（W3 使用）：恢复自动锁定计时。 */
    public void endTask() {
        session.endTask();
    }

    /** 自动锁定读数（秒）；未解锁返回 0。 */
    public long autoLockRemainingSeconds() {
        return session.autoLockRemainingSeconds();
    }

    /** 是否有密钥操作发生（刷新自动锁定计时）。 */
    public void touchActivity() {
        session.touchActivity();
    }

    /** 修改自动锁定分钟数（5–120），同时原子写回 {@code config/application.yml}。 */
    public void setAutoLockMinutes(int minutes) {
        if (minutes < 5 || minutes > 120) {
            throw VaultException.of(400, "invalid_auto_lock", "自动锁定时间不合法",
                    "自动锁定时间必须在 5 到 120 分钟之间。");
        }
        session.setAutoLockDuration(Duration.ofMinutes(minutes));
        if (configFile != null) {
            try {
                ConfigService.get().update("app.vault-auto-lock",
                        ConfigService.formatDuration(Duration.ofMinutes(minutes)));
            } catch (RuntimeException e) {
                log.warn("自动锁定时间已在本进程生效，但写回 config/application.yml 失败：{}", e.getMessage());
            }
        }
    }

    // ================= 密钥记录读取 =================

    /** 密钥列表；未解锁返回 423。 */
    public List<KeyRecord> listKeys() {
        vaultLock.readLock().lock();
        try {
            session.requireMaterial();
            session.touchActivity();
            return copyRecords(records);
        } finally {
            vaultLock.readLock().unlock();
        }
    }

    /** 生成新密钥对：默认别名“我的密钥”；依赖 crypto.Sm2KeyService 生成与自检。 */
    public KeyRecord generate(String alias) {
        vaultLock.writeLock().lock();
        try {
            session.beginTask();
            VaultSession.Material material = session.requireMaterial();
            session.touchActivity();
            String finalAlias = alias == null || alias.isBlank() ? defaultAlias() : alias;
            finalAlias = validateAlias(finalAlias);
            ensureAliasFree(finalAlias, null);

            KeyMaterial keyMaterial = sm2KeyService.generate();
            sm2KeyService.selfTest(keyMaterial);
            byte[] canonicalSpki = sm2KeyService.toSpki(keyMaterial.publicKey());
            byte[] pkcs8 = null;
            byte[] privSalt = null;
            byte[] recKey = null;
            KeyRecord record = null;
            try {
                String keyId = VaultFormat.keyIdOfSpki(canonicalSpki);
                pkcs8 = sm2KeyService.toPkcs8(keyMaterial.privateKey());
                privSalt = VaultCrypto.randomBytes(VaultFormat.PRIV_SALT_BYTES);
                recKey = VaultCrypto.hkdfSm3(material.kek(), privSalt, VaultCrypto.HKDF_INFO_PRIV,
                        VaultCrypto.REC_KEY_BYTES);
                long now = System.currentTimeMillis();
                record = new KeyRecord()
                        .recordId(java.util.UUID.randomUUID())
                        .type(KeyType.KEYPAIR)
                        .usageMask(Usage.ALL)
                        .trust(TrustState.OWN)
                        .keyId(keyId)
                        .createdAt(now)
                        .updatedAt(now)
                        .privSalt(privSalt)
                        .alias(finalAlias)
                        .note("")
                        .spki(canonicalSpki)
                        .privBlob(new byte[0]);
                record.privBlob(VaultCrypto.wrapPrivateKey(recKey, pkcs8,
                        VaultFormat.recordAad(record)));
                record.publicKeyCache(keyMaterial.publicKey());
            } finally {
                VaultCrypto.wipe(pkcs8);
                VaultCrypto.wipe(recKey);
            }
            List<KeyRecord> updated = new ArrayList<>(currentRecords());
            updated.add(record);
            persist(updated, material);
            log.info("已生成密钥对：别名={}，keyId={}", record.alias(), shortKeyId(record.keyId()));
            return copyRecord(record);
        } finally {
            session.endTask();
            vaultLock.writeLock().unlock();
        }
    }

    /**
     * 导入联系人公钥（规范化 SPKI）。
     * <p>
     * 重复 keyId 策略（计划 7.8）：已有 {@code KEYPAIR} 拒绝；已有 {@code PUBLIC} 只更新别名/备注，
     * 仅在请求信任（{@code TRUSTED}）时把 {@code UNVERIFIED} 升级为 {@code TRUSTED}，不会自动降级。
     */
    public KeyRecord importPublic(byte[] canonicalSpki, String alias, String note, TrustState trust) {
        vaultLock.writeLock().lock();
        try {
            session.beginTask();
            VaultSession.Material material = session.requireMaterial();
            session.touchActivity();
            validateSpki(canonicalSpki);
            if (trust == null || trust == TrustState.OWN) {
                throw VaultException.invalidRecord("联系人公钥的信任状态只能是 TRUSTED 或 UNVERIFIED");
            }
            String keyId = VaultFormat.keyIdOfSpki(canonicalSpki);
            KeyRecord existing = findRecordInMemory(keyId);
            String finalAlias = alias == null || alias.isBlank()
                    ? (existing != null ? existing.alias() : "联系人 " + KeyRecord.shortFingerprint(keyId))
                    : validateAlias(alias);
            String finalNote = note == null
                    ? (existing != null ? existing.note() : "")
                    : VaultFormat.normalizeNote(note);

            if (existing != null) {
                if (existing.type() == KeyType.KEYPAIR) {
                    throw VaultException.keyExists();
                }
                ensureAliasFree(finalAlias, existing.recordId());
                KeyRecord updatedRecord = copyRecord(existing)
                        .alias(finalAlias)
                        .note(finalNote)
                        .updatedAt(System.currentTimeMillis());
                if (trust == TrustState.TRUSTED && existing.trust() == TrustState.UNVERIFIED) {
                    updatedRecord.trust(TrustState.TRUSTED);
                }
                persist(replaceRecord(currentRecords(), updatedRecord), material);
                log.info("已更新联系人公钥：别名={}，keyId={}", finalAlias, shortKeyId(keyId));
                return copyRecord(updatedRecord);
            }

            ensureAliasFree(finalAlias, null);
            long now = System.currentTimeMillis();
            KeyRecord record = new KeyRecord()
                    .recordId(java.util.UUID.randomUUID())
                    .type(KeyType.PUBLIC)
                    .usageMask(PUBLIC_USAGE_MASK)
                    .trust(trust)
                    .keyId(keyId)
                    .createdAt(now)
                    .updatedAt(now)
                    .privSalt(new byte[VaultFormat.PRIV_SALT_BYTES])
                    .alias(finalAlias)
                    .note(finalNote)
                    .spki(canonicalSpki.clone())
                    .privBlob(new byte[0]);
            List<KeyRecord> updated = new ArrayList<>(currentRecords());
            updated.add(record);
            persist(updated, material);
            log.info("已导入联系人公钥：别名={}，keyId={}，trust={}", finalAlias, shortKeyId(keyId), trust);
            return copyRecord(record);
        } finally {
            session.endTask();
            vaultLock.writeLock().unlock();
        }
    }

    /**
     * 导入密钥对（SPKI + PKCS#8）。
     * <p>
     * 密码学校验（公私钥点匹配、自签自验）由 {@code export.KeyImportService} 在解析阶段完成；
     * 本方法只做与密钥库格式相关的一致性校验（keyId = SM3(SPKI)）与存储。
     * 重复 keyId 策略：已有 KEYPAIR 拒绝；已有 PUBLIC 升级为 KEYPAIR、信任改 OWN，保留 recordId/别名/备注。
     */
    public KeyRecord importPair(byte[] canonicalSpki, byte[] pkcs8, String alias, String note) {
        vaultLock.writeLock().lock();
        try {
            session.beginTask();
            VaultSession.Material material = session.requireMaterial();
            session.touchActivity();
            validateSpki(canonicalSpki);
            validatePkcs8(pkcs8, true);
            String keyId = VaultFormat.keyIdOfSpki(canonicalSpki);
            KeyRecord existing = findRecordInMemory(keyId);

            if (existing != null && existing.type() == KeyType.KEYPAIR) {
                throw VaultException.keyExists();
            }
            String finalAlias;
            String finalNote;
            if (existing != null) {
                finalAlias = existing.alias();
                finalNote = existing.note();
            } else {
                finalAlias = alias == null || alias.isBlank()
                        ? defaultAlias() : validateAlias(alias);
                finalNote = note == null ? "" : VaultFormat.normalizeNote(note);
                ensureAliasFree(finalAlias, null);
            }

            byte[] privSalt = VaultCrypto.randomBytes(VaultFormat.PRIV_SALT_BYTES);
            byte[] recKey = null;
            KeyRecord record;
            try {
                recKey = VaultCrypto.hkdfSm3(material.kek(), privSalt, VaultCrypto.HKDF_INFO_PRIV,
                        VaultCrypto.REC_KEY_BYTES);
                long now = System.currentTimeMillis();
                record = new KeyRecord()
                        .recordId(existing == null ? java.util.UUID.randomUUID() : existing.recordId())
                        .type(KeyType.KEYPAIR)
                        .usageMask(Usage.ALL)
                        .trust(TrustState.OWN)
                        .keyId(keyId)
                        .createdAt(existing == null ? now : existing.createdAt())
                        .updatedAt(now)
                        .privSalt(privSalt)
                        .alias(finalAlias)
                        .note(finalNote)
                        .spki(canonicalSpki.clone())
                        .privBlob(new byte[0]);
                record.privBlob(VaultCrypto.wrapPrivateKey(recKey, pkcs8,
                        VaultFormat.recordAad(record)));
            } finally {
                VaultCrypto.wipe(recKey);
            }
            List<KeyRecord> updated;
            if (existing == null) {
                updated = new ArrayList<>(currentRecords());
                updated.add(record);
            } else {
                updated = replaceRecord(currentRecords(), record);
            }
            persist(updated, material);
            log.info("已导入密钥对：别名={}，keyId={}，升级已有公钥={}", finalAlias,
                    shortKeyId(keyId), existing != null);
            return copyRecord(record);
        } finally {
            session.endTask();
            vaultLock.writeLock().unlock();
        }
    }

    /** 修改别名/备注（别名忽略大小写唯一）；未解锁 423。 */
    public void updateMeta(String keyId, String alias, String note) {
        vaultLock.writeLock().lock();
        try {
            session.beginTask();
            VaultSession.Material material = session.requireMaterial();
            session.touchActivity();
            KeyRecord existing = requireRecord(keyId);
            if (alias == null && note == null) {
                return;
            }
            KeyRecord updated = copyRecord(existing);
            if (alias != null) {
                String finalAlias = validateAlias(alias);
                ensureAliasFree(finalAlias, existing.recordId());
                updated.alias(finalAlias);
            }
            if (note != null) {
                updated.note(VaultFormat.normalizeNote(note));
            }
            updated.updatedAt(System.currentTimeMillis());
            persist(replaceRecord(currentRecords(), updated), material);
        } finally {
            session.endTask();
            vaultLock.writeLock().unlock();
        }
    }
    /** 删除记录（删除私钥后旧密文无法解密，UI 负责二次确认）。 */
    public void delete(String keyId) {
        vaultLock.writeLock().lock();
        try {
            session.beginTask();
            VaultSession.Material material = session.requireMaterial();
            session.touchActivity();
            KeyRecord existing = requireRecord(keyId);
            List<KeyRecord> updated = new ArrayList<>(currentRecords());
            updated.removeIf(record -> record.recordId().equals(existing.recordId()));
            persist(updated, material);
            log.info("已删除密钥记录：keyId={}", shortKeyId(existing.keyId()));
        } finally {
            session.endTask();
            vaultLock.writeLock().unlock();
        }
    }

    /** 设置信任：只有 PUBLIC 记录可在 TRUSTED/UNVERIFIED 间切换；OWN 不可撤销。 */
    public void setTrust(String keyId, boolean trusted) {
        vaultLock.writeLock().lock();
        try {
            session.beginTask();
            VaultSession.Material material = session.requireMaterial();
            session.touchActivity();
            KeyRecord existing = requireRecord(keyId);
            if (existing.type() == KeyType.KEYPAIR || existing.trust() == TrustState.OWN) {
                if (!trusted) {
                    throw VaultException.trustOwnImmutable();
                }
                return;
            }
            TrustState target = trusted ? TrustState.TRUSTED : TrustState.UNVERIFIED;
            if (existing.trust() == target) {
                return;
            }
            KeyRecord updated = copyRecord(existing)
                    .trust(target)
                    .updatedAt(System.currentTimeMillis());
            persist(replaceRecord(currentRecords(), updated), material);
            log.info("已更新信任状态：keyId={}，trusted={}", shortKeyId(keyId), trusted);
        } finally {
            session.endTask();
            vaultLock.writeLock().unlock();
        }
    }

    /**
     * 改主口令（计划 7.4）：旧 KEK 解包全部私钥 → 新盐/新 KEK/每条新 privSalt + 新 IV 重新包装
     * → 重算结构摘要与 MAC → 原子替换；失败保持旧文件与会话不变。
     */
    public void changePassword(char[] oldPassword, char[] newPassword, char[] confirm) {
        vaultLock.writeLock().lock();
        byte[] oldKek = null;
        List<byte[]> plaintextKeys = new ArrayList<>();
        byte[] newSalt = null;
        byte[] newKek = null;
        byte[] newMacKey = null;
        boolean transferred = false;
        try {
            session.beginTask();
            VaultSession.Material material = session.requireMaterial();
            session.touchActivity();
            refreshFileState();
            validateNewPassword(newPassword, confirm);
            VaultFormat.Contents contents = store.readMainStructure();
            VaultFormat.Header header = contents.header();
            try {
                oldKek = VaultCrypto.pbkdf2HmacSm3(oldPassword, header.kdfSalt(),
                        header.kdfIterations(), VaultCrypto.KEK_BYTES);
                if (!MessageDigest.isEqual(oldKek, material.kek())) {
                    VaultRecoveryService.delay(unlockFailureDelayMillis);
                    throw VaultException.invalidPassword();
                }
            } finally {
                VaultCrypto.wipe(oldKek);
                oldKek = null;
            }

            for (KeyRecord record : contents.records()) {
                if (record.type() != KeyType.KEYPAIR) {
                    plaintextKeys.add(new byte[0]);
                    continue;
                }
                byte[] recKey = null;
                try {
                    recKey = VaultCrypto.hkdfSm3(material.kek(), record.privSalt(),
                            VaultCrypto.HKDF_INFO_PRIV, VaultCrypto.REC_KEY_BYTES);
                    plaintextKeys.add(VaultCrypto.unwrapPrivateKey(recKey, record.privBlob(),
                            VaultFormat.recordAad(record)));
                } finally {
                    VaultCrypto.wipe(recKey);
                }
            }

            newSalt = VaultCrypto.randomBytes(VaultFormat.KDF_SALT_BYTES);
            newKek = VaultCrypto.pbkdf2HmacSm3(newPassword, newSalt, header.kdfIterations(),
                    VaultCrypto.KEK_BYTES);
            newMacKey = VaultCrypto.hkdfSm3(newKek, newSalt, VaultCrypto.HKDF_INFO_MAC,
                    VaultCrypto.MAC_KEY_BYTES);

            List<KeyRecord> updated = new ArrayList<>(contents.records().size());
            for (int index = 0; index < contents.records().size(); index++) {
                KeyRecord source = contents.records().get(index);
                if (source.type() != KeyType.KEYPAIR) {
                    updated.add(copyRecord(source));
                    continue;
                }
                byte[] privSalt = VaultCrypto.randomBytes(VaultFormat.PRIV_SALT_BYTES);
                byte[] recKey = null;
                byte[] blob;
                try {
                    recKey = VaultCrypto.hkdfSm3(newKek, privSalt, VaultCrypto.HKDF_INFO_PRIV,
                            VaultCrypto.REC_KEY_BYTES);
                    blob = VaultCrypto.wrapPrivateKey(recKey, plaintextKeys.get(index),
                            VaultFormat.recordAad(source));
                } catch (RuntimeException e) {
                    VaultCrypto.wipe(privSalt);
                    throw e;
                } finally {
                    VaultCrypto.wipe(recKey);
                }
                updated.add(copyRecord(source).privSalt(privSalt).privBlob(blob));
            }

            long newGeneration = material.generation() + 1;
            VaultFormat.Header newHeader = new VaultFormat.Header(VaultFormat.CURRENT_VERSION,
                    VaultFormat.FLAG_HAS_MAC, VaultFormat.KDF_ALG_PBKDF2_HMAC_SM3,
                    header.kdfIterations(), newSalt, newGeneration, updated.size());
            try {
                store.writeMain(newHeader, updated, newMacKey);
            } catch (RuntimeException e) {
                VaultCrypto.wipe(newKek);
                VaultCrypto.wipe(newMacKey);
                newKek = null;
                newMacKey = null;
                throw e;
            }
            session.open(newKek, newMacKey, newSalt, header.kdfIterations(), newGeneration);
            transferred = true;
            newKek = null;
            newMacKey = null;
            newSalt = null;
            records = copyRecords(updated);
            structureRecordCount = updated.size();
            structureGeneration = newGeneration;
            fileState = VaultFileState.OK;
            log.info("主口令已更换：记录数={}，generation={}", updated.size(), newGeneration);
        } finally {
            if (!transferred) {
                VaultCrypto.wipe(newKek);
                VaultCrypto.wipe(newMacKey);
                VaultCrypto.wipe(newSalt);
            }
            for (byte[] plain : plaintextKeys) {
                VaultCrypto.wipe(plain);
            }
            VaultCrypto.wipe(oldPassword);
            VaultCrypto.wipe(newPassword);
            VaultCrypto.wipe(confirm);
            session.endTask();
            vaultLock.writeLock().unlock();
        }
    }

    // ================= 备份 / 恢复 =================

    /** 备份当前密钥库到用户选择路径（仍是主口令加密，不再二次加密）。 */
    public void backupTo(Path target) {
        vaultLock.writeLock().lock();
        try {
            recovery.backupTo(target);
            log.info("已导出密钥库备份：{}", target.getFileName());
        } finally {
            vaultLock.writeLock().unlock();
        }
    }

    /** 预览外部备份：不替换、不消费对话框。 */
    public RestorePreview previewRestore(Path file, char[] password) {
        try {
            return recovery.preview(file, password, unlockFailureDelayMillis);
        } finally {
            VaultCrypto.wipe(password);
        }
    }

    /** 从外部备份恢复：替换前把当前主文件保留为 .bak；成功后沿用该口令解锁。 */
    public void restore(Path file, char[] password) {
        vaultLock.writeLock().lock();
        VaultRecoveryService.Prepared prepared = null;
        boolean adopted = false;
        try {
            session.beginTask();
            prepared = recovery.prepareExternal(file, password, unlockFailureDelayMillis);
            recovery.installExternal(prepared);
            adopt(prepared);
            adopted = true;
            log.info("已从外部备份恢复密钥库：记录数={}", prepared.contents().records().size());
        } finally {
            if (prepared != null && !adopted) {
                prepared.wipeSecrets();
            }
            VaultCrypto.wipe(password);
            session.endTask();
            vaultLock.writeLock().unlock();
        }
    }

    /** 预览本机 {@code .bak}（供 BACKUP_ONLY/CORRUPT 页面的「从备份恢复」使用）。 */
    public RestorePreview previewBackupRestore(char[] password) {
        try {
            return recovery.preview(store.backupFile(), password, unlockFailureDelayMillis);
        } finally {
            VaultCrypto.wipe(password);
        }
    }

    /**
     * 从本机 {@code .bak} 恢复（计划 7.7）：.bak 保留，损坏主文件另存为
     * {@code keyring.wsk.corrupt-<时间戳>}。
     */
    public void restoreFromBackup(char[] password) {
        vaultLock.writeLock().lock();
        VaultRecoveryService.Prepared prepared = null;
        boolean adopted = false;
        try {
            session.beginTask();
            prepared = recovery.prepareBackup(password, unlockFailureDelayMillis);
            recovery.installBackup(prepared);
            adopt(prepared);
            adopted = true;
            log.info("已从本机备份恢复密钥库：记录数={}", prepared.contents().records().size());
        } finally {
            if (prepared != null && !adopted) {
                prepared.wipeSecrets();
            }
            VaultCrypto.wipe(password);
            session.endTask();
            vaultLock.writeLock().unlock();
        }
    }

    private void adopt(VaultRecoveryService.Prepared prepared) {
        VaultFormat.Header header = prepared.contents().header();
        session.open(prepared.kek(), prepared.macKey(), header.kdfSalt(), header.kdfIterations(),
                header.generation());
        records = copyRecords(prepared.contents().records());
        structureRecordCount = records.size();
        structureGeneration = header.generation();
        fileState = VaultFileState.OK;
    }

    // ================= KeyLookup =================

    /**
     * 任意记录（含 UNVERIFIED）；不存在返回 {@code null}。
     * 密钥库未解锁时抛 423，避免把「锁定」误报成「密钥缺失」。
     */
    @Override
    public KeyMaterial byKeyId(String keyId) {
        vaultLock.readLock().lock();
        try {
            return session.withMaterial(material -> {
                KeyRecord record = findRecordInMemory(keyId);
                return record == null ? null : materialForKey(record, material);
            });
        } finally {
            vaultLock.readLock().unlock();
        }
    }

    /** 仅 OWN/TRUSTED 记录可用于验签；其余返回 {@code null}（供 403 signer_untrusted 使用）。 */
    @Override
    public KeyMaterial trustedForVerify(String keyId) {
        vaultLock.readLock().lock();
        try {
            return session.withMaterial(material -> {
                KeyRecord record = findRecordInMemory(keyId);
                if (record == null || record.trust() == TrustState.UNVERIFIED) {
                    return null;
                }
                return materialForKey(record, material);
            });
        } finally {
            vaultLock.readLock().unlock();
        }
    }

    private KeyMaterial materialForKey(KeyRecord record, VaultSession.Material material) {
        PublicKey publicKey = publicKeyOf(record);
        if (!record.hasPrivateKey()) {
            return new KeyMaterial(record.keyId(), publicKey, null);
        }
        byte[] recKey = null;
        byte[] pkcs8 = null;
        try {
            recKey = VaultCrypto.hkdfSm3(material.kek(), record.privSalt(),
                    VaultCrypto.HKDF_INFO_PRIV, VaultCrypto.REC_KEY_BYTES);
            pkcs8 = VaultCrypto.unwrapPrivateKey(recKey, record.privBlob(),
                    VaultFormat.recordAad(record));
            return new KeyMaterial(record.keyId(), publicKey, parsePrivateKey(pkcs8));
        } catch (VaultCrypto.CryptoProblem e) {
            log.warn("密钥记录私钥解包失败：keyId={}", shortKeyId(record.keyId()));
            throw VaultException.corrupt();
        } finally {
            VaultCrypto.wipe(recKey);
            VaultCrypto.wipe(pkcs8);
        }
    }

    private PublicKey publicKeyOf(KeyRecord record) {
        PublicKey cached = record.publicKeyCache();
        if (cached != null) {
            return cached;
        }
        try {
            VaultCrypto.ensureProvider();
            KeyFactory factory = KeyFactory.getInstance("EC", VaultCrypto.PROVIDER);
            PublicKey key = factory.generatePublic(new X509EncodedKeySpec(record.spki()));
            record.publicKeyCache(key);
            return key;
        } catch (GeneralSecurityException e) {
            throw VaultException.corrupt();
        }
    }

    private PrivateKey parsePrivateKey(byte[] pkcs8) {
        try {
            VaultCrypto.ensureProvider();
            KeyFactory factory = KeyFactory.getInstance("EC", VaultCrypto.PROVIDER);
            return factory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (GeneralSecurityException e) {
            throw VaultException.corrupt();
        }
    }

    /**
     * 导出用的明文 PKCS#8（敏感）：只用于标准格式导出，调用方负责清零返回数组。
     * 密钥库未解锁、记录不存在或记录无私钥时抛出对应错误。
     */
    public byte[] privateKeyPkcs8(String keyId) {
        vaultLock.readLock().lock();
        try {
            return session.withMaterial(material -> {
                KeyRecord record = requireRecordInMemory(keyId);
                if (!record.hasPrivateKey()) {
                    throw VaultException.invalidRecord("该记录不含私钥，不能导出 PKCS#8");
                }
                byte[] recKey = null;
                try {
                    recKey = VaultCrypto.hkdfSm3(material.kek(), record.privSalt(),
                            VaultCrypto.HKDF_INFO_PRIV, VaultCrypto.REC_KEY_BYTES);
                    return VaultCrypto.unwrapPrivateKey(recKey, record.privBlob(),
                            VaultFormat.recordAad(record));
                } finally {
                    VaultCrypto.wipe(recKey);
                }
            });
        } finally {
            vaultLock.readLock().unlock();
        }
    }

    // ================= 内部辅助 =================

    private List<KeyRecord> currentRecords() {
        List<KeyRecord> current = records;
        if (current == null) {
            throw top.cdmking.websm2.error.AppException.locked();
        }
        return current;
    }

    private KeyRecord requireRecord(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            throw VaultException.keyNotFound();
        }
        return requireRecordInMemory(keyId);
    }

    private KeyRecord requireRecordInMemory(String keyId) {
        KeyRecord record = findRecordInMemory(keyId);
        if (record == null) {
            throw VaultException.keyNotFound();
        }
        return record;
    }

    private KeyRecord findRecordInMemory(String keyId) {
        if (keyId == null) {
            return null;
        }
        String normalized = keyId.trim().toLowerCase(Locale.ROOT);
        List<KeyRecord> current = records;
        if (current == null) {
            return null;
        }
        for (KeyRecord record : current) {
            if (record.keyId() != null && record.keyId().toLowerCase(Locale.ROOT).equals(normalized)) {
                return record;
            }
        }
        return null;
    }

    private long persist(List<KeyRecord> updatedRecords, VaultSession.Material material) {
        long newGeneration = material.generation() + 1;
        VaultFormat.Header header = new VaultFormat.Header(VaultFormat.CURRENT_VERSION,
                VaultFormat.FLAG_HAS_MAC, VaultFormat.KDF_ALG_PBKDF2_HMAC_SM3,
                material.kdfIterations(), material.kdfSalt(), newGeneration, updatedRecords.size());
        store.writeMain(header, updatedRecords, material.macKey());
        session.updateGeneration(newGeneration);
        session.touchActivity();
        records = copyRecords(updatedRecords);
        structureRecordCount = updatedRecords.size();
        structureGeneration = newGeneration;
        fileState = VaultFileState.OK;
        return newGeneration;
    }

    private List<KeyRecord> replaceRecord(List<KeyRecord> source, KeyRecord replacement) {
        List<KeyRecord> updated = new ArrayList<>(source.size());
        for (KeyRecord record : source) {
            if (record.recordId().equals(replacement.recordId())) {
                updated.add(replacement);
            } else {
                updated.add(record);
            }
        }
        return updated;
    }

    private static KeyRecord copyRecord(KeyRecord record) {
        KeyRecord copy = new KeyRecord()
                .recordId(record.recordId())
                .type(record.type())
                .usageMask(record.usageMask())
                .trust(record.trust())
                .keyId(record.keyId())
                .createdAt(record.createdAt())
                .updatedAt(record.updatedAt())
                .privSalt(record.privSalt() == null ? new byte[0] : record.privSalt().clone())
                .alias(record.alias())
                .note(record.note())
                .spki(record.spki() == null ? new byte[0] : record.spki().clone())
                .privBlob(record.privBlob() == null ? new byte[0] : record.privBlob().clone());
        copy.publicKeyCache(record.publicKeyCache());
        return copy;
    }

    private static List<KeyRecord> copyRecords(List<KeyRecord> source) {
        if (source == null) {
            return null;
        }
        List<KeyRecord> copy = new ArrayList<>(source.size());
        for (KeyRecord record : source) {
            copy.add(copyRecord(record));
        }
        return List.copyOf(copy);
    }

    private String defaultAlias() {
        String candidate = DEFAULT_ALIAS;
        int index = 2;
        while (aliasTaken(candidate)) {
            candidate = DEFAULT_ALIAS + " " + index;
            index++;
            if (index > 10_000) {
                throw VaultException.aliasConflict(DEFAULT_ALIAS);
            }
        }
        return candidate;
    }

    private boolean aliasTaken(String alias) {
        String key = VaultFormat.aliasKey(alias);
        List<KeyRecord> current = records;
        if (current == null) {
            return false;
        }
        for (KeyRecord record : current) {
            if (VaultFormat.aliasKey(record.alias()).equals(key)) {
                return true;
            }
        }
        return false;
    }

    private void ensureAliasFree(String alias, java.util.UUID excludeRecordId) {
        List<KeyRecord> current = records;
        if (current == null) {
            return;
        }
        String key = VaultFormat.aliasKey(alias);
        for (KeyRecord record : current) {
            if (excludeRecordId != null && record.recordId().equals(excludeRecordId)) {
                continue;
            }
            if (VaultFormat.aliasKey(record.alias()).equals(key)) {
                throw VaultException.aliasConflict(alias);
            }
        }
    }

    private static String validateAlias(String alias) {
        try {
            return VaultFormat.normalizeAlias(alias);
        } catch (IllegalArgumentException e) {
            throw VaultException.invalidRecord(e.getMessage());
        }
    }

    private static void validateSpki(byte[] canonicalSpki) {
        if (canonicalSpki == null || canonicalSpki.length == 0) {
            throw VaultException.invalidRecord("公钥 SPKI 不能为空");
        }
        if (canonicalSpki.length > MAX_SPKI_BYTES) {
            throw VaultException.invalidRecord("公钥 SPKI 超过允许长度");
        }
    }

    private static void validatePkcs8(byte[] pkcs8, boolean required) {
        if (pkcs8 == null || pkcs8.length == 0) {
            if (required) {
                throw VaultException.invalidRecord("私钥 PKCS#8 不能为空");
            }
            return;
        }
        if (pkcs8.length > MAX_PKCS8_BYTES) {
            throw VaultException.invalidRecord("私钥 PKCS#8 超过允许长度");
        }
        try {
            VaultCrypto.ensureProvider();
            KeyFactory factory = KeyFactory.getInstance("EC", VaultCrypto.PROVIDER);
            factory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (GeneralSecurityException e) {
            throw VaultException.invalidRecord("私钥 PKCS#8 不是可识别的 SM2 私钥");
        }
    }

    private static void validateNewPassword(char[] password, char[] confirm) {
        if (password == null || password.length == 0) {
            throw VaultException.weakPassword("主口令不能为空。");
        }
        if (password.length < MIN_PASSWORD_CHARS) {
            throw VaultException.weakPassword("主口令至少需要 " + MIN_PASSWORD_CHARS + " 个字符。");
        }
        if (password.length > MAX_PASSWORD_CHARS) {
            throw VaultException.weakPassword("主口令最多 " + MAX_PASSWORD_CHARS + " 个字符。");
        }
        if (!constantTimeEquals(password, confirm)) {
            throw VaultException.passwordMismatch();
        }
    }

    private static String shortKeyId(String keyId) {
        return KeyRecord.shortFingerprint(keyId);
    }

    /** {@link Arrays#equals(char[], char[])} 的常量时间替代实现（口令比较用）。 */
    static boolean constantTimeEquals(char[] a, char[] b) {
        if (a == null || b == null || a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff == 0;
    }
}
