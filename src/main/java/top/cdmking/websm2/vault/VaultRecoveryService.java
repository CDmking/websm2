package top.cdmking.websm2.vault;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * 密钥库备份与恢复（计划 7.2 / 7.5 / 7.7 / 10.4）。
 * <p>
 * 职责边界：
 * <ul>
 *   <li>备份：把当前主文件（仍是主口令加密的 WSK1）原子写到一个用户选择的路径；</li>
 *   <li>预览：解析备份 + 用口令派生 KEK 校验 {@code fileMac}，返回记录数/别名预览/generation，
 *       <b>不替换任何文件、不消费任何对话框选择</b>；</li>
 *   <li>恢复：校验通过后替换主文件；替换前保留现场（外部恢复把旧主文件转 .bak，
 *       本机 .bak 恢复把损坏主文件另存为 {@code .corrupt-<时间戳>} 且保留 .bak）；</li>
 *   <li>恢复后由调用方重新收紧 ACL（{@link VaultStore} 已对新主文件调用）。</li>
 * </ul>
 * 恢复失败时主文件保持原样（写入走临时文件 + 原子替换）。
 */
final class VaultRecoveryService {

    private final VaultStore store;

    VaultRecoveryService(VaultStore store) {
        this.store = store;
    }

    /**
     * 恢复准备结果。
     *
     * @param kek/macKey 口令校验通过后的会话材料；由调用方决定转交给 {@link VaultSession}
     *                   或立即 {@link #wipeSecrets()} 清零
     */
    record Prepared(byte[] bytes, VaultFormat.Contents contents, byte[] kek, byte[] macKey,
                    RestorePreview preview) {

        void wipeSecrets() {
            VaultCrypto.wipe(kek);
            VaultCrypto.wipe(macKey);
        }
    }

    /** 备份当前主文件到目标路径；要求主文件可正常读取。 */
    void backupTo(Path target) {
        VaultFileState state = store.detectFileState();
        switch (state) {
            case OK -> {
                // 继续
            }
            case MISSING -> throw VaultException.notInitialized();
            case BACKUP_ONLY -> throw VaultException.backupOnly();
            case CORRUPT -> throw VaultException.corrupt();
            case NEWER_VERSION -> throw VaultException.newerVersion();
            case IO_ERROR -> throw VaultException.ioError(null);
        }
        byte[] bytes = store.readMainBytes();
        store.writeExternalBackup(target, bytes);
    }

    /** 预览外部备份文件；不替换文件、不消费对话框。 */
    RestorePreview preview(Path file, char[] password, long delayMillis) {
        Prepared prepared = prepareExternal(file, password, delayMillis);
        try {
            return prepared.preview();
        } finally {
            prepared.wipeSecrets();
        }
    }

    /** 校验外部备份并准备恢复材料（不落盘）。 */
    Prepared prepareExternal(Path file, char[] password, long delayMillis) {
        return prepare(file, password, delayMillis, false);
    }

    /** 读取并校验本机 {@code .bak}，准备恢复材料（不落盘）。 */
    Prepared prepareBackup(char[] password, long delayMillis) {
        if (!store.backupExists()) {
            throw VaultException.backupMissing();
        }
        return prepare(store.backupFile(), password, delayMillis, true);
    }

    private Prepared prepare(Path file, char[] password, long delayMillis, boolean embeddedBackup) {
        if (file == null) {
            throw VaultException.restoreInvalid();
        }
        if (!Files.isRegularFile(file)) {
            throw VaultException.restoreInvalid();
        }
        if (password == null || password.length == 0) {
            delay(delayMillis);
            throw VaultException.unlockFailed();
        }
        byte[] bytes;
        try {
            if (Files.size(file) > VaultFormat.MAX_FILE_BYTES) {
                throw VaultException.restoreInvalid();
            }
            bytes = store.readBytes(file);
        } catch (VaultException e) {
            throw e;
        } catch (IOException e) {
            throw embeddedBackup ? VaultException.ioError(e) : VaultException.restoreInvalid();
        }
        VaultFormat.Contents contents;
        try {
            contents = VaultFormat.parse(bytes);
        } catch (VaultFormat.FormatException e) {
            if (e.state() == VaultFileState.NEWER_VERSION) {
                throw VaultException.newerVersion();
            }
            throw embeddedBackup ? VaultException.corrupt() : VaultException.restoreInvalid();
        }
        byte[] kek = null;
        byte[] macKey = null;
        try {
            kek = VaultCrypto.pbkdf2HmacSm3(password, contents.header().kdfSalt(),
                    contents.header().kdfIterations(), VaultCrypto.KEK_BYTES);
            macKey = VaultCrypto.hkdfSm3(kek, contents.header().kdfSalt(),
                    VaultCrypto.HKDF_INFO_MAC, VaultCrypto.MAC_KEY_BYTES);
            if (!VaultFormat.verifyMac(contents, macKey)) {
                delay(delayMillis);
                throw VaultException.unlockFailed();
            }
            String label = embeddedBackup
                    ? "本机备份 " + store.backupFile().getFileName()
                    : file.getFileName().toString();
            RestorePreview preview = buildPreview(file, contents, label);
            return new Prepared(bytes, contents, kek, macKey, preview);
        } catch (RuntimeException e) {
            VaultCrypto.wipe(kek);
            VaultCrypto.wipe(macKey);
            throw e;
        }
    }

    /** 外部备份恢复：旧主文件转 .bak，新文件原子替换主文件。 */
    void installExternal(Prepared prepared) {
        store.installVerifiedBytes(prepared.bytes());
    }

    /** 本机 .bak 恢复：保留 .bak，损坏主文件另存为 .corrupt-<时间戳>。 */
    void installBackup(Prepared prepared) {
        store.installBackupBytesKeepingBackup(prepared.bytes());
    }

    private static RestorePreview buildPreview(Path file, VaultFormat.Contents contents, String label) {
        List<String> aliases = new ArrayList<>();
        for (KeyRecord record : contents.records()) {
            if (aliases.size() >= 8) {
                break;
            }
            aliases.add(record.alias());
        }
        return new RestorePreview(file.getFileName().toString(), contents.records().size(),
                List.copyOf(aliases), contents.header().generation(), label);
    }

    /** 口令错误/文件被篡改时统一延迟，降低暴力尝试速度。 */
    static void delay(long millis) {
        if (millis <= 0) {
            return;
        }
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
