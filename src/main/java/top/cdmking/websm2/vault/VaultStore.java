package top.cdmking.websm2.vault;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;

/**
 * 密钥库文件读写与原子替换（计划 7.2 / 7.5 / 7.7）。
 * <p>
 * 写库顺序严格为：写临时文件 → fsync → 校验新文件的 {@code structureHash}/{@code fileMac}
 * → 旧主文件转 {@code .bak} → {@code ATOMIC_MOVE}。任一步失败都保留旧主文件。
 * <p>
 * 数据目录内的文件在创建后尝试收紧 ACL；由于 {@code windows.AclService} 由 W3 实现，
 * 本类通过反射调用，未实现或调用失败时不阻断密钥库功能，只记录日志（W3 落地后自动生效）。
 */
public final class VaultStore {

    private static final Logger log = LoggerFactory.getLogger(VaultStore.class);

    /** 写盘/安装串行化，防止两个写入交叉。 */
    private final ReentrantLock ioLock = new ReentrantLock(true);
    private final Path mainFile;
    private final Path backupFile;

    private volatile Snapshot cache;
    private volatile boolean tempFilesCleaned;
    private volatile long lastKnownGeneration = -1;

    /** 文件状态检测缓存键：路径 + 大小 + 修改时间。 */
    private record Signature(Path path, long size, long modifiedMillis) {
    }

    /** 检测结果：状态 + 结构头（可读时为非 null）。 */
    private record Snapshot(Signature signature, VaultFileState state, VaultFormat.Header header) {
    }

    public VaultStore(Path mainFile, Path backupFile) {
        if (mainFile == null || backupFile == null) {
            throw new IllegalArgumentException("密钥库主文件与备份路径不能为空");
        }
        this.mainFile = mainFile.toAbsolutePath().normalize();
        this.backupFile = backupFile.toAbsolutePath().normalize();
        if (this.mainFile.equals(this.backupFile)) {
            throw new IllegalArgumentException("密钥库主文件与备份路径不能相同");
        }
    }

    public Path mainFile() {
        return mainFile;
    }

    public Path backupFile() {
        return backupFile;
    }

    public boolean mainExists() {
        return Files.exists(mainFile);
    }

    public boolean backupExists() {
        return Files.exists(backupFile);
    }

    // ---- 状态检测 ----

    /**
     * 探测文件状态（只校验结构与 {@code structureHash}，不验 MAC、不需要口令）。
     * <p>
     * 同一 (大小, 修改时间) 的重复探测走缓存，避免每次 {@code /api/vault/status} 都重新解析。
     */
    public VaultFileState detectFileState() {
        return snapshot().state();
    }

    /** 最近一次探测到的文件头；MISSING/CORRUPT/IO_ERROR 时为 null。 */
    public VaultFormat.Header lastHeader() {
        Snapshot snapshot = snapshot();
        return snapshot.header();
    }

    private Snapshot snapshot() {
        cleanupTempFilesOnce();
        Path probe;
        if (Files.exists(mainFile)) {
            probe = mainFile;
        } else if (Files.exists(backupFile)) {
            probe = backupFile;
        } else {
            return new Snapshot(null, VaultFileState.MISSING, null);
        }
        Signature signature;
        try {
            signature = new Signature(probe, Files.size(probe), Files.getLastModifiedTime(probe).toMillis());
        } catch (IOException e) {
            log.warn("无法读取密钥库文件属性：{}", e.getMessage());
            return new Snapshot(null, VaultFileState.IO_ERROR, null);
        }
        Snapshot cached = cache;
        if (cached != null && signature.equals(cached.signature())
                && cached.state() != VaultFileState.IO_ERROR) {
            warnOnRollback(cached.header());
            return cached;
        }
        if (signature.size() > VaultFormat.MAX_FILE_BYTES) {
            Snapshot tooLarge = new Snapshot(signature, VaultFileState.CORRUPT, null);
            cache = tooLarge;
            return tooLarge;
        }
        Snapshot fresh;
        try {
            byte[] raw = readBytes(probe);
            VaultFormat.Contents contents = VaultFormat.parse(raw);
            VaultFileState state = probe.equals(mainFile) ? VaultFileState.OK : VaultFileState.BACKUP_ONLY;
            fresh = new Snapshot(signature, state, contents.header());
        } catch (VaultFormat.FormatException e) {
            fresh = new Snapshot(signature, e.state(), null);
        } catch (IOException e) {
            log.warn("读取密钥库文件失败：{}", e.getMessage());
            fresh = new Snapshot(signature, VaultFileState.IO_ERROR, null);
        } catch (RuntimeException e) {
            fresh = new Snapshot(signature, VaultFileState.CORRUPT, null);
        }
        cache = fresh;
        warnOnRollback(fresh.header());
        return fresh;
    }

    private void warnOnRollback(VaultFormat.Header header) {
        if (header == null) {
            return;
        }
        long known = lastKnownGeneration;
        if (known >= 0 && header.generation() < known) {
            log.warn("检测到密钥库 generation 回滚：上次 {}，当前 {}", known, header.generation());
        }
        lastKnownGeneration = Math.max(known, header.generation());
    }

    private void invalidateCache() {
        cache = null;
    }

    // ---- 结构读取 ----

    /** 读取主文件结构；状态不 OK 时抛出对应错误。 */
    public VaultFormat.Contents readMainStructure() {
        if (!Files.exists(mainFile)) {
            if (!Files.exists(backupFile)) {
                throw VaultException.notInitialized();
            }
            throw stateExceptionForBackupOnly();
        }
        return readStructure(mainFile);
    }

    /** 读取 .bak 结构；不存在时抛「没有可用备份」。 */
    public VaultFormat.Contents readBackupStructure() {
        if (!Files.exists(backupFile)) {
            throw VaultException.backupMissing();
        }
        return readStructure(backupFile);
    }

    private VaultFormat.Contents readStructure(Path file) {
        try {
            byte[] raw = readBytes(file);
            return VaultFormat.parse(raw);
        } catch (VaultFormat.FormatException e) {
            if (e.state() == VaultFileState.NEWER_VERSION) {
                throw VaultException.newerVersion();
            }
            throw VaultException.corrupt();
        } catch (IOException e) {
            throw VaultException.ioError(e);
        } catch (RuntimeException e) {
            throw VaultException.corrupt();
        }
    }

    private VaultException stateExceptionForBackupOnly() {
        try {
            VaultFormat.Contents backup = readBackupStructure();
            log.debug("仅找到备份密钥库，记录数={}", backup.header().recordCount());
            return VaultException.backupOnly();
        } catch (VaultException e) {
            return "vault_newer_version".equals(e.code()) ? e : VaultException.corrupt();
        }
    }

    /** 读取主文件原始字节（写入备份/恢复时使用）。 */
    public byte[] readMainBytes() {
        if (!Files.exists(mainFile)) {
            if (!Files.exists(backupFile)) {
                throw VaultException.notInitialized();
            }
            throw VaultException.backupOnly();
        }
        try {
            return readBytes(mainFile);
        } catch (IOException e) {
            throw VaultException.ioError(e);
        }
    }

    /** 读取 .bak 原始字节。 */
    public byte[] readBackupBytes() {
        if (!Files.exists(backupFile)) {
            throw VaultException.backupMissing();
        }
        try {
            return readBytes(backupFile);
        } catch (IOException e) {
            throw VaultException.ioError(e);
        }
    }

    /** 读取任意 WSK 文件的字节；先校验大小上限，再读入内存。 */
    public byte[] readBytes(Path file) throws IOException {
        long size = Files.size(file);
        if (size > VaultFormat.MAX_FILE_BYTES) {
            throw new IOException("文件超过 16 MiB 上限");
        }
        byte[] bytes = Files.readAllBytes(file);
        if (bytes.length > VaultFormat.MAX_FILE_BYTES) {
            throw new IOException("文件超过 16 MiB 上限");
        }
        return bytes;
    }

    // ---- 写入 ----

    /**
     * 把记录编码为新的 WSK1 文件并原子安装为主文件（旧主文件转 .bak）。
     * <p>
     * 写盘前与写临时文件后都重新校验 structureHash/fileMac；只有校验通过才替换主文件。
     */
    public void writeMain(VaultFormat.Header header, List<KeyRecord> records, byte[] macKey) {
        ioLock.lock();
        try {
            byte[] encoded = VaultFormat.encode(header, records, macKey);
            verifyEncoded(encoded, macKey);
            Path temporary = writeTemporary(encoded);
            try {
                verifyFile(temporary, macKey);
                backupCurrentMain();
                moveAtomic(temporary, mainFile);
                applyAcl(mainFile);
                warnOnRollback(header);
                invalidateCache();
            } catch (IOException e) {
                throw e;
            } finally {
                deleteQuietly(temporary);
            }
        } catch (IOException e) {
            throw VaultException.ioError(e);
        } finally {
            ioLock.unlock();
        }
    }

    /** 恢复外部备份：当前主文件先转 .bak，再把已校验的新文件原子安装为主文件。 */
    public byte[] installVerifiedBytes(byte[] verifiedBytes) {
        ioLock.lock();
        try {
            VaultFormat.Contents contents = VaultFormat.parse(verifiedBytes);
            Path temporary = writeTemporary(verifiedBytes);
            try {
                verifyFile(temporary, null);
                backupCurrentMain();
                moveAtomic(temporary, mainFile);
                applyAcl(mainFile);
                warnOnRollback(contents.header());
                invalidateCache();
                return verifiedBytes;
            } finally {
                deleteQuietly(temporary);
            }
        } catch (VaultFormat.FormatException e) {
            throw e.state() == VaultFileState.NEWER_VERSION
                    ? VaultException.newerVersion() : VaultException.restoreInvalid();
        } catch (IOException e) {
            throw VaultException.ioError(e);
        } finally {
            ioLock.unlock();
        }
    }

    /**
     * 从本机 .bak 恢复：保留 .bak，把当前损坏主文件另存为 {@code keyring.wsk.corrupt-<时间戳>}。
     */
    public void installBackupBytesKeepingBackup(byte[] verifiedBytes) {
        ioLock.lock();
        try {
            VaultFormat.Contents contents = VaultFormat.parse(verifiedBytes);
            Path temporary = writeTemporary(verifiedBytes);
            try {
                verifyFile(temporary, null);
                preserveCorruptMain();
                moveAtomic(temporary, mainFile);
                applyAcl(mainFile);
                warnOnRollback(contents.header());
                invalidateCache();
            } finally {
                deleteQuietly(temporary);
            }
        } catch (VaultFormat.FormatException e) {
            throw e.state() == VaultFileState.NEWER_VERSION
                    ? VaultException.newerVersion() : VaultException.restoreInvalid();
        } catch (IOException e) {
            throw VaultException.ioError(e);
        } finally {
            ioLock.unlock();
        }
    }

    /** 备份到用户选择的路径（覆盖由保存框确认）；不在目标旁保留另一份副本。 */
    public void writeExternalBackup(Path target, byte[] bytes) {
        if (target == null) {
            throw VaultException.invalidPath("备份目标不能为空");
        }
        Path absolute = target.toAbsolutePath().normalize();
        if (absolute.equals(mainFile) || absolute.equals(backupFile)) {
            throw VaultException.invalidPath("备份目标不能是密钥库主文件或 .bak");
        }
        Path parent = absolute.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            throw VaultException.invalidPath("备份目标目录不存在");
        }
        Path temporary = parent.resolve(absolute.getFileName() + ".tmp-" + UUID.randomUUID());
        ioLock.lock();
        try {
            writeBytesWithFsync(temporary, bytes);
            applyAcl(temporary);
            moveAtomic(temporary, absolute);
            applyAcl(absolute);
        } catch (IOException e) {
            throw VaultException.ioError(e);
        } finally {
            deleteQuietly(temporary);
            ioLock.unlock();
        }
    }

    // ---- 内部写入步骤 ----

    private Path writeTemporary(byte[] bytes) throws IOException {
        Path parent = mainFile.getParent();
        if (parent == null) {
            throw new IOException("密钥库路径缺少父目录");
        }
        Files.createDirectories(parent);
        Path temporary = parent.resolve(mainFile.getFileName() + ".tmp-" + UUID.randomUUID());
        writeBytesWithFsync(temporary, bytes);
        applyAcl(temporary);
        return temporary;
    }

    private static void writeBytesWithFsync(Path file, byte[] bytes) throws IOException {
        Files.write(file, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        force(file);
    }

    private static void force(Path file) throws IOException {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.WRITE)) {
            channel.force(true);
        }
    }

    private static void moveAtomic(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private void backupCurrentMain() throws IOException {
        if (!Files.exists(mainFile)) {
            return;
        }
        Files.copy(mainFile, backupFile, StandardCopyOption.REPLACE_EXISTING);
        force(backupFile);
        applyAcl(backupFile);
    }

    private void preserveCorruptMain() throws IOException {
        if (!Files.exists(mainFile)) {
            return;
        }
        String stamp = Instant.now().toString().replace(':', '-').replace('.', '-');
        Path preserved = mainFile.resolveSibling(mainFile.getFileName() + ".corrupt-" + stamp);
        Files.copy(mainFile, preserved, StandardCopyOption.REPLACE_EXISTING);
        force(preserved);
        applyAcl(preserved);
        log.warn("已保留损坏的密钥库文件：{}", preserved.getFileName());
    }

    private static void verifyEncoded(byte[] encoded, byte[] macKey) {
        try {
            VaultFormat.Contents contents = VaultFormat.parse(encoded);
            if (!VaultFormat.verifyMac(contents, macKey)) {
                throw new IllegalStateException("新密钥库文件 MAC 校验失败");
            }
        } catch (VaultFormat.FormatException e) {
            throw new IllegalStateException("新密钥库文件结构校验失败：" + e.getMessage(), e);
        }
    }

    /** 校验临时文件；{@code macKey} 为 null 时只做结构校验（恢复场景已由恢复服务验过 MAC）。 */
    private void verifyFile(Path file, byte[] macKey) throws IOException {
        byte[] bytes = readBytes(file);
        VaultFormat.Contents contents;
        try {
            contents = VaultFormat.parse(bytes);
        } catch (VaultFormat.FormatException e) {
            throw new IOException("临时密钥库结构校验失败", e);
        }
        if (macKey != null && !VaultFormat.verifyMac(contents, macKey)) {
            throw new IOException("临时密钥库 MAC 校验失败");
        }
    }

    // ---- 临时文件清理 / ACL ----

    private void cleanupTempFilesOnce() {
        if (tempFilesCleaned) {
            return;
        }
        synchronized (this) {
            if (tempFilesCleaned) {
                return;
            }
            tempFilesCleaned = true;
        }
        Path parent = mainFile.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            return;
        }
        String prefix = mainFile.getFileName() + ".tmp-";
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(parent)) {
            for (Path path : stream) {
                if (path.getFileName().toString().startsWith(prefix) && Files.isRegularFile(path)) {
                    deleteQuietly(path);
                }
            }
        } catch (IOException e) {
            log.debug("清理密钥库临时文件失败：{}", e.getMessage());
        }
    }

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // 临时文件清理失败不影响正确性：下次启动会再次尝试。
        }
    }

    /**
     * 通过反射调用 W3 的 {@code windows.AclService#restrictToCurrentUser(Path)}，
     * 避免 W2 在编译期依赖尚未实现的 W3 代码；失败只记录日志，不改变密钥库语义。
     */
    public static void applyAcl(Path path) {
        try {
            Class<?> aclService = Class.forName("top.cdmking.websm2.windows.AclService");
            Method restrict = aclService.getMethod("restrictToCurrentUser", Path.class);
            Object result = restrict.invoke(null, path);
            if (Boolean.FALSE.equals(result)) {
                log.warn("无法把文件权限收紧到当前用户：{}（在 FAT32/网络共享上属已知限制）", path.getFileName());
            }
        } catch (ClassNotFoundException | NoSuchMethodException e) {
            log.debug("windows.AclService 尚未实现，跳过 ACL 收紧：{}", path.getFileName());
        } catch (Throwable t) {
            Throwable cause = t.getCause() == null ? t : t.getCause();
            log.warn("收紧文件 ACL 失败：{}（{}）", path.getFileName(), cause.getClass().getSimpleName());
        }
    }
}
