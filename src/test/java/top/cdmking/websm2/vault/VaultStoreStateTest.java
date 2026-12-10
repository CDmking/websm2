package top.cdmking.websm2.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 文件状态机与原子写入（计划 7.2 / 7.3 / 7.5 / 7.7）。 */
class VaultStoreStateTest {

    @TempDir
    Path directory;

    private Path main() {
        return directory.resolve("data/keyring.wsk");
    }

    private Path backup() {
        return directory.resolve("data/keyring.wsk.bak");
    }

    @Test
    void missingWhenNeitherFileExists() {
        VaultStore store = new VaultStore(main(), backup());
        assertEquals(VaultFileState.MISSING, store.detectFileState());
        assertNull(store.lastHeader());
        assertFalse(store.backupExists());
    }

    @Test
    void okAfterValidFileWritten() throws IOException {
        byte[] recordSpki = VaultTestSupport.SPKI_A;
        KeyRecord record = VaultTestSupport.publicRecord(recordSpki, "联系人",
                TrustState.TRUSTED, 1L);
        VaultTestSupport.seed(main(), backup(), VaultTestSupport.password("初始口令-12345"),
                List.of(record), 4L);

        VaultStore store = new VaultStore(main(), backup());
        assertEquals(VaultFileState.OK, store.detectFileState());
        assertNotNull(store.lastHeader());
        assertEquals(4L, store.lastHeader().generation());
        assertEquals(1, store.lastHeader().recordCount());
        assertFalse(store.backupExists());
    }

    @Test
    void corruptWhenFileIsGarbage() throws IOException {
        Files.createDirectories(main().getParent());
        Files.write(main(), new byte[256]);
        VaultStore store = new VaultStore(main(), backup());
        assertEquals(VaultFileState.CORRUPT, store.detectFileState());
    }

    @Test
    void backupOnlyWhenMainMissingButBackupReadable() throws IOException {
        FilePair pair = seedVault(2);
        Files.copy(pair.main(), pair.backup());
        Files.delete(pair.main());

        VaultStore store = new VaultStore(pair.main(), pair.backup());
        assertEquals(VaultFileState.BACKUP_ONLY, store.detectFileState());
        assertEquals(2, store.lastHeader().recordCount());
        assertEquals(5L, store.lastHeader().generation());
    }

    @Test
    void newerVersionIsNotTreatedAsCorrupt() throws IOException {
        FilePair pair = seedVault(1);
        byte[] raw = Files.readAllBytes(pair.main());
        raw[4] = 0x02;
        Files.write(pair.main(), raw);

        VaultStore store = new VaultStore(pair.main(), pair.backup());
        assertEquals(VaultFileState.NEWER_VERSION, store.detectFileState());
    }

    @Test
    void ioErrorWhenMainCannotBeReadAsFile() throws IOException {
        Files.createDirectories(main());
        VaultStore store = new VaultStore(main(), backup());
        assertEquals(VaultFileState.IO_ERROR, store.detectFileState());
    }

    @Test
    void atomicReplaceKeepsPreviousFileAsBackup() throws IOException {
        FilePair pair = seedVault(1);

        VaultStore store = new VaultStore(pair.main(), pair.backup());
        VaultFormat.Contents current = store.readMainStructure();
        KeyRecord extra = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B, "第二人",
                TrustState.UNVERIFIED, 2L);
        List<KeyRecord> records = List.of(current.records().get(0), extra);
        VaultFormat.Header next = new VaultFormat.Header(VaultFormat.CURRENT_VERSION,
                VaultFormat.FLAG_HAS_MAC, VaultFormat.KDF_ALG_PBKDF2_HMAC_SM3,
                current.header().kdfIterations(), current.header().kdfSalt(),
                current.header().generation() + 1, 2);
        // 用与解锁相同的口令派生 macKey（结构写入测试直接按已知 KEK 计算）
        byte[] kek = VaultTestSupport.kek(VaultTestSupport.password("初始口令-12345"),
                current.header().kdfSalt(), current.header().kdfIterations());
        byte[] macKey = VaultCrypto.hkdfSm3(kek, current.header().kdfSalt(),
                VaultCrypto.HKDF_INFO_MAC, VaultCrypto.MAC_KEY_BYTES);
        try {
            store.writeMain(next, records, macKey);
        } finally {
            VaultCrypto.wipe(kek);
            VaultCrypto.wipe(macKey);
        }

        assertTrue(Files.exists(pair.backup()));
        VaultFormat.Contents backupContents = store.readBackupStructure();
        assertEquals(5L, backupContents.header().generation());
        assertEquals(1, backupContents.header().recordCount());
        assertEquals(6L, store.readMainStructure().header().generation());
        assertEquals(2, store.readMainStructure().records().size());
        assertArrayEquals(backupContents.structureHash(),
                store.readBackupStructure().structureHash());
    }

    @Test
    void staleTempFilesAreCleanedOnFirstDetection() throws IOException {
        FilePair pair = seedVault(1);
        Path stale = pair.main().resolveSibling(pair.main().getFileName() + ".tmp-残留");
        Files.write(stale, new byte[] {1, 2, 3});
        VaultStore store = new VaultStore(pair.main(), pair.backup());
        store.detectFileState();
        assertFalse(Files.exists(stale));
    }

    @Test
    void readMainBytesRejectsOversizedFile() throws IOException {
        Files.createDirectories(main().getParent());
        byte[] oversized = new byte[VaultFormat.MAX_FILE_BYTES + 1];
        Files.write(main(), oversized);
        VaultStore store = new VaultStore(main(), backup());
        assertEquals(VaultFileState.CORRUPT, store.detectFileState());
    }

    // ---- 辅助 ----

    private record FilePair(Path main, Path backup) {
    }

    private FilePair seedVault(int recordCount) throws IOException {
        Path mainFile = main();
        Path backupFile = backup();
        VaultTestSupport.seedWith(mainFile, backupFile,
                VaultTestSupport.password("初始口令-12345"), 5L, kek -> {
                    KeyRecord first = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                            VaultTestSupport.PKCS8_A, kek, "我的密钥", TrustState.OWN, 1L);
                    KeyRecord second = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B,
                            "联系人", TrustState.TRUSTED, 2L);
                    return recordCount >= 2 ? List.of(first, second) : List.of(first);
                });
        return new FilePair(mainFile, backupFile);
    }
}
