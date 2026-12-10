package top.cdmking.websm2.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 备份、恢复预览与恢复（计划 7.7 / 10.4）。 */
class VaultRecoveryTest {

    private static final String PASSWORD_TEXT = "备份恢复口令-12345";

    @TempDir
    Path directory;

    private Path dataDirectory() {
        return directory.resolve("data");
    }

    private Path main() {
        return dataDirectory().resolve("keyring.wsk");
    }

    private Path backup() {
        return dataDirectory().resolve("keyring.wsk.bak");
    }

    @Test
    void previewRestoreDoesNotModifyVaultAndReportsMetadata() throws Exception {
        VaultService service = seedService();
        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        Path external = directory.resolve("keyring-备份.wsk");
        service.backupTo(external);
        assertTrue(Files.exists(external));
        VaultStore currentStore = new VaultStore(main(), backup());
        assertEquals(VaultFileState.OK, currentStore.detectFileState());
        assertEquals(5L, currentStore.lastHeader().generation());

        byte[] before = Files.readAllBytes(main());
        RestorePreview preview = service.previewRestore(external,
                VaultTestSupport.password(PASSWORD_TEXT));
        assertEquals(2, preview.recordCount());
        assertEquals(5L, preview.generation());
        assertEquals("keyring-备份.wsk", preview.fileName());
        assertEquals(2, preview.aliasPreview().size());
        assertTrue(preview.aliasPreview().contains("甲的密钥"));
        assertArrayEquals(before, Files.readAllBytes(main()));
        assertEquals(5L, service.status().currentGeneration());
        assertNotNull(preview.backupLabel());
    }

    @Test
    void restoreReplacesMainAndKeepsPreviousMainAsBackup() throws Exception {
        VaultService service = seedService();
        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        Path external = directory.resolve("keyring-备份.wsk");
        service.backupTo(external);

        // 修改当前库（generation 6），随后从 generation=5 的备份恢复
        service.updateMeta(service.listKeys().get(0).keyId(), "已改名", null);
        assertEquals(6L, service.status().currentGeneration());
        service.restore(external, VaultTestSupport.password(PASSWORD_TEXT));

        assertTrue(service.isUnlocked(), "恢复成功后应沿用该口令解锁");
        assertEquals(5L, service.status().currentGeneration());
        assertEquals(2, service.status().recordCount());
        assertEquals(2, service.listKeys().size());
        assertEquals("甲的密钥", service.listKeys().stream()
                .filter(record -> record.type() == KeyType.KEYPAIR).findFirst().orElseThrow().alias());

        // 恢复前的当前主文件被保留为 .bak（generation 6）
        assertTrue(Files.exists(backup()));
        VaultStore store = new VaultStore(main(), backup());
        assertEquals(6L, store.readBackupStructure().header().generation());
    }

    @Test
    void wrongPasswordOnPreviewAndRestoreLeavesFileUntouched() throws Exception {
        VaultService service = seedService();
        Path external = directory.resolve("keyring-备份.wsk");
        service.backupTo(external);

        byte[] before = Files.readAllBytes(main());
        top.cdmking.websm2.error.AppException previewError = assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.previewRestore(external, VaultTestSupport.password("错误口令-xxxxx")));
        assertEquals("vault_unlock_failed", previewError.code());
        assertEquals(401, previewError.status());
        assertArrayEquals(before, Files.readAllBytes(main()));

        top.cdmking.websm2.error.AppException restoreError = assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.restore(external, VaultTestSupport.password("错误口令-xxxxx")));
        assertEquals("vault_unlock_failed", restoreError.code());
        assertArrayEquals(before, Files.readAllBytes(main()));
    }

    @Test
    void restoreFromLocalBackupKeepsBackupAndPreservesCorruptMain() throws Exception {
        VaultService service = seedService();
        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        Files.copy(main(), backup());
        // 让当前主文件损坏，模拟 BACKUP_ONLY 场景的手工恢复
        Files.write(main(), new byte[64]);
        RestorePreview preview = service.previewBackupRestore(
                VaultTestSupport.password(PASSWORD_TEXT));
        assertEquals(2, preview.recordCount());
        service.restoreFromBackup(VaultTestSupport.password(PASSWORD_TEXT));

        assertEquals(VaultFileState.OK, new VaultStore(main(), backup()).detectFileState());
        assertTrue(Files.exists(backup()));
        assertEquals(2, service.status().recordCount());
        assertEquals(5L, service.status().currentGeneration());
        assertTrue(service.isUnlocked());

        try (Stream<Path> stream = Files.list(dataDirectory())) {
            assertTrue(stream.anyMatch(path -> path.getFileName().toString()
                    .startsWith("keyring.wsk.corrupt-")), "应保留损坏主文件以便排查");
        }
    }

    @Test
    void restoreRejectsInvalidOrOversizedFiles() throws Exception {
        VaultService service = seedService();
        Path garbage = directory.resolve("garbage.wsk");
        Files.write(garbage, new byte[] {1, 2, 3, 4});
        assertEquals("vault_restore_invalid", assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.restore(garbage, VaultTestSupport.password(PASSWORD_TEXT))).code());

        Path tooLarge = directory.resolve("too-large.wsk");
        byte[] oversized = new byte[VaultFormat.MAX_FILE_BYTES + 1];
        Files.write(tooLarge, oversized);
        assertEquals("vault_restore_invalid", assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.previewRestore(tooLarge, VaultTestSupport.password(PASSWORD_TEXT))).code());

        Path missing = directory.resolve("不存在.wsk");
        assertEquals("vault_restore_invalid", assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.previewRestore(missing, VaultTestSupport.password(PASSWORD_TEXT))).code());
    }

    @Test
    void backupToRejectsVaultPaths() throws Exception {
        VaultService service = seedService();
        assertEquals("vault_invalid_path", assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.backupTo(main())).code());
        assertEquals("vault_invalid_path", assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.backupTo(backup())).code());
        assertEquals("vault_invalid_path", assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.backupTo(directory.resolve("不存在目录/out.wsk"))).code());
    }

    @Test
    void backupWorksWhileLockedBecauseItOnlyCopiesCiphertext() throws Exception {
        VaultService service = seedService();
        assertFalse(service.isUnlocked());
        Path external = directory.resolve("locked-backup.wsk");
        service.backupTo(external);
        assertTrue(Files.exists(external));
        // 备份仍是主口令加密：错误口令预览失败
        assertEquals("vault_unlock_failed", assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.previewRestore(external, VaultTestSupport.password("错误口令-abcd"))).code());
    }

    private VaultService seedService() throws Exception {
        Path mainFile = main();
        Path backupFile = backup();
        VaultTestSupport.seedWith(mainFile, backupFile, VaultTestSupport.password(PASSWORD_TEXT), 5L,
                kek -> List.of(
                        VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                                VaultTestSupport.PKCS8_A, kek, "甲的密钥", TrustState.OWN, 1L),
                        VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B, "乙的公钥",
                                TrustState.TRUSTED, 2L)));
        return VaultTestSupport.service(mainFile, backupFile);
    }
}
