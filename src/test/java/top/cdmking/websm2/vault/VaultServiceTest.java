package top.cdmking.websm2.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.crypto.KeyLookup;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Signature;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** VaultService 生命周期、状态机、会话、并发与密钥记录操作（计划 7.5 / 7.6 / 10.4 / 10.5）。 */
class VaultServiceTest {

    private static final String PASSWORD_TEXT = "初始口令-12345";
    private static final String NEW_PASSWORD_TEXT = "更换后的口令-67890";

    @TempDir
    Path directory;

    private Path main() {
        return directory.resolve("data/keyring.wsk");
    }

    private Path backup() {
        return directory.resolve("data/keyring.wsk.bak");
    }

    private VaultService service() {
        return VaultTestSupport.service(main(), backup());
    }

    @Test
    void initializesEmptyVaultThenSupportsLockAndUnlock() {
        VaultService service = service();
        assertEquals(VaultFileState.MISSING, service.status().fileState());
        assertEquals(VaultSessionState.UNINITIALIZED, service.status().sessionState());
        assertEquals(0, service.status().recordCount());

        service.init(VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT));
        VaultStatus afterInit = service.status();
        assertEquals(VaultFileState.OK, afterInit.fileState());
        assertEquals(VaultSessionState.UNLOCKED, afterInit.sessionState());
        assertEquals(0, afterInit.recordCount());
        assertEquals(1L, afterInit.currentGeneration());
        assertEquals("data/keyring.wsk", afterInit.keyringLabel());
        assertTrue(afterInit.autoLockSeconds() >= 300);

        service.lock();
        assertEquals(VaultSessionState.LOCKED, service.status().sessionState());
        assertEquals(VaultFileState.OK, service.status().fileState());

        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        assertEquals(VaultSessionState.UNLOCKED, service.status().sessionState());
        assertEquals(VaultSessionState.UNLOCKED, VaultSessionState.valueOf(
                service.status().sessionState().name()));
    }

    @Test
    void initOnlyAllowedWhenMissing() throws Exception {
        VaultService service = service();
        service.init(VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT));
        top.cdmking.websm2.error.AppException conflict = assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.init(VaultTestSupport.password("另一个口令-abcde"),
                        VaultTestSupport.password("另一个口令-abcde")));
        assertEquals(409, conflict.status());
        assertEquals("vault_already_initialized", conflict.code());
    }

    @Test
    void initRejectedForCorruptAndBackupOnlyStates() throws Exception {
        VaultTestSupport.seed(main(), backup(), VaultTestSupport.password(PASSWORD_TEXT),
                List.of(VaultTestSupport.publicRecord(VaultTestSupport.SPKI_A, "联系人",
                        TrustState.UNVERIFIED, 1L)), 3L);
        Files.write(main(), new byte[128]);

        VaultService corruptService = service();
        assertEquals(VaultFileState.CORRUPT, corruptService.status().fileState());
        top.cdmking.websm2.error.AppException corrupt = assertThrows(
                top.cdmking.websm2.error.AppException.class, () -> corruptService.init(
                        VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT)));
        assertEquals("vault_corrupt", corrupt.code());

        Files.delete(main());
        VaultTestSupport.seed(backup(), backup().resolveSibling("unused.bak"),
                VaultTestSupport.password(PASSWORD_TEXT),
                List.of(VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B, "联系人",
                        TrustState.UNVERIFIED, 2L)), 4L);
        VaultService backupOnlyService = service();
        assertEquals(VaultFileState.BACKUP_ONLY, backupOnlyService.status().fileState());
        top.cdmking.websm2.error.AppException backupOnly = assertThrows(
                top.cdmking.websm2.error.AppException.class, () -> backupOnlyService.init(
                        VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT)));
        assertEquals("vault_backup_only", backupOnly.code());
    }

    @Test
    void weakOrMismatchedPasswordRejected() throws Exception {
        VaultService service = service();
        assertEquals("invalid_password", assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.init(VaultTestSupport.password("短口令"), VaultTestSupport.password("短口令")))
                .code());
        assertEquals("password_mismatch", assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.init(VaultTestSupport.password("abcdefgh11"),
                        VaultTestSupport.password("abcdefgh12"))).code());
        // 空口令不能解锁（且延迟 1 秒）
        VaultTestSupport.seed(main(), backup(), VaultTestSupport.password(PASSWORD_TEXT),
                List.of(), 1L);
        VaultService other = VaultTestSupport.service(main(), backup(), Duration.ofMinutes(15), 100L);
        assertEquals("vault_unlock_failed", assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> other.unlock(new char[0])).code());
    }

    @Test
    void wrongPasswordReturnsUniformErrorAfterDelay() throws Exception {
        KeyPairData data = seedVault(1);
        VaultService service = VaultTestSupport.service(data.main(), data.backup(),
                Duration.ofMinutes(15), 200L);
        long started = System.currentTimeMillis();
        top.cdmking.websm2.error.AppException error = assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.unlock(VaultTestSupport.password("错误的口令-xxxx")));
        long elapsed = System.currentTimeMillis() - started;
        assertEquals(401, error.status());
        assertEquals("vault_unlock_failed", error.code());
        assertTrue(elapsed >= 170, "解锁失败应至少延迟约 200ms，实际 " + elapsed + "ms");
        assertFalse(service.isUnlocked());
        assertEquals(VaultFileState.OK, service.status().fileState());

        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        assertTrue(service.isUnlocked());
    }

    @Test
    void lockedOperationsReturn423() throws Exception {
        KeyPairData data = seedVault(1);
        VaultService service = VaultTestSupport.service(data.main(), data.backup());
        assertEquals(VaultSessionState.LOCKED, service.status().sessionState());

        assertEquals(423, assertThrows(top.cdmking.websm2.error.AppException.class,
                service::listKeys).status());
        assertEquals(423, assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.updateMeta("00", "别名", "")).status());
        assertEquals(423, assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.importPublic(VaultTestSupport.SPKI_A, "新联系人", "", TrustState.TRUSTED))
                .status());
        assertEquals(423, assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.byKeyId("00")).status());
    }

    @Test
    void statusReflectsRecordCountAndGeneration() throws Exception {
        KeyPairData data = seedVault(2);
        VaultService service = VaultTestSupport.service(data.main(), data.backup());
        VaultStatus lockedStatus = service.status();
        assertEquals(VaultFileState.OK, lockedStatus.fileState());
        assertEquals(VaultSessionState.LOCKED, lockedStatus.sessionState());
        assertEquals(2, lockedStatus.recordCount());
        assertEquals(5L, lockedStatus.currentGeneration());
        assertFalse(lockedStatus.backupAvailable());

        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        VaultStatus unlockedStatus = service.status();
        assertEquals(2, unlockedStatus.recordCount());
        assertEquals(5L, unlockedStatus.currentGeneration());
        assertEquals(VaultSessionState.UNLOCKED, unlockedStatus.sessionState());
        assertTrue(unlockedStatus.autoLockRemainingSeconds() > 0);
    }

    @Test
    void updateMetaEnforcesUniqueAliasAndAdvancesGeneration() throws Exception {
        KeyPairData data = seedVault(2);
        VaultService service = VaultTestSupport.service(data.main(), data.backup());
        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        List<KeyRecord> before = service.listKeys();
        assertEquals(2, before.size());

        service.updateMeta(before.get(0).keyId(), "甲改名", "新的备注");
        KeyRecord updated = service.listKeys().stream()
                .filter(record -> record.keyId().equals(before.get(0).keyId()))
                .findFirst().orElseThrow();
        assertEquals("甲改名", updated.alias());
        assertEquals("新的备注", updated.note());
        assertEquals(6L, service.status().currentGeneration());

        top.cdmking.websm2.error.AppException conflict = assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.updateMeta(before.get(0).keyId(), before.get(1).alias(), null));
        assertEquals("key_alias_conflict", conflict.code());
        assertEquals(409, conflict.status());

        service.updateMeta(before.get(0).keyId(), null, "只改备注");
        assertEquals("只改备注", service.listKeys().stream()
                .filter(record -> record.keyId().equals(before.get(0).keyId()))
                .findFirst().orElseThrow().note());
    }

    @Test
    void deleteAdvancesGenerationAndRemovesRecord() throws Exception {
        KeyPairData data = seedVault(2);
        VaultService service = VaultTestSupport.service(data.main(), data.backup());
        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        List<KeyRecord> records = service.listKeys();
        service.delete(records.get(0).keyId());
        assertEquals(1, service.listKeys().size());
        assertEquals(6L, service.status().currentGeneration());
        assertEquals(404, assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.delete(records.get(0).keyId())).status());
    }

    @Test
    void changePasswordRewrapsPrivateKeysAndKeepsOldBackupOnOldPassword() throws Exception {
        KeyPairData data = seedVault(2);
        VaultService service = VaultTestSupport.service(data.main(), data.backup());
        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        byte[] pkcs8Before = service.privateKeyPkcs8(data.firstKeyId());
        try {
            assertArrayEquals(VaultTestSupport.PKCS8_A, SpkiCanonicalizer.canonicalPkcs8(pkcs8Before));
        } finally {
            VaultCrypto.wipe(pkcs8Before);
        }
        char[] newPassword = VaultTestSupport.password(NEW_PASSWORD_TEXT);
        service.changePassword(VaultTestSupport.password(PASSWORD_TEXT),
                newPassword, VaultTestSupport.password(NEW_PASSWORD_TEXT));

        assertEquals(6L, service.status().currentGeneration());
        assertTrue(service.isUnlocked());
        assertEquals(2, service.listKeys().size());

        // 旧备份仍用旧口令（计划 7.4 / 7.7 的 UI 提示依据）
        service.lock();
        RestorePreview backupPreview = service.previewRestore(backup(),
                VaultTestSupport.password(PASSWORD_TEXT));
        assertEquals(2, backupPreview.recordCount());
        assertEquals(5L, backupPreview.generation());

        // 新文件用新口令可解锁，旧口令失败
        VaultService reopened = VaultTestSupport.service(data.main(), data.backup());
        assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> reopened.unlock(VaultTestSupport.password(PASSWORD_TEXT)));
        reopened.unlock(VaultTestSupport.password(NEW_PASSWORD_TEXT));
        assertTrue(reopened.isUnlocked());

        // 私钥仍可用：签名/验签
        KeyMaterial material = reopened.byKeyId(data.firstKeyId());
        assertNotNull(material);
        assertTrue(material.hasPrivateKey());
        assertTrue(signAndVerify(material.publicKey(), material.privateKey()));

        // 口令数组被清零（best-effort）
        assertArrayEquals(new char[newPassword.length], newPassword);
    }

    @Test
    void importPublicThenTrustAndDelete() throws Exception {
        VaultService service = service();
        service.init(VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT));
        KeyRecord imported = service.importPublic(VaultTestSupport.SPKI_A, "张三", "同事公钥",
                TrustState.TRUSTED);
        assertEquals(KeyType.PUBLIC, imported.type());
        assertEquals(TrustState.TRUSTED, imported.trust());
        assertFalse(imported.hasPrivateKey());
        assertEquals(1, service.listKeys().size());
        assertNotNull(service.trustedForVerify(imported.keyId()));
        assertNotNull(service.byKeyId(imported.keyId()));
        assertNull(service.byKeyId(imported.keyId()).privateKey());

        // 重复导入同一公钥：不自动降级信任，仅更新别名/备注
        KeyRecord updated = service.importPublic(VaultTestSupport.SPKI_A, "张三（同事）", "新备注",
                TrustState.UNVERIFIED);
        assertEquals(imported.recordId(), updated.recordId());
        assertEquals("张三（同事）", updated.alias());
        assertEquals(TrustState.TRUSTED, updated.trust());

        service.setTrust(imported.keyId(), false);
        assertEquals(TrustState.UNVERIFIED, service.listKeys().get(0).trust());
        assertNull(service.trustedForVerify(imported.keyId()));
        service.setTrust(imported.keyId(), true);
        assertNotNull(service.trustedForVerify(imported.keyId()));

        // OWN 不能出现在公钥导入里
        assertEquals("vault_invalid_record", assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.importPublic(VaultTestSupport.SPKI_B, "李四", "",
                        TrustState.OWN)).code());

        service.delete(imported.keyId());
        assertEquals(0, service.listKeys().size());
    }

    @Test
    void generateUsesDefaultAliasesAndProducesUsableKeys() throws Exception {
        VaultService service = service();
        service.init(VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT));

        KeyRecord first = service.generate(null);
        assertEquals("我的密钥", first.alias());
        assertEquals(KeyType.KEYPAIR, first.type());
        assertEquals(TrustState.OWN, first.trust());
        assertTrue(first.hasPrivateKey());
        assertEquals(91, first.spki().length);
        KeyMaterial material = service.byKeyId(first.keyId());
        assertNotNull(material);
        assertTrue(signAndVerify(material.publicKey(), material.privateKey()));

        KeyRecord second = service.generate(null);
        assertEquals("我的密钥 2", second.alias());
        assertFalse(first.keyId().equals(second.keyId()));
        assertEquals(2, service.listKeys().size());
        assertEquals(3L, service.status().currentGeneration());

        // 指定别名生效，重复别名冲突
        KeyRecord third = service.generate("工作密钥");
        assertEquals("工作密钥", third.alias());
        assertEquals("key_alias_conflict", assertThrows(
                top.cdmking.websm2.error.AppException.class,
                () -> service.generate("工作密钥")).code());
    }

    @Test
    void concurrentMutationsAreSerializedAndVaultStillLoadable() throws Exception {
        VaultService service = service();
        service.init(VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT));
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(3);
        try {
            java.util.concurrent.CountDownLatch start = new java.util.concurrent.CountDownLatch(1);
            List<java.util.concurrent.Future<?>> futures = new java.util.ArrayList<>();
            for (String alias : List.of("并发甲", "并发乙", "并发丙")) {
                futures.add(pool.submit(() -> {
                    start.await();
                    return service.generate(alias);
                }));
            }
            start.countDown();
            for (java.util.concurrent.Future<?> future : futures) {
                future.get(30, java.util.concurrent.TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(3, service.listKeys().size());
        assertEquals(4L, service.status().currentGeneration());

        // 落盘文件仍可被重新加载，且无丢记录
        service.lock();
        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        assertEquals(3, service.listKeys().size());
        assertTrue(service.listKeys().stream().allMatch(record -> record.hasPrivateKey()));
    }

    @Test
    void importPairUpgradesExistingPublicRecordAndRejectsDuplicates() throws Exception {
        VaultService service = service();
        service.init(VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT));
        KeyRecord importedPublic = service.importPublic(VaultTestSupport.SPKI_A, "同事公钥", "备注",
                TrustState.TRUSTED);
        java.util.UUID originalRecordId = importedPublic.recordId();

        KeyRecord pair = service.importPair(VaultTestSupport.SPKI_A, VaultTestSupport.PKCS8_A,
                "忽略的别名", "忽略的备注");
        assertEquals(KeyType.KEYPAIR, pair.type());
        assertEquals(TrustState.OWN, pair.trust());
        assertEquals(originalRecordId, pair.recordId());
        assertEquals("同事公钥", pair.alias());
        assertEquals("备注", pair.note());
        assertTrue(pair.hasPrivateKey());
        assertEquals(1, service.listKeys().size());

        KeyMaterial material = service.byKeyId(pair.keyId());
        assertNotNull(material);
        assertTrue(signAndVerify(material.publicKey(), material.privateKey()));

        assertEquals(409, assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.importPair(VaultTestSupport.SPKI_A, VaultTestSupport.PKCS8_A,
                        "再来一次", "")).status());

        assertEquals("vault_invalid_record", assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.importPair(VaultTestSupport.SPKI_B, VaultCrypto.randomBytes(31),
                        "坏密钥", "")).code());
    }

    @Test
    void autoLockLocksAfterIdleAndTaskPausesIt() throws Exception {
        VaultService service = VaultTestSupport.service(main(), backup(), Duration.ofSeconds(1), 0L);
        service.init(VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT));
        assertTrue(service.isUnlocked());
        Thread.sleep(2500);
        assertFalse(service.isUnlocked(), "空闲超过 1 秒后应自动锁定");
        assertEquals(423, assertThrows(top.cdmking.websm2.error.AppException.class,
                service::listKeys).status());

        VaultService second = VaultTestSupport.service(directory.resolve("data/second.wsk"),
                directory.resolve("data/second.wsk.bak"), Duration.ofSeconds(1), 0L);
        second.init(VaultTestSupport.password(PASSWORD_TEXT), VaultTestSupport.password(PASSWORD_TEXT));
        second.beginTask();
        Thread.sleep(2500);
        assertTrue(second.isUnlocked(), "任务运行期间不应自动锁定");
        second.endTask();
        Thread.sleep(2300);
        assertFalse(second.isUnlocked(), "任务结束后恢复自动锁定");
    }

    @Test
    void setAutoLockMinutesValidatesRange() throws Exception {
        VaultService service = service();
        assertEquals(400, assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.setAutoLockMinutes(4)).status());
        assertEquals(400, assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.setAutoLockMinutes(121)).status());
        service.setAutoLockMinutes(30);
        assertEquals(1800L, service.status().autoLockSeconds());
    }

    @Test
    void keyLookupRequiresUnlockedAndReturnsUsableMaterials() throws Exception {
        KeyPairData data = seedVault(2);
        VaultService service = VaultTestSupport.service(data.main(), data.backup());
        assertThrows(top.cdmking.websm2.error.AppException.class,
                () -> service.byKeyId(data.firstKeyId()));
        service.unlock(VaultTestSupport.password(PASSWORD_TEXT));
        KeyLookup lookup = service;
        KeyMaterial material = lookup.byKeyId(data.firstKeyId());
        assertNotNull(material);
        assertTrue(material.hasPrivateKey());
        assertNull(lookup.byKeyId("ffff"));
        assertNull(lookup.trustedForVerify(data.secondKeyId()));

        KeyMaterial own = lookup.trustedForVerify(data.firstKeyId());
        assertNotNull(own);
        assertTrue(signAndVerify(own.publicKey(), own.privateKey()));
    }

    // ---- 辅助 ----

    private record KeyPairData(Path main, Path backup, String firstKeyId, String secondKeyId,
                              String publicKeyId) {
    }

    private KeyPairData seedVault(int recordCount) throws Exception {
        Path mainFile = main();
        Path backupFile = backup();
        String[] ids = new String[3];
        VaultTestSupport.seedWith(mainFile, backupFile, VaultTestSupport.password(PASSWORD_TEXT),
                5L, kek -> {
                    KeyRecord first = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                            VaultTestSupport.PKCS8_A, kek, "甲的密钥", TrustState.OWN, 1L);
                    ids[0] = first.keyId();
                    KeyRecord second = recordCount >= 2
                            ? VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B, "乙的公钥",
                            TrustState.UNVERIFIED, 2L)
                            : first;
                    ids[1] = second.keyId();
                    return recordCount >= 2 ? List.of(first, second) : List.of(first);
                });
        return new KeyPairData(mainFile, backupFile, ids[0], ids[1], ids[0]);
    }

    private static boolean signAndVerify(java.security.PublicKey publicKey,
                                         java.security.PrivateKey privateKey) throws Exception {
        VaultCrypto.ensureProvider();
        byte[] message = "websm2-vault-sign-test".getBytes();
        Signature signer = Signature.getInstance("SM3withSM2", VaultCrypto.PROVIDER);
        signer.initSign(privateKey);
        signer.update(message);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance("SM3withSM2", VaultCrypto.PROVIDER);
        verifier.initVerify(publicKey);
        verifier.update(message);
        return verifier.verify(signature);
    }

    /** 避免在 vault 测试里直接依赖 export 包的私有逻辑。 */
    private static final class SpkiCanonicalizer {
        static byte[] canonicalPkcs8(byte[] pkcs8) {
            return top.cdmking.websm2.export.SpkiCodec.canonicalPkcs8(pkcs8);
        }
    }

    @Test
    void timeoutPreemptiveGuardForAutoLockTest() {
        // 自动锁定测试依赖真实定时器：用宽松超时防止极端环境下挂死
        assertTimeoutPreemptively(Duration.ofSeconds(30), () -> {
            VaultService service = VaultTestSupport.service(directory.resolve("data/guard.wsk"),
                    directory.resolve("data/guard.wsk.bak"), Duration.ofSeconds(1), 0L);
            service.init(VaultTestSupport.password(PASSWORD_TEXT),
                    VaultTestSupport.password(PASSWORD_TEXT));
            Thread.sleep(2200);
            assertFalse(service.isUnlocked());
        });
    }
}
