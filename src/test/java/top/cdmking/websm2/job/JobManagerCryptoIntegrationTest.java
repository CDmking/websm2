package top.cdmking.websm2.job;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.config.AppConfig;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.crypto.Sm2KeyService;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 与 W1 {@code FileCryptoService} 的真实集成：验证 job 包提供的 {@code .part} 事务
 * （预创建空文件 → 流式写入 → 原子转正）能被真实加解密流程正常使用。
 * <p>
 * 只做一次小文件往返，不重复 W1 的容器/算法测试。
 */
class JobManagerCryptoIntegrationTest {

    @TempDir
    Path tempDir;

    @Test
    void 真实加密再解密完成往返并清理临时文件() throws Exception {
        AppConfig config = new AppConfig();
        config.setChunkSize(4096);
        PendingFileRegistry registry = new PendingFileRegistry(tempDir.resolve("data/pending-parts.json"));
        JobManager manager = new JobManager(config, registry, new DefaultFileCryptoRunner(),
                Clock.systemDefaultZone(), KeyAliasResolver.NONE);

        Sm2KeyService keyService = new Sm2KeyService();
        KeyMaterial recipient = keyService.generate();
        KeyMaterial signer = keyService.generate();

        Path input = Files.writeString(tempDir.resolve("报告.txt"), "真实加密内容，含中文字符。",
                StandardCharsets.UTF_8);

        String encryptId = manager.submitEncrypt(input, null, recipient, signer, null);
        JobView encrypted = await(manager, encryptId, JobState.SUCCEEDED);
        Path cipher = tempDir.resolve("报告.txt.smc");
        assertTrue(Files.isRegularFile(cipher), "真实加密应产生 .smc");
        assertEquals("报告.txt.smc", encrypted.result().fileName());
        assertTrue(encrypted.result().size() > Files.size(input));
        assertNull(findPart(), "成功后不应留下 .part");
        assertTrue(registry.pending().isEmpty());

        String decryptId = manager.submitDecrypt(cipher, null, recipient, signer, null);
        JobView decrypted = await(manager, decryptId, JobState.SUCCEEDED);
        // 同目录已有同名明文「报告.txt」，按规则编号为「报告 (1).txt」
        Path plain = tempDir.resolve("报告 (1).txt");
        assertEquals("报告 (1).txt", decrypted.result().fileName());
        assertEquals("真实加密内容，含中文字符。", Files.readString(plain, StandardCharsets.UTF_8));
        assertEquals(0, manager.activeCount());
    }

    /**
     * 回归：接收方只有公钥（对应“导入的联系人公钥”）时，文件加密也必须成功。
     * 用联系人私钥解密回来，证明信封确实指向该公钥。
     */
    @Test
    void 只有公钥的接收方也能完成文件加解密往返() throws Exception {
        AppConfig config = new AppConfig();
        config.setChunkSize(4096);
        PendingFileRegistry registry = new PendingFileRegistry(tempDir.resolve("data/pending-parts.json"));
        JobManager manager = new JobManager(config, registry, new DefaultFileCryptoRunner(),
                Clock.systemDefaultZone(), KeyAliasResolver.NONE);

        Sm2KeyService keyService = new Sm2KeyService();
        KeyMaterial contact = keyService.generate();
        KeyMaterial publicOnly = keyService.fromSpki(keyService.toSpki(contact.publicKey()));
        KeyMaterial signer = keyService.generate();
        assertNull(publicOnly.privateKey(), "模拟导入的公钥不应带私钥");

        Path input = Files.writeString(tempDir.resolve("给联系人.txt"), "只有公钥也能加密。",
                StandardCharsets.UTF_8);
        String encryptId = manager.submitEncrypt(input, null, publicOnly, signer, null);
        JobView encrypted = await(manager, encryptId, JobState.SUCCEEDED);
        Path cipher = tempDir.resolve("给联系人.txt.smc");
        assertTrue(Files.isRegularFile(cipher), "公钥接收方应产生 .smc");
        assertEquals("给联系人.txt.smc", encrypted.result().fileName());

        Files.delete(input);
        String decryptId = manager.submitDecrypt(cipher, null, contact, signer, null);
        JobView decrypted = await(manager, decryptId, JobState.SUCCEEDED);
        assertEquals("给联系人.txt", decrypted.result().fileName());
        assertEquals("只有公钥也能加密。", Files.readString(tempDir.resolve("给联系人.txt")));
        assertEquals(0, manager.activeCount());
    }

    private static JobView await(JobManager manager, String id, JobState expected) throws Exception {
        long deadline = System.currentTimeMillis() + 30_000;
        JobView last = null;
        while (System.currentTimeMillis() < deadline) {
            last = manager.get(id);
            if (last.state() == expected || last.state() == JobState.FAILED) {
                if (last.state() != expected) {
                    throw new AssertionError("任务失败：" + last.error());
                }
                return last;
            }
            Thread.sleep(10);
        }
        throw new AssertionError("等待任务超时：" + last);
    }

    private Path findPart() throws Exception {
        try (var stream = Files.list(tempDir)) {
            return stream.filter(p -> p.getFileName().toString().endsWith(".part"))
                    .findFirst().orElse(null);
        }
    }
}
