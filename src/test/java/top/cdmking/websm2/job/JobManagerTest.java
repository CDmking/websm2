package top.cdmking.websm2.job;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.config.AppConfig;
import top.cdmking.websm2.crypto.JobProgress;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.error.AppException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 文件任务编排测试：{@code .part} 事务、不覆盖、重名编号、幂等键、单活动任务、取消、TTL 与预检。
 * <p>
 * 用假执行器替代真实 Kona 加解密（W1 的算法由 crypto 包自己的测试覆盖），只验证 job 包的行为。
 */
class JobManagerTest {

    @TempDir
    Path tempDir;

    private AppConfig config;
    private PendingFileRegistry registry;
    private FakeRunner runner;
    private MutableClock clock;
    private JobManager manager;

    private static final KeyMaterial RECIPIENT_PUB = new KeyMaterial("r-key", fakePublicKey(), null);
    private static final KeyMaterial SIGNER_PRIVATE = new KeyMaterial("s-key", fakePublicKey(), fakePrivateKey());
    private static final KeyMaterial RECIPIENT_PRIVATE = new KeyMaterial("r-key", fakePublicKey(), fakePrivateKey());

    @BeforeEach
    void setUp() {
        config = new AppConfig();
        config.setChunkSize(4096);
        config.setJobTtl(Duration.ofMinutes(30));
        registry = new PendingFileRegistry(tempDir.resolve("data/pending-parts.json"));
        runner = new FakeRunner();
        clock = new MutableClock();
        manager = new JobManager(config, registry, runner, clock, KeyAliasResolver.NONE);
    }

    // ---------------------------------------------------------------- 成功路径

    @Test
    void 加密成功后临时文件转正并清除登记() throws Exception {
        Path input = writeFile("报告.pdf", "明文内容");

        String id = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, null,
                "接收方张三", "签名者李四");
        JobView view = await(id, JobState.SUCCEEDED);

        assertEquals(100, view.percent());
        assertFalse(view.cancelable());
        JobView.JobResult result = view.result();
        assertNotNull(result);
        assertEquals("报告.pdf.smc", result.fileName());
        assertEquals(tempDir.getFileName().toString(), result.outputDirectoryName());
        assertEquals("签名者李四", result.signedByAlias());
        assertEquals("接收方张三", result.recipientAlias());
        assertEquals("完成", Files.readString(tempDir.resolve("报告.pdf.smc"), StandardCharsets.UTF_8));
        assertTrue(result.size() > 0);
        assertTrue(result.revealable());
        assertNull(findPart(), "成功后不应留下 .part");
        assertTrue(registry.pending().isEmpty(), "成功后应清除登记");
        assertEquals(tempDir.resolve("报告.pdf.smc").toAbsolutePath().normalize(), manager.outputPath(id));
        assertEquals(0, manager.activeCount());
    }

    @Test
    void 输出位置为目录时使用默认文件名() throws Exception {
        Path dir = tempDir.resolve("输出");
        Files.createDirectories(dir);
        Path input = writeFile("合同.txt", "x");

        String id = manager.submitEncrypt(input, dir, RECIPIENT_PUB, SIGNER_PRIVATE, null);
        JobView.JobResult result = await(id, JobState.SUCCEEDED).result();

        assertEquals("合同.txt.smc", result.fileName());
        assertEquals("输出", result.outputDirectoryName());
        assertTrue(Files.isRegularFile(dir.resolve("合同.txt.smc")));
    }

    @Test
    void 解密输入后缀推导输出并成功() throws Exception {
        Path input = writeFile("报告.pdf.smc", "cipher");

        String id = manager.submitDecrypt(input, null, RECIPIENT_PRIVATE, RECIPIENT_PUB, null);
        JobView.JobResult result = await(id, JobState.SUCCEEDED).result();

        assertEquals("报告.pdf", result.fileName());
        assertTrue(Files.isRegularFile(tempDir.resolve("报告.pdf")));
    }

    // ---------------------------------------------------------------- 不覆盖 / 重名

    @Test
    void 同名文件已存在时不覆盖并重新编号() throws Exception {
        Path input = writeFile("报告.pdf", "新明文");
        Path existing = writeFile("报告.pdf.smc", "原有内容");

        String id = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, null);
        JobView.JobResult result = await(id, JobState.SUCCEEDED).result();

        assertEquals("报告 (1).pdf.smc", result.fileName());
        assertEquals("原有内容", Files.readString(existing, StandardCharsets.UTF_8));
        assertEquals("完成", Files.readString(tempDir.resolve("报告 (1).pdf.smc"), StandardCharsets.UTF_8));
    }

    @Test
    void 编号按顺序递增到二() throws Exception {
        Path input = writeFile("报告.pdf", "新明文");
        writeFile("报告.pdf.smc", "原有");
        writeFile("报告 (1).pdf.smc", "原有1");

        String id = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, null);
        JobView.JobResult result = await(id, JobState.SUCCEEDED).result();

        assertEquals("报告 (2).pdf.smc", result.fileName());
        assertEquals("原有", Files.readString(tempDir.resolve("报告.pdf.smc"), StandardCharsets.UTF_8));
    }

    // ---------------------------------------------------------------- 失败 / 取消

    @Test
    void 失败时删除临时文件且不产生最终文件() throws Exception {
        Path input = writeFile("报告.pdf", "x");
        runner.failure = AppException.unprocessable("decrypt_failed", "无法解密", "文件可能被修改。");

        String id = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, null);
        JobView view = await(id, JobState.FAILED);

        assertEquals("decrypt_failed", view.error().code());
        assertNull(findPart(), "失败后必须删除 .part");
        assertTrue(registry.pending().isEmpty());
        assertFalse(Files.exists(tempDir.resolve("报告.pdf.smc")), "失败后没有最终文件");
        assertEquals(0, manager.activeCount());
        AppException notFound = assertThrows(AppException.class, () -> manager.outputPath(id));
        assertEquals(404, notFound.status());
    }

    @Test
    void IO失败映射为io_error且不泄漏异常路径() throws Exception {
        Path input = writeFile("报告.pdf", "x");
        runner.failure = new IOException("写入失败：C:\\秘密目录\\报告.pdf.smc");

        String id = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, null);
        JobView view = await(id, JobState.FAILED);

        assertEquals("io_error", view.error().code());
        assertEquals("IOException", view.error().detail(), "错误摘要只保留异常类型");
        assertTrue(Files.exists(input), "失败不影响输入文件");
        assertNull(findPart());
    }

    @Test
    void 取消后状态为CANCELED并删除临时文件() throws Exception {
        Path input = writeFile("报告.pdf", "x");
        runner.chunks = 400;
        runner.chunkSleepMillis = 5;

        String id = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, null);
        assertTrue(runner.started.await(5, TimeUnit.SECONDS));
        manager.cancel(id);
        JobView view = await(id, JobState.CANCELED);

        assertEquals(JobState.CANCELED, view.state());
        assertNull(findPart(), "取消后必须删除 .part");
        assertTrue(registry.pending().isEmpty());
        assertFalse(manager.cancelable(id));
        // 取消后不能改回 SUCCEEDED
        manager.cancel(id);
        assertEquals(JobState.CANCELED, manager.get(id).state());
        assertTrue(manager.recent().stream().anyMatch(v -> v.id().equals(id) && v.state() == JobState.CANCELED));
    }

    @Test
    void 已完成任务取消是幂等无操作() throws Exception {
        Path input = writeFile("once.txt", "x");
        String id = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, null);
        await(id, JobState.SUCCEEDED);

        manager.cancel(id);

        assertEquals(JobState.SUCCEEDED, manager.get(id).state());
        assertFalse(manager.cancelable(id));
    }

    // ---------------------------------------------------------------- 幂等键 / 单活动任务

    @Test
    void 相同幂等键返回同一jobId() throws Exception {
        Path input = writeFile("a.txt", "x");
        runner.hold = new CountDownLatch(1);
        String first;
        try {
            first = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, "key-1");
            String second = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, "key-1");
            assertEquals(first, second, "幂等键相同且任务存在时应返回同一 jobId");
        } finally {
            runner.hold.countDown();
        }
        await(first, JobState.SUCCEEDED);
    }

    @Test
    void 有活动任务时提交新任务返回409job_busy() throws Exception {
        Path firstInput = writeFile("a.txt", "x");
        Path secondInput = writeFile("b.txt", "y");
        runner.hold = new CountDownLatch(1);
        String first;
        try {
            first = manager.submitEncrypt(firstInput, null, RECIPIENT_PUB, SIGNER_PRIVATE, null);
            assertTrue(runner.started.await(5, TimeUnit.SECONDS));
            AppException busy = assertThrows(AppException.class,
                    () -> manager.submitEncrypt(secondInput, null, RECIPIENT_PUB, SIGNER_PRIVATE, null));
            assertEquals(409, busy.status());
            assertEquals("job_busy", busy.code());
            assertFalse(Files.exists(tempDir.resolve("b.txt.smc")), "被拒绝的任务不应产生输出");
        } finally {
            runner.hold.countDown();
        }
        await(first, JobState.SUCCEEDED);
        assertEquals(0, manager.activeCount());
    }

    @Test
    void 上一个任务结束后可以提交新任务() throws Exception {
        Path a = writeFile("a.txt", "x");
        Path b = writeFile("b.txt", "y");
        await(manager.submitEncrypt(a, null, RECIPIENT_PUB, SIGNER_PRIVATE, null), JobState.SUCCEEDED);
        await(manager.submitEncrypt(b, null, RECIPIENT_PUB, SIGNER_PRIVATE, null), JobState.SUCCEEDED);
        assertTrue(Files.isRegularFile(tempDir.resolve("a.txt.smc")));
        assertTrue(Files.isRegularFile(tempDir.resolve("b.txt.smc")));
    }

    // ---------------------------------------------------------------- TTL / 查询

    @Test
    void 超过TTL查询返回410且recent不再包含() throws Exception {
        Path input = writeFile("a.txt", "x");
        String id = manager.submitEncrypt(input, null, RECIPIENT_PUB, SIGNER_PRIVATE, null);
        await(id, JobState.SUCCEEDED);

        clock.advance(Duration.ofMinutes(31));

        AppException expired = assertThrows(AppException.class, () -> manager.get(id));
        assertEquals(410, expired.status());
        assertEquals("job_not_found", expired.code());
        assertTrue(manager.recent().isEmpty(), "recent() 只返回未过期任务");
        // 输出文件本身不能被 TTL 删除
        assertTrue(Files.isRegularFile(tempDir.resolve("a.txt.smc")));
    }

    @Test
    void 未知任务返回404() {
        AppException notFound = assertThrows(AppException.class, () -> manager.get("不存在"));
        assertEquals(404, notFound.status());
        assertEquals("job_not_found", notFound.code());
        assertEquals(404, assertThrows(AppException.class, () -> manager.outputPath("不存在")).status());
        assertFalse(manager.cancelable("不存在"));
    }

    // ---------------------------------------------------------------- 预检

    @Test
    void 输入不存在时同步返回422且不产生任务() {
        AppException error = assertThrows(AppException.class,
                () -> manager.submitEncrypt(tempDir.resolve("缺失.txt"), null,
                        RECIPIENT_PUB, SIGNER_PRIVATE, null));
        assertEquals(422, error.status());
        assertEquals("input_unreadable", error.code());
        assertEquals(0, manager.activeCount());
        assertTrue(manager.recent().isEmpty());
    }

    @Test
    void 解密非smc文件被直接拒绝() throws Exception {
        Path input = writeFile("普通文件.txt", "x");
        AppException error = assertThrows(AppException.class,
                () -> manager.submitDecrypt(input, null, RECIPIENT_PRIVATE, RECIPIENT_PUB, null));
        assertEquals(422, error.status());
        assertEquals("not_container", error.code());
        assertEquals(0, manager.activeCount());
    }

    @Test
    void 解密输出与输入相同时被拒绝() throws Exception {
        Path input = writeFile("x.smc", "cipher");
        AppException error = assertThrows(AppException.class,
                () -> manager.submitDecrypt(input, input, RECIPIENT_PRIVATE, RECIPIENT_PUB, null));
        assertEquals(422, error.status());
        assertEquals("output_unavailable", error.code());
    }

    @Test
    void 缺少密钥时同步返回422() throws Exception {
        Path input = writeFile("a.txt", "x");
        AppException missing = assertThrows(AppException.class,
                () -> manager.submitEncrypt(input, null, null, SIGNER_PRIVATE, null));
        assertEquals("recipient_key_missing", missing.code());
        AppException noSigner = assertThrows(AppException.class,
                () -> manager.submitEncrypt(input, null, RECIPIENT_PUB,
                        new KeyMaterial("s", RECIPIENT_PUB.publicKey(), null), null));
        assertEquals("signer_key_missing", noSigner.code());
    }

    // ---------------------------------------------------------------- 工具

    private JobView await(String id, JobState expected) throws Exception {
        long deadline = System.currentTimeMillis() + 5000;
        JobView last = null;
        while (System.currentTimeMillis() < deadline) {
            last = manager.get(id);
            if (last.state() == expected) {
                return last;
            }
            Thread.sleep(5);
        }
        throw new AssertionError("等待任务状态超时：期望 " + expected + "，实际 " + last);
    }

    private Path writeFile(String name, String content) throws IOException {
        Path file = tempDir.resolve(name);
        Files.writeString(file, content, StandardCharsets.UTF_8);
        return file;
    }

    /** 返回输出目录里任意残留的 {@code .part}；没有则返回 {@code null}。 */
    private Path findPart() {
        try (Stream<Path> stream = Files.list(tempDir)) {
            return stream.filter(p -> p.getFileName().toString().endsWith(".part")).findFirst().orElse(null);
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    private static PublicKey fakePublicKey() {
        return new PublicKey() {
            @Override
            public String getAlgorithm() {
                return "SM2";
            }

            @Override
            public String getFormat() {
                return "X.509";
            }

            @Override
            public byte[] getEncoded() {
                return new byte[0];
            }
        };
    }

    private static PrivateKey fakePrivateKey() {
        return new PrivateKey() {
            @Override
            public String getAlgorithm() {
                return "SM2";
            }

            @Override
            public String getFormat() {
                return "PKCS#8";
            }

            @Override
            public byte[] getEncoded() {
                return new byte[0];
            }
        };
    }

    /** 可控时钟，用于 TTL 测试。 */
    static final class MutableClock extends Clock {
        private volatile Instant instant = Instant.now();

        void advance(Duration duration) {
            instant = instant.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.systemDefault();
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }

    /** 假执行器：可配置失败、阻塞、分块数与每块耗时。 */
    static final class FakeRunner implements FileCryptoRunner {
        volatile Throwable failure;
        volatile CountDownLatch hold;
        volatile int chunks = 4;
        volatile long chunkSleepMillis;
        final CountDownLatch started = new CountDownLatch(1);

        @Override
        public void run(CryptoJob job, JobProgress progress) throws IOException {
            started.countDown();
            progress.phase(job.kind() == JobKind.FILE_ENCRYPT ? JobPhase.ENCRYPT : JobPhase.DECRYPT);
            CountDownLatch gate = hold;
            if (gate != null) {
                try {
                    if (!gate.await(10, TimeUnit.SECONDS)) {
                        throw new IOException("测试等待超时");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("测试被中断");
                }
            }
            long total = chunks * 10L;
            for (int i = 1; i <= chunks; i++) {
                progress.checkCanceled();
                progress.bytes(i * 10L, total);
                if (chunkSleepMillis > 0) {
                    try {
                        Thread.sleep(chunkSleepMillis);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new IOException("测试被中断");
                    }
                }
            }
            Throwable toThrow = failure;
            if (toThrow instanceof IOException io) {
                throw io;
            }
            if (toThrow instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (toThrow != null) {
                throw new IOException(toThrow);
            }
            Files.write(job.part(), "完成".getBytes(StandardCharsets.UTF_8));
        }
    }
}
