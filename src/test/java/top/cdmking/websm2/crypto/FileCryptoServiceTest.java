package top.cdmking.websm2.crypto;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.job.JobPhase;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.nio.file.attribute.FileTime;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 文件流式加解密：多块往返、空文件、取消清理、篡改/错误密钥、`.smc` 后缀。 */
class FileCryptoServiceTest {

    private static final Sm2KeyService KEYS = new Sm2KeyService();
    private static final FileCryptoService FILES = new FileCryptoService();
    private static KeyMaterial SELF;
    private static KeyMaterial OTHER;

    @BeforeAll
    static void setUp() {
        SELF = KEYS.generate();
        OTHER = KEYS.generate();
    }

    @Test
    void multiChunkFileRoundTrip(@TempDir Path dir) throws Exception {
        byte[] plain = new byte[50_000];
        new SecureRandom().nextBytes(plain);
        Path input = dir.resolve("报表.pdf");
        Files.write(input, plain);
        Path cipher = dir.resolve("报表.pdf.smc");

        FileCryptoService.Result encrypted = FILES.encrypt(new FileCryptoService.EncryptRequest(
                input, cipher, SELF, SELF, 4096, JobProgress.NONE));
        assertEquals(plain.length, encrypted.plainSize());
        assertEquals(Files.size(cipher), encrypted.cipherSize());
        assertTrue(Files.exists(cipher));

        Path decrypted = dir.resolve("报表-解密.pdf");
        FileCryptoService.Result result = FILES.decrypt(cipher, decrypted, SELF, SELF, JobProgress.NONE);
        assertEquals(plain.length, result.plainSize());
        assertArrayEquals(plain, Files.readAllBytes(decrypted));
    }

    @Test
    void emptyFileRoundTrip(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("空.txt");
        Files.write(input, new byte[0]);
        Path cipher = dir.resolve("空.txt.smc");
        FILES.encrypt(new FileCryptoService.EncryptRequest(
                input, cipher, SELF, SELF, 4096, JobProgress.NONE));
        assertTrue(Files.size(cipher) > 0);
        Path decrypted = dir.resolve("空-解密.txt");
        FILES.decrypt(cipher, decrypted, SELF, SELF, JobProgress.NONE);
        assertEquals(0, Files.size(decrypted));
    }

    @Test
    void cancelDuringEncryptDeletesOutput(@TempDir Path dir) throws Exception {
        byte[] plain = new byte[100_000];
        new SecureRandom().nextBytes(plain);
        Path input = dir.resolve("cancel.bin");
        Files.write(input, plain);
        Path output = dir.resolve("cancel.bin.smc");

        JobProgress cancelAfterOneChunk = new JobProgress() {
            private int chunks;

            @Override
            public void phase(JobPhase phase) {
            }

            @Override
            public void bytes(long processed, long total) {
                chunks++;
            }

            @Override
            public boolean canceled() {
                return chunks >= 1;
            }

            @Override
            public void checkCanceled() {
                if (canceled()) {
                    throw JobProgress.canceledException();
                }
            }
        };
        AppException e = assertThrows(AppException.class, () -> FILES.encrypt(
                new FileCryptoService.EncryptRequest(input, output, SELF, SELF, 4096, cancelAfterOneChunk)));
        assertEquals("job_canceled", e.code());
        assertFalse(Files.exists(output));
    }

    @Test
    void tamperedCiphertextFailsAndNoOutput(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("t.bin");
        Files.write(input, "会被篡改".getBytes());
        Path cipher = dir.resolve("t.bin.smc");
        FILES.encrypt(new FileCryptoService.EncryptRequest(input, cipher, SELF, SELF, 4096, JobProgress.NONE));
        byte[] bytes = Files.readAllBytes(cipher);
        bytes[bytes.length - 1] ^= 0x01;
        Files.write(cipher, bytes);

        Path output = dir.resolve("t-out.bin");
        AppException e = assertThrows(AppException.class,
                () -> FILES.decrypt(cipher, output, SELF, SELF, JobProgress.NONE));
        assertEquals("decrypt_failed", e.code());
        assertFalse(Files.exists(output));
    }

    @Test
    void missingRecipientPrivateKeyIs422(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("r.bin");
        Files.write(input, "接收方".getBytes());
        Path cipher = dir.resolve("r.bin.smc");
        FILES.encrypt(new FileCryptoService.EncryptRequest(input, cipher, SELF, SELF, 4096, JobProgress.NONE));
        Path output = dir.resolve("r-out.bin");
        AppException e = assertThrows(AppException.class,
                () -> FILES.decrypt(cipher, output, OTHER, SELF, JobProgress.NONE));
        assertEquals(422, e.status());
        assertEquals("recipient_key_missing", e.code());
        assertFalse(Files.exists(output));
    }

    @Test
    void mismatchedSignerIs403(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("s.bin");
        Files.write(input, "签名者".getBytes());
        Path cipher = dir.resolve("s.bin.smc");
        FILES.encrypt(new FileCryptoService.EncryptRequest(input, cipher, SELF, SELF, 4096, JobProgress.NONE));
        Path output = dir.resolve("s-out.bin");
        AppException e = assertThrows(AppException.class,
                () -> FILES.decrypt(cipher, output, SELF, OTHER, JobProgress.NONE));
        assertEquals(403, e.status());
        assertEquals("signer_untrusted", e.code());
        assertFalse(Files.exists(output));
    }

    @Test
    void nonSmcInputRejected(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("plain.bin");
        Files.write(input, "不是密文".getBytes());
        Path output = dir.resolve("out.bin");
        AppException e = assertThrows(AppException.class,
                () -> FILES.decrypt(input, output, SELF, SELF, JobProgress.NONE));
        assertEquals("not_container", e.code());
        assertFalse(Files.exists(output));
    }

    @Test
    void existingNonEmptyOutputNotOverwritten(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("o.bin");
        Files.write(input, "输出".getBytes());
        Path cipher = dir.resolve("o.bin.smc");
        FILES.encrypt(new FileCryptoService.EncryptRequest(input, cipher, SELF, SELF, 4096, JobProgress.NONE));
        Path output = dir.resolve("o-out.bin");
        Files.write(output, "已有内容".getBytes());
        AppException e = assertThrows(AppException.class,
                () -> FILES.decrypt(cipher, output, SELF, SELF, JobProgress.NONE));
        assertEquals("output_exists", e.code());
        assertEquals("已有内容", Files.readString(output));
    }

    @Test
    void progressPhasesReported(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("p.bin");
        Files.write(input, new byte[20_000]);
        Path cipher = dir.resolve("p.bin.smc");
        List<JobPhase> encryptPhases = new ArrayList<>();
        JobProgress encryptProgress = new JobProgress() {
            @Override
            public void phase(JobPhase phase) {
                encryptPhases.add(phase);
            }

            @Override
            public void bytes(long processed, long total) {
            }

            @Override
            public boolean canceled() {
                return false;
            }

            @Override
            public void checkCanceled() {
            }
        };
        FILES.encrypt(new FileCryptoService.EncryptRequest(input, cipher, SELF, SELF, 4096, encryptProgress));
        assertTrue(encryptPhases.contains(JobPhase.ENCRYPT));
        assertTrue(encryptPhases.contains(JobPhase.VERIFY));
        assertTrue(encryptPhases.contains(JobPhase.DONE));

        Path output = dir.resolve("p-out.bin");
        List<JobPhase> decryptPhases = new ArrayList<>();
        JobProgress decryptProgress = new JobProgress() {
            @Override
            public void phase(JobPhase phase) {
                decryptPhases.add(phase);
            }

            @Override
            public void bytes(long processed, long total) {
            }

            @Override
            public boolean canceled() {
                return false;
            }

            @Override
            public void checkCanceled() {
            }
        };
        FILES.decrypt(cipher, output, SELF, SELF, decryptProgress);
        assertTrue(decryptPhases.contains(JobPhase.VERIFY));
        assertTrue(decryptPhases.contains(JobPhase.DECRYPT));
        assertTrue(decryptPhases.contains(JobPhase.DONE));
    }

    @Test
    void truncatedCiphertextFails(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("tr.bin");
        Files.write(input, new byte[]{1, 2, 3, 4, 5});
        Path cipher = dir.resolve("tr.bin.smc");
        FILES.encrypt(new FileCryptoService.EncryptRequest(input, cipher, SELF, SELF, 4096, JobProgress.NONE));
        byte[] bytes = Files.readAllBytes(cipher);
        Files.write(cipher, java.util.Arrays.copyOf(bytes, bytes.length - 2));
        Path output = dir.resolve("tr-out.bin");
        assertThrows(AppException.class, () -> FILES.decrypt(cipher, output, SELF, SELF, JobProgress.NONE));
        assertFalse(Files.exists(output));
    }

    @Test
    void invalidChunkSizeRejected(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("c.bin");
        Files.write(input, new byte[10]);
        Path output = dir.resolve("c.bin.smc");
        AppException e = assertThrows(AppException.class, () -> FILES.encrypt(
                new FileCryptoService.EncryptRequest(input, output, SELF, SELF, 0, JobProgress.NONE)));
        assertEquals("invalid_chunk_size", e.code());
        assertFalse(Files.exists(output));
    }

    @Test
    void inputChangeDuringEncryptAborts(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("changing.bin");
        Files.write(input, new byte[40_000]);
        Path output = dir.resolve("changing.bin.smc");
        AtomicInteger bytesCalls = new AtomicInteger();
        JobProgress mutator = new JobProgress() {
            @Override
            public void phase(JobPhase phase) {
            }

            @Override
            public void bytes(long processed, long total) {
                if (bytesCalls.incrementAndGet() == 1) {
                    try {
                        Files.setLastModifiedTime(input,
                                FileTime.fromMillis(System.currentTimeMillis() + 60_000));
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                }
            }

            @Override
            public boolean canceled() {
                return false;
            }

            @Override
            public void checkCanceled() {
            }
        };
        AppException e = assertThrows(AppException.class, () -> FILES.encrypt(
                new FileCryptoService.EncryptRequest(input, output, SELF, SELF, 4096, mutator)));
        assertEquals("file_changed", e.code());
        assertFalse(Files.exists(output));
    }

    @Test
    void inputChangeBetweenDecryptPassesAborts(@TempDir Path dir) throws Exception {
        Path input = dir.resolve("dchanging.bin");
        Files.write(input, new byte[]{9, 8, 7, 6, 5});
        Path cipher = dir.resolve("dchanging.bin.smc");
        FILES.encrypt(new FileCryptoService.EncryptRequest(input, cipher, SELF, SELF, 4096, JobProgress.NONE));
        Path output = dir.resolve("dchanging-out.bin");
        AtomicInteger bytesCalls = new AtomicInteger();
        JobProgress mutator = new JobProgress() {
            @Override
            public void phase(JobPhase phase) {
            }

            @Override
            public void bytes(long processed, long total) {
                if (bytesCalls.incrementAndGet() == 1) {
                    try {
                        Files.setLastModifiedTime(cipher,
                                FileTime.fromMillis(System.currentTimeMillis() + 60_000));
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                }
            }

            @Override
            public boolean canceled() {
                return false;
            }

            @Override
            public void checkCanceled() {
            }
        };
        AppException e = assertThrows(AppException.class,
                () -> FILES.decrypt(cipher, output, SELF, SELF, mutator));
        assertEquals("file_changed", e.code());
        assertFalse(Files.exists(output));
    }

}
