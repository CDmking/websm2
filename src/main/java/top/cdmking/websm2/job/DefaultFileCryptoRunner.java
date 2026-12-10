package top.cdmking.websm2.job;

import top.cdmking.websm2.crypto.FileCryptoService;
import top.cdmking.websm2.crypto.JobProgress;

import java.io.IOException;

/**
 * 生产实现：调用 W1 的 {@link FileCryptoService} 完成流式加解密。
 * <p>
 * 输出始终写到任务的 {@code .part}；最终原子移动、ACL、登记与清理都由 {@link JobManager} 负责。
 */
final class DefaultFileCryptoRunner implements FileCryptoRunner {

    private final FileCryptoService service = new FileCryptoService();

    @Override
    public void run(CryptoJob job, JobProgress progress) throws IOException {
        switch (job.kind()) {
            case FILE_ENCRYPT -> service.encrypt(new FileCryptoService.EncryptRequest(
                    job.input(), job.part(), job.recipient(), job.signer(), job.chunkSize(), progress));
            case FILE_DECRYPT -> service.decrypt(
                    job.input(), job.part(), job.recipient(), job.signer(), progress);
        }
    }
}
