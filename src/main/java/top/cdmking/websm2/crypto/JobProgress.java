package top.cdmking.websm2.crypto;

import top.cdmking.websm2.job.JobPhase;

/**
 * 文件任务进度回调（由 job 工作流实现）。
 * <p>
 * 每处理一个分块都必须调用 {@link #checkCanceled()}；已取消时抛出 code 为
 * {@code job_canceled} 的异常，任务层转换为 CANCELED 并清理不完整输出。
 */
public interface JobProgress {

    void phase(JobPhase phase);

    void bytes(long processed, long total);

    boolean canceled();

    void checkCanceled() throws CryptoException;

    /** 不关心进度（单测/同步调用）时使用。 */
    JobProgress NONE = new JobProgress() {
        @Override
        public void phase(JobPhase phase) {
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

    /** 方便实现类复用：构造统一的“任务已取消”异常。 */
    static CryptoException canceledException() {
        return CryptoException.at(409, "job_canceled", "任务已取消", "任务已取消，未产生输出。");
    }
}
