package top.cdmking.websm2.job;

import top.cdmking.websm2.crypto.JobProgress;

import java.io.IOException;

/**
 * 文件加解密执行口（job 包内部扩展点）。
 * <p>
 * 生产实现委托 {@code crypto.FileCryptoService}；单测注入假实现，避免测试依赖真实 Kona 算法
 * 与密钥生成，专注于任务编排、{@code .part} 事务、取消与 TTL。
 */
interface FileCryptoRunner {

    /**
     * 把任务结果写进 {@code job.part()}（由调用方已创建的空文件）；不负责最终移动。
     *
     * @throws IOException    读写失败（任务层清理 {@code .part} 后置为 FAILED）
     * @throws RuntimeException 业务错误（{@code AppException}/{@code CryptoException}）
     */
    void run(CryptoJob job, JobProgress progress) throws IOException;
}
