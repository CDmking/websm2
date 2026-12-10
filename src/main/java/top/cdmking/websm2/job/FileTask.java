package top.cdmking.websm2.job;

import java.nio.file.Path;
import java.util.Objects;

/**
 * 一个待执行的文件任务（计划 8.3：列表结构保留，v1 UI 只提交单文件）。
 * <p>
 * {@code output} 为调用方期望的最终输出位置：可为 {@code null}（由默认规则推导）、
 * 可为目标目录（按默认文件名落盘），也可为具体文件名。实际最终名由 {@link OutputNaming}
 * 在不覆盖已有文件的前提下确定。
 *
 * @param input          输入文件（服务端绝对路径，不返回给前端）
 * @param output         期望输出位置；{@code null} 表示与输入同目录的默认名
 * @param idempotencyKey 幂等键（可为 {@code null}），相同键返回同一任务
 */
public record FileTask(JobKind kind, Path input, Path output, String idempotencyKey) {

    public FileTask {
        Objects.requireNonNull(kind, "kind");
    }

    public static FileTask encrypt(Path input, Path output, String idempotencyKey) {
        return new FileTask(JobKind.FILE_ENCRYPT, input, output, idempotencyKey);
    }

    public static FileTask decrypt(Path input, Path output, String idempotencyKey) {
        return new FileTask(JobKind.FILE_DECRYPT, input, output, idempotencyKey);
    }
}
