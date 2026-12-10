package top.cdmking.websm2.error;

import java.util.List;
import java.util.Map;

/**
 * 统一错误响应结构（计划 10.1）。字段顺序即 JSON 输出顺序。
 *
 * @param data 附加的公开元数据（例如 signer_untrusted 的 signerKeyId / pem / fingerprint）
 */
public record ErrorResponse(
        String code,
        String title,
        String message,
        String cause,
        List<String> next,
        String detail,
        boolean retryable,
        String requestId,
        Map<String, Object> data) {

    public static ErrorResponse from(AppException e, String requestId) {
        return new ErrorResponse(
                e.code(),
                e.title(),
                e.userMessage(),
                e.reason(),
                e.next(),
                e.detail(),
                e.retryable(),
                requestId,
                e.data());
    }

    public static ErrorResponse of(String code, String title, String message, String requestId) {
        return new ErrorResponse(code, title, message, "", List.of(), "", false, requestId, Map.of());
    }
}
