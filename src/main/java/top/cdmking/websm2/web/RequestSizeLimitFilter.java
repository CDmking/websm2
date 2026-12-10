package top.cdmking.websm2.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import top.cdmking.websm2.config.AppConfig;

import java.io.IOException;

/**
 * 请求体上限（计划 6.3 / 10.1）：{@code app.max-request-bytes} 默认 2 MiB，
 * 在读 body 之前按 {@code Content-Length} 拒绝超限请求（413 {@code request_too_large}）。
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class RequestSizeLimitFilter extends OncePerRequestFilter {

    private final AppConfig appConfig;

    public RequestSizeLimitFilter(AppConfig appConfig) {
        this.appConfig = appConfig;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        long limit = appConfig.getMaxRequestBytes();
        if (limit > 0) {
            long declared = request.getContentLengthLong();
            if (declared > limit) {
                reject(response, limit);
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private void reject(HttpServletResponse response, long limit) throws IOException {
        response.setStatus(413);
        response.setContentType("application/json;charset=UTF-8");
        long kib = Math.max(1, limit / 1024);
        response.getWriter().write("{\"code\":\"request_too_large\",\"title\":\"请求内容过大\","
                + "\"message\":\"单次请求上限约 " + kib + " KB。文本请分段处理，大文件请使用文件加密。\","
                + "\"cause\":\"请求体超过 app.max-request-bytes\","
                + "\"next\":[\"分段提交\",\"改用文件加密\"],\"detail\":\"\",\"retryable\":false,"
                + "\"requestId\":\"\",\"data\":{}}");
    }
}
