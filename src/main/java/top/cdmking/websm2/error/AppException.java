package top.cdmking.websm2.error;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 面向用户的业务异常：携带 HTTP 状态、稳定错误码、主文案、原因、可执行下一步与技术详情。
 * <p>
 * 任何一层（crypto / format / vault / dialog / job / web）都可以抛出本异常，
 * 由 {@code web.GlobalExceptionHandler} 统一转换成 {@link ErrorResponse}。
 * 文案契约见计划 10.1 / 10.11：不包含堆栈、绝对路径、口令、KEK、私钥。
 */
public class AppException extends RuntimeException {

    private final int status;
    private final String code;
    private final String title;
    private final String userMessage;
    private final String reason;
    private final List<String> next;
    private final String detail;
    private final boolean retryable;
    private final Map<String, Object> data;

    protected AppException(Builder b) {
        super(b.title + ": " + b.userMessage, b.throwable);
        this.status = b.status;
        this.code = b.code;
        this.title = b.title;
        this.userMessage = b.userMessage;
        this.reason = b.reason;
        this.next = List.copyOf(b.next);
        this.detail = b.detail;
        this.retryable = b.retryable;
        this.data = Map.copyOf(b.data);
    }

    public int status() {
        return status;
    }

    public String code() {
        return code;
    }

    public String title() {
        return title;
    }

    public String userMessage() {
        return userMessage;
    }

    public String reason() {
        return reason;
    }

    public List<String> next() {
        return next;
    }

    public String detail() {
        return detail;
    }

    public boolean retryable() {
        return retryable;
    }

    public Map<String, Object> data() {
        return data;
    }

    public static Builder builder(int status, String code, String title, String message) {
        return new Builder(status, code, title, message);
    }

    public static AppException of(int status, String code, String title, String message) {
        return new Builder(status, code, title, message).build();
    }

    // ---- 常用快捷构造器 ----

    public static AppException badRequest(String code, String title, String message) {
        return of(400, code, title, message);
    }

    public static AppException unauthorized(String code, String title, String message) {
        return of(401, code, title, message);
    }

    public static AppException forbidden(String code, String title, String message) {
        return of(403, code, title, message);
    }

    public static AppException notFound(String code, String title, String message) {
        return of(404, code, title, message);
    }

    public static AppException conflict(String code, String title, String message) {
        return of(409, code, title, message);
    }

    public static AppException gone(String code, String title, String message) {
        return of(410, code, title, message);
    }

    public static AppException unprocessable(String code, String title, String message) {
        return of(422, code, title, message);
    }

    public static AppException locked() {
        return builder(423, "vault_locked", "密钥库已锁定", "密钥库已锁定，解锁后才能继续。")
                .reason("当前会话尚未解锁密钥库")
                .next("就地解锁")
                .build();
    }

    public static AppException internal(String code, String title, String message, Throwable t) {
        return builder(500, code, title, message).throwable(t).build();
    }

    public static final class Builder {
        private final int status;
        private final String code;
        private final String title;
        private final String userMessage;
        private String reason = "";
        private final List<String> next = new ArrayList<>();
        private String detail = "";
        private boolean retryable = false;
        private final Map<String, Object> data = new LinkedHashMap<>();
        private Throwable throwable;

        private Builder(int status, String code, String title, String message) {
            this.status = status;
            this.code = code;
            this.title = title;
            this.userMessage = message;
        }

        public Builder reason(String reason) {
            this.reason = reason == null ? "" : reason;
            return this;
        }

        public Builder next(String action) {
            if (action != null && !action.isBlank()) {
                this.next.add(action);
            }
            return this;
        }

        public Builder next(List<String> actions) {
            if (actions != null) {
                actions.forEach(this::next);
            }
            return this;
        }

        public Builder detail(String detail) {
            this.detail = detail == null ? "" : detail;
            return this;
        }

        public Builder retryable(boolean retryable) {
            this.retryable = retryable;
            return this;
        }

        public Builder data(String key, Object value) {
            if (key != null && value != null) {
                this.data.put(key, value);
            }
            return this;
        }

        public Builder throwable(Throwable throwable) {
            this.throwable = throwable;
            return this;
        }

        public AppException build() {
            return new AppException(this);
        }
    }
}
