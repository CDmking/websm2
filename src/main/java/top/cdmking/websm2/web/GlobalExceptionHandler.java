package top.cdmking.websm2.web;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.error.ErrorResponse;

import java.util.List;
import java.util.UUID;

/**
 * 统一错误出口（计划 10.1）：不返回堆栈、不返回绝对路径、不回显口令。
 * 每个错误都回答「发生了什么 / 为什么 / 现在能做什么」。
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);
    private static final String REQUEST_ID_ATTR = "websm2.requestId";

    @ExceptionHandler(AppException.class)
    public ResponseEntity<ErrorResponse> handleAppException(AppException e, HttpServletRequest request) {
        String requestId = requestId(request);
        int status = e.status();
        log.warn("请求失败 requestId={} code={} status={} path={} detail={}",
                requestId, e.code(), status, request.getRequestURI(), e.detail());
        return ResponseEntity.status(status).body(ErrorResponse.from(e, requestId));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorResponse> handleValidation(MethodArgumentNotValidException e,
                                                          HttpServletRequest request) {
        String field = e.getBindingResult().getFieldErrors().stream()
                .findFirst()
                .map(err -> err.getField())
                .orElse("");
        return badRequest("invalid_request", "参数不完整或格式不对",
                field.isEmpty() ? "请检查输入后重试。" : "请检查「" + field + "」的输入后重试。",
                request);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ErrorResponse> handleUnreadable(HttpMessageNotReadableException e,
                                                          HttpServletRequest request) {
        return badRequest("invalid_json", "请求格式不对",
                "请求内容无法解析，请刷新页面后重试。", request);
    }

    @ExceptionHandler({MissingServletRequestParameterException.class, MethodArgumentTypeMismatchException.class})
    public ResponseEntity<ErrorResponse> handleParam(Exception e, HttpServletRequest request) {
        return badRequest("invalid_request", "参数不完整或格式不对", "请刷新页面后重试。", request);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponse> handleUnexpected(Exception e, HttpServletRequest request) {
        String requestId = requestId(request);
        log.error("未分类错误 requestId={} path={}", requestId, request.getRequestURI(), e);
        ErrorResponse body = new ErrorResponse(
                "internal_error",
                "操作没有完成",
                "程序遇到未预期的问题，已记录日志。请重试；若反复出现，可在帮助页复制诊断信息。",
                "未分类异常",
                List.of("重试一次", "复制诊断信息"),
                e.getClass().getSimpleName(),
                true,
                requestId,
                java.util.Map.of());
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(body);
    }

    private ResponseEntity<ErrorResponse> badRequest(String code, String title, String message,
                                                     HttpServletRequest request) {
        String requestId = requestId(request);
        ErrorResponse body = new ErrorResponse(code, title, message, "请求参数校验未通过",
                List.of("检查输入后重试"), "", false, requestId, java.util.Map.of());
        return ResponseEntity.badRequest().body(body);
    }

    private String requestId(HttpServletRequest request) {
        Object existing = request.getAttribute(REQUEST_ID_ATTR);
        if (existing instanceof String value) {
            return value;
        }
        String generated = UUID.randomUUID().toString();
        request.setAttribute(REQUEST_ID_ATTR, generated);
        return generated;
    }
}
