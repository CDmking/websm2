package top.cdmking.websm2.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.DefaultCsrfToken;

import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * 进程内 CSRF token（计划 6.4 / 11.2）：不写 Cookie、不建 HttpSession、不落浏览器存储。
 * <p>
 * 进程启动时生成一个随机 token，所有页面通过 {@code <meta name="_csrf">} 读取同一个值，
 * JS 用 {@code X-CSRF-TOKEN} 头回传。刷新/新标签页都能拿到同一个 token，不依赖浏览器持久化。
 */
public class InMemoryCsrfTokenRepository implements CsrfTokenRepository {

    public static final String HEADER_NAME = "X-CSRF-TOKEN";
    public static final String PARAMETER_NAME = "_csrf";

    private final String token;

    public InMemoryCsrfTokenRepository() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        this.token = HexFormat.of().formatHex(bytes);
    }

    @Override
    public CsrfToken generateToken(HttpServletRequest request) {
        return new DefaultCsrfToken(HEADER_NAME, PARAMETER_NAME, token);
    }

    @Override
    public void saveToken(CsrfToken csrfToken, HttpServletRequest request, HttpServletResponse response) {
        // 进程级 token，永远不写 Cookie/Session
    }

    @Override
    public CsrfToken loadToken(HttpServletRequest request) {
        String presented = request.getHeader(HEADER_NAME);
        if (presented == null || presented.isBlank()) {
            presented = request.getParameter(PARAMETER_NAME);
        }
        if (presented != null && constantTimeEquals(presented.trim())) {
            return new DefaultCsrfToken(HEADER_NAME, PARAMETER_NAME, token);
        }
        return null;
    }

    private boolean constantTimeEquals(String presented) {
        return java.security.MessageDigest.isEqual(
                presented.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
}
