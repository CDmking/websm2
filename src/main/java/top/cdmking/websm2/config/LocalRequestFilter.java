package top.cdmking.websm2.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Locale;
import java.util.Set;

/**
 * 本机访问边界（计划 11.1 / 11.2）：
 * <ul>
 *   <li>Host 必须是 {@code 127.0.0.1:<port>}/{@code localhost:<port>}/{@code [::1]:<port>}，防 DNS rebinding；</li>
 *   <li>写请求校验 Origin / Referer 同源，并拒绝跨站 {@code Sec-Fetch-Site}；</li>
 *   <li>给所有响应加 {@code Cache-Control: no-store} 与安全头。</li>
 * </ul>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class LocalRequestFilter extends OncePerRequestFilter {

    private static final Set<String> LOOPBACK_HOSTS = Set.of("127.0.0.1", "localhost", "[::1]", "::1");

    private static final String CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            + "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
            + "base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

    private final ActualPort actualPort;

    public LocalRequestFilter(ActualPort actualPort) {
        this.actualPort = actualPort;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        applyHeaders(response);

        String hostHeader = request.getHeader("Host");
        if (hostHeader == null || hostHeader.isBlank()) {
            reject(response, "missing_host", "缺少 Host 头", "请从启动器显示的地址访问。");
            return;
        }
        if (!isAllowedHost(hostHeader)) {
            reject(response, "host_not_allowed", "拒绝访问",
                    "只允许通过 127.0.0.1 或 localhost 访问本程序。");
            return;
        }

        String method = request.getMethod();
        boolean mutating = !("GET".equals(method) || "HEAD".equals(method) || "OPTIONS".equals(method));
        if (mutating) {
            String site = request.getHeader("Sec-Fetch-Site");
            if (site != null && !site.isBlank()
                    && !("same-origin".equals(site) || "none".equals(site))) {
                reject(response, "cross_site_blocked", "拒绝跨站请求",
                        "该操作只能从本程序页面发起。");
                return;
            }
            String origin = request.getHeader("Origin");
            String referer = request.getHeader("Referer");
            if (origin != null && !origin.isBlank()) {
                if (!isSameOrigin(origin)) {
                    reject(response, "origin_not_allowed", "拒绝跨站请求",
                            "请求来源不是本程序页面。");
                    return;
                }
            } else if (referer != null && !referer.isBlank() && !isSameOrigin(referer)) {
                reject(response, "origin_not_allowed", "拒绝跨站请求",
                        "请求来源不是本程序页面。");
                return;
            }
        }

        chain.doFilter(request, response);
    }

    private boolean isAllowedHost(String hostHeader) {
        String host = hostHeader.trim().toLowerCase(Locale.ROOT);
        String hostPart;
        String portPart = null;
        int idx = host.lastIndexOf(':');
        if (idx > 0 && !host.endsWith("]")) {
            hostPart = host.substring(0, idx);
            portPart = host.substring(idx + 1);
        } else {
            hostPart = host;
        }
        if (!LOOPBACK_HOSTS.contains(hostPart)) {
            return false;
        }
        int listening = actualPort.value();
        if (listening > 0) {
            // 计划 11.1：Host 必须带上实际监听端口
            if (portPart == null || portPart.isEmpty()) {
                return false;
            }
            try {
                return Integer.parseInt(portPart) == listening;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    private boolean isSameOrigin(String url) {
        String lower = url.toLowerCase(Locale.ROOT);
        int schemeEnd = lower.indexOf("://");
        if (schemeEnd < 0) {
            return false;
        }
        String scheme = lower.substring(0, schemeEnd);
        String rest = url.substring(schemeEnd + 3);
        int slash = rest.indexOf('/');
        String authority = (slash < 0 ? rest : rest.substring(0, slash)).toLowerCase(Locale.ROOT);
        if (authority.isEmpty()) {
            return false;
        }
        String host;
        String port;
        int idx = authority.lastIndexOf(':');
        if (idx > 0 && !authority.endsWith("]")) {
            host = authority.substring(0, idx);
            port = authority.substring(idx + 1);
        } else {
            host = authority;
            port = "http".equals(scheme) ? "80" : "443";
        }
        if (!LOOPBACK_HOSTS.contains(host)) {
            return false;
        }
        int listening = actualPort.value();
        return listening <= 0 || String.valueOf(listening).equals(port);
    }

    private void reject(HttpServletResponse response, String code, String title, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"code\":\"" + code + "\",\"title\":\"" + title
                + "\",\"message\":\"" + message + "\",\"cause\":\"本机访问边界校验未通过\","
                + "\"next\":[\"从启动器显示的地址重新打开\"],\"detail\":\"\",\"retryable\":false,"
                + "\"requestId\":\"\",\"data\":{}}");
    }

    private void applyHeaders(HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
        response.setHeader("Pragma", "no-cache");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
        response.setHeader("Content-Security-Policy", CSP);
    }
}
