package top.cdmking.websm2.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;

/**
 * 最小安全配置（计划 6.4 / 11.2）：
 * <ul>
 *   <li>{@code permitAll}——访问控制靠 loopback 绑定 + Host/Origin/Sec-Fetch 校验 + CSRF；</li>
 *   <li>CSRF 开启，使用进程内 token 仓库；不用 Cookie/HttpSession；</li>
 *   <li>{@code STATELESS}；关闭 formLogin / httpBasic / logout / requestCache。</li>
 * </ul>
 */
@Configuration
public class SecurityConfig {

    @Bean
    public InMemoryCsrfTokenRepository inMemoryCsrfTokenRepository() {
        return new InMemoryCsrfTokenRepository();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http,
                                                   InMemoryCsrfTokenRepository repository) throws Exception {
        CsrfTokenRequestAttributeHandler requestHandler = new CsrfTokenRequestAttributeHandler();
        requestHandler.setCsrfRequestAttributeName(null);

        http
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .csrf(csrf -> csrf
                        .csrfTokenRepository(repository)
                        .csrfTokenRequestHandler(requestHandler))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .exceptionHandling(handling -> handling
                        .accessDeniedHandler((request, response, exception) ->
                                writeJson(response))
                        .authenticationEntryPoint((request, response, exception) ->
                                writeJson(response)))
                .headers(headers -> headers.disable());
        return http.build();
    }

    /**
     * CSRF/Host 等被拒绝时也返回统一 JSON 结构（计划 10.1），而不是默认的 HTML 错误页。
     */
    private static void writeJson(HttpServletResponse response) throws java.io.IOException {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json;charset=UTF-8");
        response.getOutputStream().write(("{\"code\":\"csrf_failed\",\"title\":\"请求被拒绝\","
                + "\"message\":\"请求缺少有效的安全令牌，请刷新页面后重试。\","
                + "\"cause\":\"CSRF 校验未通过\",\"next\":[\"刷新页面后重试\"],"
                + "\"detail\":\"\",\"retryable\":true,\"requestId\":\"\",\"data\":{}}")
                .getBytes(StandardCharsets.UTF_8));
    }
}
