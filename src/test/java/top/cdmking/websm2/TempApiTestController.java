package top.cdmking.websm2;

import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 仅在 {@code test} profile 下注册的探针端点：用于验证 CSRF、安全头与「无 Set-Cookie」。
 */
@RestController
@Profile("test")
public class TempApiTestController {

    @GetMapping("/api/_test/ping")
    public Map<String, Object> ping() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        return body;
    }

    @PostMapping("/api/_test/echo")
    public Map<String, Object> echo(@RequestBody(required = false) Map<String, Object> body) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("received", body);
        return result;
    }
}
