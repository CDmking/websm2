package top.cdmking.websm2.web;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import top.cdmking.websm2.app.AppInfoService;
import top.cdmking.websm2.app.AppLifecycleService;
import top.cdmking.websm2.web.dto.QuitRequest;

import java.util.Map;

/**
 * 应用信息与生命周期（计划 10.10）：版本、实际端口、显示标签、退出。
 */
@RestController
@RequestMapping("/api/app")
public class AppController {

    private final AppInfoService appInfoService;
    private final AppLifecycleService appLifecycleService;

    public AppController(AppInfoService appInfoService, AppLifecycleService appLifecycleService) {
        this.appInfoService = appInfoService;
        this.appLifecycleService = appLifecycleService;
    }

    @GetMapping("/info")
    public AppInfoService.AppInfo info() {
        return appInfoService.info();
    }

    /** 诊断信息：版本、端口、文件状态、活动任务数、日志标签；不含口令/绝对路径/私钥。 */
    @GetMapping("/diagnostics")
    public Map<String, Object> diagnostics() {
        return appLifecycleService.diagnostics();
    }

    @PostMapping("/quit")
    public ResponseEntity<Void> quit(@RequestBody(required = false) QuitRequest request) {
        boolean force = request != null && Boolean.TRUE.equals(request.force());
        appLifecycleService.requestQuit(force);
        return ResponseEntity.status(HttpStatus.ACCEPTED).build();
    }
}
