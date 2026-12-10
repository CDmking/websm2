package top.cdmking.websm2.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import top.cdmking.websm2.app.AppInfoService;
import top.cdmking.websm2.vault.VaultService;
import top.cdmking.websm2.vault.VaultStatus;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 页面路由（计划 12 M4a/M4b）：模板变量全部以 {@link Map} 注入，
 * 前端用 {@code vaultStatus.sessionState} / {@code appInfo.port} 这类属性写法即可。
 * <p>
 * 页面本身是只读渲染；所有状态仍以服务端为准（刷新后由 /api 重建）。
 */
@Controller
public class PageController {

    private final VaultService vaultService;
    private final AppInfoService appInfoService;

    public PageController(VaultService vaultService, AppInfoService appInfoService) {
        this.vaultService = vaultService;
        this.appInfoService = appInfoService;
    }

    @GetMapping("/")
    public String index(Model model, HttpServletRequest request) {
        populate(model, request);
        return "index";
    }

    @GetMapping("/init")
    public String init(Model model, HttpServletRequest request) {
        populate(model, request);
        return "init";
    }

    @GetMapping("/keys")
    public String keys(Model model, HttpServletRequest request) {
        populate(model, request);
        return "keys";
    }

    @GetMapping("/help")
    public String help(Model model, HttpServletRequest request) {
        populate(model, request);
        return "help";
    }

    private void populate(Model model, HttpServletRequest request) {
        model.addAttribute("csrfToken", csrfToken(request));
        model.addAttribute("vaultStatus", vaultStatusMap());
        model.addAttribute("appInfo", appInfoMap());
    }

    private String csrfToken(HttpServletRequest request) {
        Object attribute = request.getAttribute(CsrfToken.class.getName());
        if (attribute instanceof CsrfToken token) {
            return token.getToken();
        }
        Object fallback = request.getAttribute("_csrf");
        if (fallback instanceof CsrfToken token) {
            return token.getToken();
        }
        return "";
    }

    private Map<String, Object> vaultStatusMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        try {
            VaultStatus status = vaultService.status();
            map.put("fileState", status.fileState().name());
            map.put("sessionState", status.sessionState().name());
            map.put("recordCount", status.recordCount());
            map.put("autoLockSeconds", status.autoLockSeconds());
            map.put("autoLockRemainingSeconds", status.autoLockRemainingSeconds());
            map.put("keyringLabel", status.keyringLabel());
            map.put("backupAvailable", status.backupAvailable());
            map.put("backupVisible", status.backupVisible());
        } catch (RuntimeException e) {
            map.put("fileState", "IO_ERROR");
            map.put("sessionState", "LOCKED");
            map.put("recordCount", 0);
            map.put("autoLockSeconds", 900);
            map.put("autoLockRemainingSeconds", 0);
            map.put("keyringLabel", "data/keyring.wsk");
            map.put("backupAvailable", false);
            map.put("backupVisible", false);
        }
        return map;
    }

    private Map<String, Object> appInfoMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        try {
            AppInfoService.AppInfo info = appInfoService.info();
            map.put("version", info.version());
            map.put("port", info.port());
            map.put("url", info.url());
            map.put("keyringLabel", info.keyringLabel());
            map.put("logLabel", info.logLabel());
            map.put("activeJobs", info.activeJobs());
            map.put("vaultState", info.vaultState());
            map.put("vaultFileState", info.vaultFileState());
        } catch (RuntimeException e) {
            map.put("version", "0.0.1");
            map.put("port", 10030);
            map.put("url", "http://127.0.0.1:10030");
            map.put("keyringLabel", "data/keyring.wsk");
            map.put("logLabel", "logs/websm2.log");
            map.put("activeJobs", 0);
            map.put("vaultState", "LOCKED");
            map.put("vaultFileState", "MISSING");
        }
        return map;
    }
}
