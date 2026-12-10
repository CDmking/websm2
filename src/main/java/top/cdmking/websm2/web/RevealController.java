package top.cdmking.websm2.web;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.job.JobManager;
import top.cdmking.websm2.web.dto.RevealRequest;
import top.cdmking.websm2.windows.ExplorerService;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 在资源管理器中定位输出文件（计划 9.5 / 10.8）：只接受服务端生成的 {@code jobId}，
 * 由服务端映射到任务输出路径——前端不能传任意路径。
 */
@RestController
public class RevealController {

    private final JobManager jobManager;
    private final ExplorerService explorerService;

    public RevealController(JobManager jobManager, ExplorerService explorerService) {
        this.jobManager = jobManager;
        this.explorerService = explorerService;
    }

    @PostMapping("/api/reveal")
    public ResponseEntity<Void> reveal(@Valid @RequestBody RevealRequest request) {
        Path output = jobManager.outputPath(request.jobId());
        if (output == null || !Files.exists(output)) {
            throw AppException.notFound("output_missing", "输出文件不见了",
                    "它可能已被移动或删除。请查看保存目录。");
        }
        try {
            explorerService.reveal(output);
        } catch (IOException e) {
            throw AppException.internal("reveal_failed", "无法打开资源管理器",
                    "请手动打开保存目录。", e);
        }
        return ResponseEntity.noContent().build();
    }
}
