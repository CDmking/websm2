package top.cdmking.websm2.web;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import top.cdmking.websm2.job.JobManager;
import top.cdmking.websm2.job.JobView;
import top.cdmking.websm2.web.dto.JobListResponse;

/**
 * 任务查询/取消（计划 10.8）：锁定时仍可访问（任务与密钥库会话正交）。
 */
@RestController
@RequestMapping("/api/jobs")
public class JobController {

    private final JobManager jobManager;

    public JobController(JobManager jobManager) {
        this.jobManager = jobManager;
    }

    @GetMapping("/{id}")
    public JobView get(@PathVariable("id") String jobId) {
        return jobManager.get(jobId);
    }

    @PostMapping("/{id}/cancel")
    public ResponseEntity<Void> cancel(@PathVariable("id") String jobId) {
        jobManager.cancel(jobId);
        return ResponseEntity.status(HttpStatus.ACCEPTED).build();
    }

    /** 刷新/新标签页时重建结果视图，不依赖浏览器存储。 */
    @GetMapping("/recent")
    public JobListResponse recent() {
        return new JobListResponse(jobManager.recent());
    }

}
