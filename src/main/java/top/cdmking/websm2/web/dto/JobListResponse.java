package top.cdmking.websm2.web.dto;

import top.cdmking.websm2.job.JobView;

import java.util.List;

/** {@code GET /api/jobs/recent}。 */
public record JobListResponse(List<JobView> items) {
}
