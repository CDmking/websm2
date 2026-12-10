package top.cdmking.websm2.web.dto;

/** {@code POST /api/app/quit}：有活动任务时需 {@code force=true}。 */
public record QuitRequest(Boolean force) {
}
