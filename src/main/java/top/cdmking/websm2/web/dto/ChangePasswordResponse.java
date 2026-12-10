package top.cdmking.websm2.web.dto;

/** 改口令响应：必须说明旧备份仍使用旧口令。 */
public record ChangePasswordResponse(String backupNote) {
}
