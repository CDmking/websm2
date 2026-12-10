package top.cdmking.websm2.web.dto;

/**
 * 密钥导出结果：只回显文件名，不含绝对路径。
 *
 * @param warning 非空时表示需要用户注意（例如目标目录不支持权限收紧）
 */
public record ExportResponse(String format, String fileName, String keyId, String warning) {
}
