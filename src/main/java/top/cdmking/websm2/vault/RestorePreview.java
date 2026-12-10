package top.cdmking.websm2.vault;

import java.util.List;

/**
 * 恢复预览（计划 10.4）：只读备份文件并校验口令，不替换、不消费文件。
 *
 * @param fileName    所选备份文件的显示名（只含文件名，不含绝对路径）
 * @param recordCount 备份中的记录数
 * @param aliasPreview 别名预览（最多若干条，供确认对话框展示）
 * @param generation  备份文件头中的 generation
 * @param backupLabel 备份来源标签（外部文件为文件名，本机 .bak 为固定中文标签）
 */
public record RestorePreview(String fileName, int recordCount, List<String> aliasPreview,
                             long generation, String backupLabel) {
}
