package top.cdmking.websm2.web;

import top.cdmking.websm2.error.AppException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

/**
 * 输出命名规则（计划 8.3）：
 * 加密 {@code 报告.pdf → 报告.pdf.smc}、解密 {@code 报告.pdf.smc → 报告.pdf}；
 * 重名在**目标扩展名前**插入编号：{@code 报告 (1).pdf}、{@code 报告 (1).pdf.smc}。
 * <p>
 * 这里只计算“建议的最终路径”；真正的落盘由任务层用不覆盖语义完成。
 */
public final class OutputNaming {

    public static final String CIPHER_SUFFIX = ".smc";
    private static final int MAX_ATTEMPTS = 200;

    private OutputNaming() {
    }

    /** 加密输出的候选路径：{@code <dir>/<输入名>.smc}，重名时 {@code <stem> (n)<ext>.smc}。 */
    public static Path cipherTarget(Path directory, String inputFileName) {
        String base = inputFileName + CIPHER_SUFFIX;
        Path candidate = directory.resolve(base);
        if (!Files.exists(candidate)) {
            return candidate;
        }
        String stem = stemOf(inputFileName);
        String extension = extensionOf(inputFileName);
        for (int i = 1; i <= MAX_ATTEMPTS; i++) {
            Path next = directory.resolve(stem + " (" + i + ")" + extension + CIPHER_SUFFIX);
            if (!Files.exists(next)) {
                return next;
            }
        }
        throw AppException.conflict("name_exhausted", "同名文件过多",
                "请先整理该目录中的同名文件，或使用“另存为”。");
    }

    /** 解密输出的候选路径：{@code <dir>/<去掉 .smc>}，重名时 {@code <stem> (n)<ext>}。 */
    public static Path plainTarget(Path directory, String cipherFileName) {
        String plainName = stripCipherSuffix(cipherFileName);
        Path candidate = directory.resolve(plainName);
        if (!Files.exists(candidate)) {
            return candidate;
        }
        String stem = stemOf(plainName);
        String extension = extensionOf(plainName);
        for (int i = 1; i <= MAX_ATTEMPTS; i++) {
            Path next = directory.resolve(stem + " (" + i + ")" + extension);
            if (!Files.exists(next)) {
                return next;
            }
        }
        throw AppException.conflict("name_exhausted", "同名文件过多",
                "请先整理该目录中的同名文件，或使用“另存为”。");
    }

    public static String stripCipherSuffix(String fileName) {
        if (fileName != null && fileName.toLowerCase(Locale.ROOT).endsWith(CIPHER_SUFFIX)) {
            String plain = fileName.substring(0, fileName.length() - CIPHER_SUFFIX.length());
            if (!plain.isEmpty()) {
                return plain;
            }
        }
        return fileName;
    }

    public static boolean isCipherFileName(String fileName) {
        return fileName != null && fileName.toLowerCase(Locale.ROOT).endsWith(CIPHER_SUFFIX);
    }

    private static String stemOf(String fileName) {
        int dot = fileName.lastIndexOf('.');
        return dot > 0 ? fileName.substring(0, dot) : fileName;
    }

    private static String extensionOf(String fileName) {
        int dot = fileName.lastIndexOf('.');
        return dot > 0 ? fileName.substring(dot) : "";
    }
}
