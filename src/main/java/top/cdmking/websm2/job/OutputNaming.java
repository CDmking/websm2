package top.cdmking.websm2.job;

import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.format.ContainerException;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Locale;

/**
 * 输出文件名推导与重名编号（计划 8.3）。
 * <p>
 * 加密：{@code 报告.pdf} → {@code 报告.pdf.smc}；解密：{@code 报告.pdf.smc} → {@code 报告.pdf}。
 * 重名时在**目标扩展名前**插入编号：{@code 报告 (1).pdf}、{@code 报告 (1).pdf.smc}。
 * 只推导名字，不触碰文件内容；最终是否可用由 {@link #unique(Path)} 判断。
 */
public final class OutputNaming {

    /** 密文容器扩展名。 */
    public static final String ENCRYPTED_SUFFIX = ".smc";

    private static final int MAX_NUMBER = 999;

    private OutputNaming() {
    }

    /** 加密输出名：原文件名后追加 {@code .smc}。 */
    public static String encryptFileName(String inputFileName) {
        if (inputFileName == null || inputFileName.isBlank()) {
            throw AppException.unprocessable("output_unavailable", "无法确定输出文件名",
                    "输入文件没有可用的文件名，无法生成输出名。");
        }
        return inputFileName + ENCRYPTED_SUFFIX;
    }

    /** 解密输出名：去掉末尾 {@code .smc}；不是密文命名时按计划 8.3 直接拒绝，不猜扩展名。 */
    public static String decryptFileName(String inputFileName) {
        if (!isEncryptedName(inputFileName)) {
            throw ContainerException.notContainer();
        }
        String stripped = inputFileName.substring(0, inputFileName.length() - ENCRYPTED_SUFFIX.length());
        if (stripped.isBlank()) {
            throw AppException.unprocessable("output_unavailable", "无法确定输出文件名",
                    "密文文件名只剩扩展名，无法推导解密后的文件名。");
        }
        return stripped;
    }

    public static boolean isEncryptedName(String fileName) {
        return fileName != null && fileName.toLowerCase(Locale.ROOT).endsWith(ENCRYPTED_SUFFIX);
    }

    /** 默认加密输出路径：与输入同目录、同名的 {@code .smc}。 */
    public static Path defaultEncryptTarget(Path input) {
        Path normalized = input.toAbsolutePath().normalize();
        return parentOf(normalized).resolve(encryptFileName(normalized.getFileName().toString()));
    }

    /** 默认解密输出路径：与输入同目录、去掉 {@code .smc} 的名字。 */
    public static Path defaultDecryptTarget(Path input) {
        Path normalized = input.toAbsolutePath().normalize();
        return parentOf(normalized).resolve(decryptFileName(normalized.getFileName().toString()));
    }

    /**
     * 返回一个当前不存在的最终路径：{@code desired} 可用就原样返回，否则按编号规则递增。
     * 只检查存在性，不创建文件（真正的“不覆盖”由任务在落盘时用 {@code CREATE_NEW} 语义保证）。
     */
    public static Path unique(Path desired) {
        Path normalized = desired.toAbsolutePath().normalize();
        if (!exists(normalized)) {
            return normalized;
        }
        String name = normalized.getFileName().toString();
        boolean encrypted = isEncryptedName(name);
        String plainPart = encrypted ? name.substring(0, name.length() - ENCRYPTED_SUFFIX.length()) : name;
        for (int number = 1; number <= MAX_NUMBER; number++) {
            String candidatePlain = numberedName(plainPart, number);
            String candidateName = encrypted ? candidatePlain + ENCRYPTED_SUFFIX : candidatePlain;
            Path candidate = normalized.resolveSibling(candidateName);
            if (!exists(candidate)) {
                return candidate;
            }
        }
        throw AppException.builder(409, "output_exists", "无法确定输出文件名",
                        "目标目录里同名文件太多，没能自动确定一个可用的文件名。")
                .reason("自动编号 " + MAX_NUMBER + " 次仍然重名")
                .next("使用「另存为」换一个目录或文件名")
                .build();
    }

    /** 在名字的最后一个扩展名前插入 {@code  (n)}；没有扩展名（或只有隐藏前缀）时追加到末尾。 */
    static String numberedName(String plainFileName, int number) {
        if (plainFileName == null || plainFileName.isBlank()) {
            return "文件 (" + number + ")";
        }
        int dot = plainFileName.lastIndexOf('.');
        if (dot <= 0) {
            return plainFileName + " (" + number + ")";
        }
        return plainFileName.substring(0, dot) + " (" + number + ")" + plainFileName.substring(dot);
    }

    private static boolean exists(Path path) {
        try {
            return Files.exists(path, LinkOption.NOFOLLOW_LINKS);
        } catch (RuntimeException e) {
            // 无法判断时按“已存在”处理，避免误判为可覆盖。
            return true;
        }
    }

    private static Path parentOf(Path file) {
        Path parent = file.getParent();
        if (parent == null) {
            throw AppException.unprocessable("output_unavailable", "无法确定输出位置",
                    "无法确定输入文件所在目录，请使用「另存为」选择输出位置。");
        }
        return parent;
    }
}
