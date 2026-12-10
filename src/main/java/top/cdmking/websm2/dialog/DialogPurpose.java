package top.cdmking.websm2.dialog;

/**
 * 对话框用途：决定标题、过滤器与默认扩展名。
 * 前端只能传这些预定义值，不能传任意扩展名。
 */
public enum DialogPurpose {
    FILE_ENCRYPT(FileType.ANY),
    FILE_DECRYPT(FileType.SMC),
    KEY_IMPORT_PUB(FileType.PUB_PAIR),
    KEY_EXPORT_PUB(FileType.PUB),
    KEY_EXPORT_PRIVATE(FileType.KEY),
    KEY_EXPORT_PAIR(FileType.SMPAIR),
    VAULT_BACKUP(FileType.WSK),
    VAULT_RESTORE(FileType.WSK),
    OUTPUT_SAVE(FileType.ANY);

    public enum FileType {
        ANY,
        SMC,
        PUB,
        PUB_PAIR,
        KEY,
        SMPAIR,
        WSK
    }

    private final FileType fileType;

    DialogPurpose(FileType fileType) {
        this.fileType = fileType;
    }

    public FileType fileType() {
        return fileType;
    }
}
