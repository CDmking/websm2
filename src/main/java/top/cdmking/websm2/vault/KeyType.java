package top.cdmking.websm2.vault;

/** 密钥库记录类型（WSK1 record.type）。 */
public enum KeyType {
    KEYPAIR(1),
    PUBLIC(2);

    private final int code;

    KeyType(int code) {
        this.code = code;
    }

    public int code() {
        return code;
    }

    public static KeyType of(int code) {
        for (KeyType t : values()) {
            if (t.code == code) {
                return t;
            }
        }
        return null;
    }
}
