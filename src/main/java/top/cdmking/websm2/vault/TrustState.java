package top.cdmking.websm2.vault;

/** 本地信任状态，不是 CA 结论。 */
public enum TrustState {
    /** 本机生成或导入的私钥对，自动信任。 */
    OWN(0),
    /** 手动导入并确认指纹的联系人公钥。 */
    TRUSTED(1),
    /** 已导入但未确认，不能用于验签。 */
    UNVERIFIED(2);

    private final int code;

    TrustState(int code) {
        this.code = code;
    }

    public int code() {
        return code;
    }

    public static TrustState of(int code) {
        for (TrustState t : values()) {
            if (t.code == code) {
                return t;
            }
        }
        return null;
    }
}
