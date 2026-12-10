package top.cdmking.websm2.vault;

import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * 密钥库记录（一条 = 一个 SM2 密钥对或一个联系人公钥）。
 * <p>
 * 该类型在 vault / export / web 之间传递；字段语义见计划 7.3。
 * {@code spki} 始终是规范化 X.509 SPKI DER；{@code privBlob} 是 {@code 12B IV ‖ 密文 ‖ 16B tag}。
 */
public final class KeyRecord {

    private UUID recordId;
    private KeyType type;
    private int usageMask;
    private TrustState trust;
    private String keyId;
    private long createdAt;
    private long updatedAt;
    private byte[] privSalt;
    private String alias;
    private String note;
    private byte[] spki;
    private byte[] privBlob;

    /** 运行期缓存，不参与序列化。 */
    private transient PublicKey publicKey;

    public KeyRecord() {
        this.recordId = UUID.randomUUID();
        this.type = KeyType.KEYPAIR;
        this.usageMask = Usage.ALL;
        this.trust = TrustState.OWN;
        this.createdAt = System.currentTimeMillis();
        this.updatedAt = this.createdAt;
        this.alias = "";
        this.note = "";
        this.privSalt = new byte[16];
        this.spki = new byte[0];
        this.privBlob = new byte[0];
    }

    public UUID recordId() {
        return recordId;
    }

    public KeyRecord recordId(UUID recordId) {
        this.recordId = recordId;
        return this;
    }

    public KeyType type() {
        return type;
    }

    public KeyRecord type(KeyType type) {
        this.type = type;
        return this;
    }

    public int usageMask() {
        return usageMask;
    }

    public KeyRecord usageMask(int usageMask) {
        this.usageMask = usageMask;
        return this;
    }

    public TrustState trust() {
        return trust;
    }

    public KeyRecord trust(TrustState trust) {
        this.trust = trust;
        return this;
    }

    public String keyId() {
        return keyId;
    }

    public KeyRecord keyId(String keyId) {
        this.keyId = keyId;
        return this;
    }

    public long createdAt() {
        return createdAt;
    }

    public KeyRecord createdAt(long createdAt) {
        this.createdAt = createdAt;
        return this;
    }

    public long updatedAt() {
        return updatedAt;
    }

    public KeyRecord updatedAt(long updatedAt) {
        this.updatedAt = updatedAt;
        return this;
    }

    public byte[] privSalt() {
        return privSalt;
    }

    public KeyRecord privSalt(byte[] privSalt) {
        this.privSalt = privSalt;
        return this;
    }

    public String alias() {
        return alias;
    }

    public KeyRecord alias(String alias) {
        this.alias = alias;
        return this;
    }

    public String note() {
        return note;
    }

    public KeyRecord note(String note) {
        this.note = note;
        return this;
    }

    public byte[] spki() {
        return spki;
    }

    public KeyRecord spki(byte[] spki) {
        this.spki = spki;
        return this;
    }

    public byte[] privBlob() {
        return privBlob;
    }

    public KeyRecord privBlob(byte[] privBlob) {
        this.privBlob = privBlob;
        return this;
    }

    public PublicKey publicKeyCache() {
        return publicKey;
    }

    public KeyRecord publicKeyCache(PublicKey publicKey) {
        this.publicKey = publicKey;
        return this;
    }

    public boolean hasPrivateKey() {
        return type == KeyType.KEYPAIR && privBlob != null && privBlob.length > 0;
    }

    public List<Usage> usages() {
        return new ArrayList<>(Usage.of(usageMask));
    }

    public Instant createdInstant() {
        return Instant.ofEpochMilli(createdAt);
    }

    public Instant updatedInstant() {
        return Instant.ofEpochMilli(updatedAt);
    }

    /** 指纹的显示形式：8 组 4 位大写十六进制，空格分隔。 */
    public String groupedFingerprint() {
        return formatFingerprint(keyId);
    }

    public static String formatFingerprint(String hex) {
        if (hex == null || hex.isEmpty()) {
            return "";
        }
        String upper = hex.toUpperCase(java.util.Locale.ROOT);
        List<String> groups = new ArrayList<>();
        for (int i = 0; i < upper.length(); i += 4) {
            groups.add(upper.substring(i, Math.min(upper.length(), i + 4)));
        }
        return String.join(" ", groups);
    }

    public static String shortFingerprint(String hex) {
        if (hex == null || hex.length() < 8) {
            return hex == null ? "" : hex.toUpperCase(java.util.Locale.ROOT);
        }
        return hex.substring(0, 8).toUpperCase(java.util.Locale.ROOT);
    }

    @Override
    public String toString() {
        return "KeyRecord[recordId=" + recordId + ", type=" + type + ", trust=" + trust
                + ", alias=" + alias + ", keyId=" + shortFingerprint(keyId) + "]";
    }
}
