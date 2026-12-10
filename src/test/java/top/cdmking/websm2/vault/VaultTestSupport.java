package top.cdmking.websm2.vault;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

/**
 * W2 测试夹具：固定 SM2 密钥对（由 Kona 1.0.25 {@code EC/curveSM2} 生成）、
 * 造库辅助方法。测试只使用 {@code target/} 下的临时目录，不写项目 {@code data/}。
 */
public final class VaultTestSupport {

    /** 固定密钥对 A（测试专用，绝不用于真实数据）。 */
    public static final byte[] SPKI_A = VaultCrypto.unhex(
            "3059301306072a8648ce3d020106082a811ccf5501822d03420004"
                    + "785ccf1921dd822b085b3ae7f23d2cee7b56a600db8c980afc9840666d6adcbb"
                    + "38f44843b2199ec5ff294ee9fda9a3183f5a7b9114d2efcf14fb3b93bc166d28");
    public static final byte[] PKCS8_A = VaultCrypto.unhex(
            "3041020100301306072a8648ce3d020106082a811ccf5501822d042730250201010420"
                    + "3243aede69206affa404fe7a99c1734b9a63f345846622c48fb629be2dfa4fa4");

    /** 固定密钥对 B。 */
    public static final byte[] SPKI_B = VaultCrypto.unhex(
            "3059301306072a8648ce3d020106082a811ccf5501822d03420004"
                    + "36470b635a6cfe8ecbc465b950d4fbb40e404f94044474d97be3bade13b5719d"
                    + "0de19c5c4941764c08956137dde5c52d95eb9e3b1b86fe5b8e169996fd683999");
    public static final byte[] PKCS8_B = VaultCrypto.unhex(
            "3041020100301306072a8648ce3d020106082a811ccf5501822d042730250201010420"
                    + "7c27fb096528b14e6784fd58f4ab3519867e802874a957bb02e70cfb94557d6f");

    /** 固定密钥对 C。 */
    public static final byte[] SPKI_C = VaultCrypto.unhex(
            "3059301306072a8648ce3d020106082a811ccf5501822d03420004"
                    + "11be0710727d7ee47e0ba79d1ae91cafd5f86cd5504e2ce202b9dba55c20400f"
                    + "e6c3b9adb76f53552155ea651a54f6d642ee63f6fabf999d259234a52a8174c3");
    public static final byte[] PKCS8_C = VaultCrypto.unhex(
            "3041020100301306072a8648ce3d020106082a811ccf5501822d042730250201010420"
                    + "1ea5c2231515b1c353029f09a13cfa2f814f41eac4ca860a1517eeafcbdf1750");

    /** 测试库统一使用 PBKDF2 下限（10 万次），兼顾正确性与测试耗时。 */
    public static final int TEST_ITERATIONS = 100_000;

    private VaultTestSupport() {
    }

    public static char[] password(String text) {
        return text.toCharArray();
    }

    public static VaultService service(Path mainFile, Path backupFile) {
        return new VaultService(mainFile, backupFile, Duration.ofMinutes(15), TEST_ITERATIONS, 0L);
    }

    public static VaultService service(Path mainFile, Path backupFile, Duration autoLock,
                                       long unlockFailureDelayMillis) {
        return new VaultService(mainFile, backupFile, autoLock, TEST_ITERATIONS,
                unlockFailureDelayMillis);
    }

    /** 用口令派生 KEK（造库用）。 */
    public static byte[] kek(char[] password, byte[] salt, int iterations) {
        return VaultCrypto.pbkdf2HmacSm3(password, salt, iterations, VaultCrypto.KEK_BYTES);
    }

    /** 造一条密钥对记录：私钥用给定 KEK 包装。 */
    public static KeyRecord keyPairRecord(byte[] spki, byte[] pkcs8, byte[] kek, String alias,
                                          TrustState trust, long createdAt) {
        KeyRecord record = baseRecord(spki, alias, trust, createdAt);
        record.type(KeyType.KEYPAIR)
                .usageMask(Usage.ALL)
                .privSalt(VaultCrypto.randomBytes(VaultFormat.PRIV_SALT_BYTES));
        byte[] recKey = VaultCrypto.hkdfSm3(kek, record.privSalt(), VaultCrypto.HKDF_INFO_PRIV,
                VaultCrypto.REC_KEY_BYTES);
        try {
            record.privBlob(VaultCrypto.wrapPrivateKey(recKey, pkcs8, VaultFormat.recordAad(record)));
        } finally {
            VaultCrypto.wipe(recKey);
        }
        return record;
    }

    /** 造一条联系人公钥记录（无私钥）。 */
    public static KeyRecord publicRecord(byte[] spki, String alias, TrustState trust, long createdAt) {
        KeyRecord record = baseRecord(spki, alias, trust, createdAt);
        record.type(KeyType.PUBLIC)
                .usageMask(Usage.SEND.bit() | Usage.VERIFY.bit())
                .privSalt(new byte[VaultFormat.PRIV_SALT_BYTES])
                .privBlob(new byte[0]);
        return record;
    }

    private static KeyRecord baseRecord(byte[] spki, String alias, TrustState trust, long createdAt) {
        return new KeyRecord()
                .recordId(UUID.randomUUID())
                .keyId(VaultFormat.keyIdOfSpki(spki))
                .spki(spki.clone())
                .alias(alias)
                .note("")
                .trust(trust)
                .createdAt(createdAt)
                .updatedAt(createdAt);
    }

    /** 按指定口令与记录造一个合法 WSK1 主文件（测试直接从文件开始，绕过 generate 的 crypto 依赖）。 */
    public static void seed(Path mainFile, Path backupFile, char[] password, List<KeyRecord> records,
                            long generation) throws IOException {
        seedWith(mainFile, backupFile, password, generation, kek -> records);
    }

    /**
     * 造库并允许用派生出的 KEK 包装私钥，确保造出的记录能被同一口令解锁。
     *
     * @param recordsFactory 入参为按口令派生的 KEK（用于包装测试私钥）
     */
    public static void seedWith(Path mainFile, Path backupFile, char[] password, long generation,
                                java.util.function.Function<byte[], List<KeyRecord>> recordsFactory)
            throws IOException {
        byte[] salt = VaultCrypto.randomBytes(VaultFormat.KDF_SALT_BYTES);
        byte[] kek = VaultCrypto.pbkdf2HmacSm3(password, salt, TEST_ITERATIONS,
                VaultCrypto.KEK_BYTES);
        byte[] macKey = VaultCrypto.hkdfSm3(kek, salt, VaultCrypto.HKDF_INFO_MAC,
                VaultCrypto.MAC_KEY_BYTES);
        List<KeyRecord> records;
        try {
            records = recordsFactory.apply(kek);
        } catch (RuntimeException e) {
            VaultCrypto.wipe(kek);
            VaultCrypto.wipe(macKey);
            throw e;
        }
        VaultFormat.Header header = new VaultFormat.Header(VaultFormat.CURRENT_VERSION,
                VaultFormat.FLAG_HAS_MAC, VaultFormat.KDF_ALG_PBKDF2_HMAC_SM3, TEST_ITERATIONS,
                salt, generation, records.size());
        VaultStore store = new VaultStore(mainFile, backupFile);
        try {
            store.writeMain(header, records, macKey);
        } finally {
            VaultCrypto.wipe(kek);
            VaultCrypto.wipe(macKey);
        }
    }
}
