package top.cdmking.websm2.vault;

import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** WSK1 结构解析与完整性校验（计划 7.3 / 13.1）。 */
class VaultFormatTest {

    private static final byte[] MAC_KEY = VaultCrypto.unhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    @Test
    void roundTripPreservesAllFields() {
        byte[] kek = VaultCrypto.randomBytes(32);
        long now = 1_800_000_000_000L;
        KeyRecord pair = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, kek, "我的密钥", TrustState.OWN, now);
        pair.note("这是一条备注");
        KeyRecord contact = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B, "张三",
                TrustState.TRUSTED, now + 1);
        contact.note("同事公钥");
        VaultFormat.Header header = new VaultFormat.Header(VaultFormat.CURRENT_VERSION,
                VaultFormat.FLAG_HAS_MAC, VaultFormat.KDF_ALG_PBKDF2_HMAC_SM3, 200_000,
                VaultCrypto.randomBytes(16), 7L, 2);

        byte[] raw = VaultFormat.encode(header, List.of(pair, contact), MAC_KEY);
        VaultFormat.Contents contents = VaultFormat.parse(raw);

        assertEquals(7L, contents.header().generation());
        assertEquals(200_000, contents.header().kdfIterations());
        assertEquals(2, contents.header().recordCount());
        assertEquals(2, contents.records().size());
        assertTrue(contents.bodyEnd() > VaultFormat.HEADER_SIZE);
        assertTrue(VaultFormat.verifyMac(contents, MAC_KEY));

        KeyRecord parsedPair = contents.records().get(0);
        assertEquals(pair.recordId(), parsedPair.recordId());
        assertEquals(pair.keyId(), parsedPair.keyId());
        assertEquals(KeyType.KEYPAIR, parsedPair.type());
        assertEquals(TrustState.OWN, parsedPair.trust());
        assertEquals("我的密钥", parsedPair.alias());
        assertEquals("这是一条备注", parsedPair.note());
        assertEquals(now, parsedPair.createdAt());
        assertTrue(parsedPair.hasPrivateKey());
        assertArrayEquals(pair.spki(), parsedPair.spki());
        assertArrayEquals(pair.privSalt(), parsedPair.privSalt());
        assertArrayEquals(pair.privBlob(), parsedPair.privBlob());

        KeyRecord parsedContact = contents.records().get(1);
        assertEquals(KeyType.PUBLIC, parsedContact.type());
        assertEquals(TrustState.TRUSTED, parsedContact.trust());
        assertEquals("张三", parsedContact.alias());
        assertFalse(parsedContact.hasPrivateKey());
        assertArrayEquals(new byte[16], parsedContact.privSalt());
    }

    @Test
    void structureHashDetectsAnyByteTamper() {
        byte[] raw = sampleFile();
        // spki 区域（记录体内部）任一字节被改 → 结构摘要不匹配
        byte[] tampered = raw.clone();
        tampered[48 + 4 + 16 + 1 + 1 + 1 + 1 + 4] ^= 0x01;
        assertThrows(VaultFormat.FormatException.class, () -> VaultFormat.parse(tampered));
    }

    @Test
    void fileMacDetectsPayloadTamperAfterRehashedStructure() {
        byte[] raw = sampleFile();
        byte[] tampered = modifyAndRehash(raw, copy -> copy[48 + 4 + 16 + 1] ^= 0x01);
        VaultFormat.Contents contents = VaultFormat.parse(tampered);
        assertNotNull(contents);
        assertFalse(VaultFormat.verifyMac(contents, MAC_KEY));
        assertFalse(VaultFormat.verifyMac(contents, VaultCrypto.randomBytes(32)));
    }

    @Test
    void truncationAndTrailingBytesRejected() {
        byte[] raw = sampleFile();
        assertThrows(VaultFormat.FormatException.class,
                () -> VaultFormat.parse(java.util.Arrays.copyOf(raw, raw.length - 1)));
        assertThrows(VaultFormat.FormatException.class,
                () -> VaultFormat.parse(java.util.Arrays.copyOf(raw, raw.length - VaultFormat.TAIL_BYTES)));
        assertThrows(VaultFormat.FormatException.class,
                () -> VaultFormat.parse(java.util.Arrays.copyOf(raw, 48)));
        byte[] longer = new byte[raw.length + 1];
        System.arraycopy(raw, 0, longer, 0, raw.length);
        longer[raw.length] = 0x00;
        assertThrows(VaultFormat.FormatException.class, () -> VaultFormat.parse(longer));
    }

    @Test
    void newerVersionIsDistinguishedFromCorruption() {
        byte[] raw = sampleFile();
        byte[] patched = raw.clone();
        patched[4] = 0x02;
        VaultFormat.FormatException error = assertThrows(VaultFormat.FormatException.class,
                () -> VaultFormat.parse(patched));
        assertEquals(VaultFileState.NEWER_VERSION, error.state());
    }

    @Test
    void invalidHeaderFieldsRejected() {
        byte[] raw = sampleFile();
        assertCorrupt(raw, copy -> copy[5] = 0x00);          // flags 丢失 bit0
        assertCorrupt(raw, copy -> copy[5] = 0x03);          // flags 未知位
        assertCorrupt(raw, copy -> copy[6] = 0x02);          // kdfAlg 非 1
        assertCorrupt(raw, copy -> copy[7] = 0x01);          // reserved 非 0
        assertCorrupt(raw, copy -> copy[40] = 0x01);         // 尾部保留区非 0
        assertCorrupt(raw, copy -> copy[4] = 0x00);          // version 0
        // 迭代次数越界：99999 与 2000001
        assertCorrupt(raw, copy -> writeU32(copy, 8, 99_999));
        assertCorrupt(raw, copy -> writeU32(copy, 8, 2_000_001));
        // 记录数超限
        assertCorrupt(raw, copy -> writeU32(copy, 36, 5000));
        // 记录数被清零但记录仍在（尾部长度必然不匹配）
        assertCorrupt(raw, copy -> writeU32(copy, 36, 0));
    }

    @Test
    void unknownRecordFieldsRejected() {
        byte[] raw = sampleFile();
        assertCorrupt(raw, copy -> copy[68] = 0x03);   // type 未知
        assertCorrupt(raw, copy -> copy[69] = 0x10);   // usageMask 超出低 4 位
        assertCorrupt(raw, copy -> copy[70] = 0x03);   // trust 超出 0–2
        assertCorrupt(raw, copy -> copy[71] = 0x01);   // reserved 非 0
        // keyId 与 SPKI 不一致
        assertCorrupt(raw, copy -> copy[72] ^= 0x01);
    }

    @Test
    void duplicateKeyIdRecordIdAndAliasRejected() {
        byte[] kek = VaultCrypto.randomBytes(32);
        KeyRecord first = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, kek, "Alice", TrustState.OWN, 1L);
        KeyRecord duplicateKeyId = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, kek, "另一个", TrustState.OWN, 2L);
        KeyRecord duplicateRecordId = new KeyRecord()
                .recordId(first.recordId())
                .type(KeyType.KEYPAIR)
                .usageMask(Usage.ALL)
                .trust(TrustState.OWN)
                .keyId(VaultFormat.keyIdOfSpki(VaultTestSupport.SPKI_B))
                .createdAt(3L)
                .updatedAt(3L)
                .privSalt(VaultCrypto.randomBytes(16))
                .alias("另外两个")
                .note("")
                .spki(VaultTestSupport.SPKI_B.clone())
                .privBlob(VaultCrypto.randomBytes(29));
        VaultFormat.Header header = header(2);
        byte[] duplicateKeyIdFile = VaultFormat.encode(header, List.of(first, duplicateKeyId), MAC_KEY);
        assertThrows(VaultFormat.FormatException.class, () -> VaultFormat.parse(duplicateKeyIdFile));

        byte[] duplicateIdFile = VaultFormat.encode(header, List.of(first, duplicateRecordId), MAC_KEY);
        assertThrows(VaultFormat.FormatException.class, () -> VaultFormat.parse(duplicateIdFile));

        KeyRecord sameAliasDifferentCase = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_C,
                "alice", TrustState.UNVERIFIED, 4L);
        byte[] duplicateAliasFile = VaultFormat.encode(header, List.of(first, sameAliasDifferentCase),
                MAC_KEY);
        assertThrows(VaultFormat.FormatException.class, () -> VaultFormat.parse(duplicateAliasFile));
    }

    @Test
    void reorderedRecordsFailMacVerification() {
        byte[] kek = VaultCrypto.randomBytes(32);
        KeyRecord first = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, kek, "甲", TrustState.OWN, 1L);
        KeyRecord second = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B, "乙",
                TrustState.TRUSTED, 2L);
        byte[] raw = VaultFormat.encode(header(2), List.of(first, second), MAC_KEY);
        int firstLen = readU32(raw, 48);
        int secondStart = 48 + 4 + firstLen;
        int secondLen = readU32(raw, secondStart);
        byte[] swapped = raw.clone();
        System.arraycopy(raw, 48, swapped, 48 + 4 + secondLen, 4 + firstLen);
        System.arraycopy(raw, secondStart, swapped, 48, 4 + secondLen);
        byte[] rehashed = modifyAndRehash(swapped, copy -> {
        });
        VaultFormat.Contents contents = VaultFormat.parse(rehashed);
        assertEquals(2, contents.records().size());
        assertFalse(VaultFormat.verifyMac(contents, MAC_KEY));
    }

    @Test
    void invalidRecordContentRejectedOnEncode() {
        byte[] kek = VaultCrypto.randomBytes(32);
        KeyRecord longAlias = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_A,
                "a".repeat(65), TrustState.UNVERIFIED, 1L);
        assertThrows(IllegalArgumentException.class,
                () -> VaultFormat.encode(header(1), List.of(longAlias), MAC_KEY));

        KeyRecord longNote = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B, "备注超长",
                TrustState.UNVERIFIED, 1L);
        longNote.note("n".repeat(257));
        assertThrows(IllegalArgumentException.class,
                () -> VaultFormat.encode(header(1), List.of(longNote), MAC_KEY));

        KeyRecord badPublic = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_C, "公钥带私钥",
                TrustState.UNVERIFIED, 1L);
        badPublic.privBlob(VaultCrypto.randomBytes(29));
        assertThrows(IllegalArgumentException.class,
                () -> VaultFormat.encode(header(1), List.of(badPublic), MAC_KEY));

        KeyRecord badPair = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, kek, "密钥对缺私钥", TrustState.OWN, 1L);
        badPair.privBlob(new byte[0]);
        assertThrows(IllegalArgumentException.class,
                () -> VaultFormat.encode(header(1), List.of(badPair), MAC_KEY));

        KeyRecord wrongKeyId = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B, "keyId 错误",
                TrustState.UNVERIFIED, 1L);
        wrongKeyId.keyId(VaultFormat.keyIdOfSpki(VaultTestSupport.SPKI_A));
        assertThrows(IllegalArgumentException.class,
                () -> VaultFormat.encode(header(1), List.of(wrongKeyId), MAC_KEY));
    }

    @Test
    void emptyVaultRoundTrip() {
        VaultFormat.Header header = header(0);
        byte[] raw = VaultFormat.encode(header, List.of(), MAC_KEY);
        assertEquals(VaultFormat.MIN_FILE_BYTES, raw.length);
        VaultFormat.Contents contents = VaultFormat.parse(raw);
        assertEquals(0, contents.records().size());
        assertTrue(VaultFormat.verifyMac(contents, MAC_KEY));
    }

    // ---- 辅助 ----

    private static VaultFormat.Header header(int recordCount) {
        return new VaultFormat.Header(VaultFormat.CURRENT_VERSION, VaultFormat.FLAG_HAS_MAC,
                VaultFormat.KDF_ALG_PBKDF2_HMAC_SM3, 100_000,
                VaultCrypto.randomBytes(16), 3L, recordCount);
    }

    private static byte[] sampleFile() {
        KeyRecord record = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, VaultCrypto.randomBytes(32), "我的密钥",
                TrustState.OWN, 5L);
        return VaultFormat.encode(header(1), List.of(record), MAC_KEY);
    }

    private static void assertCorrupt(byte[] raw, java.util.function.Consumer<byte[]> mutation) {
        byte[] patched = modifyAndRehash(raw, mutation);
        assertThrows(VaultFormat.FormatException.class, () -> VaultFormat.parse(patched));
    }

    private static byte[] modifyAndRehash(byte[] raw, java.util.function.Consumer<byte[]> mutation) {
        byte[] copy = raw.clone();
        mutation.accept(copy);
        int bodyEnd = copy.length - VaultFormat.TAIL_BYTES;
        byte[] structureHash = VaultCrypto.sm3(copy, 0, bodyEnd);
        System.arraycopy(structureHash, 0, copy, bodyEnd + 1, VaultCrypto.SM3_BYTES);
        return copy;
    }

    private static void writeU32(byte[] data, int offset, int value) {
        data[offset] = (byte) (value >>> 24);
        data[offset + 1] = (byte) (value >>> 16);
        data[offset + 2] = (byte) (value >>> 8);
        data[offset + 3] = (byte) value;
    }

    private static int readU32(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 24) | ((data[offset + 1] & 0xFF) << 16)
                | ((data[offset + 2] & 0xFF) << 8) | (data[offset + 3] & 0xFF);
    }

    @Test
    void macVerificationUsesConstantTimeComparisonSemantics() throws Exception {
        // MessageDigest.isEqual 对等长输入逐字节比较：这里验证篡改后的 MAC 一定为 false
        byte[] raw = sampleFile();
        byte[] oneBitDifferent = raw.clone();
        oneBitDifferent[oneBitDifferent.length - 1] ^= 0x01;
        VaultFormat.Contents contents = VaultFormat.parse(oneBitDifferent);
        assertFalse(VaultFormat.verifyMac(contents, MAC_KEY));
        assertTrue(MessageDigest.isEqual(VaultFormat.parse(raw).fileMac(),
                VaultFormat.parse(raw).fileMac()));
        assertNotNull(UUID.randomUUID());
    }

    @Test
    void aadBindsRecordIdAndKeyId() {
        KeyRecord record = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_A, "A",
                TrustState.UNVERIFIED, 1L);
        byte[] aad = VaultFormat.recordAad(record);
        assertEquals(48, aad.length);
        byte[] recordId = VaultFormat.uuidToBytes(record.recordId());
        assertArrayEquals(recordId, java.util.Arrays.copyOfRange(aad, 0, 16));
        assertArrayEquals(VaultCrypto.unhex(record.keyId()), java.util.Arrays.copyOfRange(aad, 16, 48));
        assertEquals(record.recordId(), VaultFormat.uuidFromBytes(recordId));
        assertEquals(4, record.recordId().version());
    }
}
