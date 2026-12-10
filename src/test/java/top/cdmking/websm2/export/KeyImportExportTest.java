package top.cdmking.websm2.export;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.crypto.CryptoException;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.crypto.Sm2Envelope;
import top.cdmking.websm2.crypto.Sm4GcmService;
import top.cdmking.websm2.vault.KeyRecord;
import top.cdmking.websm2.vault.KeyType;
import top.cdmking.websm2.vault.TrustState;
import top.cdmking.websm2.vault.VaultCrypto;
import top.cdmking.websm2.vault.VaultFormat;
import top.cdmking.websm2.vault.VaultService;
import top.cdmking.websm2.vault.VaultTestSupport;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Signature;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 标准格式导出/导入与密钥库往返（计划 7.8 / 10.5 / 13.1）。 */
class KeyImportExportTest {

    @TempDir
    Path directory;

    private final KeyExportService exporter = new KeyExportService();
    private final KeyImportService importer = new KeyImportService();

    @Test
    void publicExportImportRoundTrip() {
        KeyRecord record = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_A, "张三",
                TrustState.TRUSTED, 1L);
        byte[] pem = exporter.encode(KeyExportService.FORMAT_PUB_PEM, record, null);
        KeyImportService.PublicKeyImport imported = importer.parsePublicPem(
                new String(pem, StandardCharsets.UTF_8));
        assertArrayEquals(VaultTestSupport.SPKI_A, imported.canonicalSpki());
        assertEquals(record.keyId(), imported.keyId());
        assertEquals(KeyRecord.formatFingerprint(record.keyId()), imported.fingerprint());

        byte[] der = exporter.encode(KeyExportService.FORMAT_PUB_DER, record, null);
        assertArrayEquals(VaultTestSupport.SPKI_A, der);
        assertEquals(record.keyId(), importer.parsePublicDer(der).keyId());
    }

    @Test
    void privateFormatsRequireMatchingPkcs8() {
        KeyRecord pair = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, VaultCrypto.randomBytes(32), "我的密钥",
                TrustState.OWN, 1L);
        byte[] pem = exporter.encode(KeyExportService.FORMAT_PKCS8_PEM, pair,
                VaultTestSupport.PKCS8_A);
        assertTrue(new String(pem, StandardCharsets.UTF_8).contains("BEGIN PRIVATE KEY"));

        assertEquals("key_pair_mismatch", assertThrows(CryptoException.class,
                () -> exporter.encode(KeyExportService.FORMAT_PKCS8_PEM, pair,
                        VaultTestSupport.PKCS8_B)).code());
        assertEquals("private_key_missing", assertThrows(CryptoException.class,
                () -> exporter.encode(KeyExportService.FORMAT_PAIR_PEM, pair, null)).code());

        KeyRecord publicOnly = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_A, "只有公钥",
                TrustState.TRUSTED, 1L);
        assertEquals("private_key_missing", assertThrows(CryptoException.class,
                () -> exporter.encode(KeyExportService.FORMAT_PAIR_PEM, publicOnly,
                        VaultTestSupport.PKCS8_A)).code());
    }

    @Test
    void pairExportImportRoundTrip() {
        KeyRecord pair = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, VaultCrypto.randomBytes(32), "张三的密钥",
                TrustState.OWN, 1L);
        byte[] payload = exporter.encode(KeyExportService.FORMAT_PAIR_PEM, pair,
                VaultTestSupport.PKCS8_A);
        KeyImportService.PairImport imported = importer.parsePairPem(
                new String(payload, StandardCharsets.UTF_8));
        assertArrayEquals(VaultTestSupport.SPKI_A, imported.canonicalSpki());
        assertArrayEquals(VaultTestSupport.PKCS8_A, imported.pkcs8());
        assertEquals(pair.keyId(), imported.keyId());
        assertEquals(KeyRecord.formatFingerprint(pair.keyId()), imported.fingerprint());
    }

    @Test
    void pairImportRejectsMismatchBarePkcs8AndEncryptedKeys() {
        String mismatched = PemCodec.publicKeyPem(VaultTestSupport.SPKI_A)
                + PemCodec.privateKeyPem(VaultTestSupport.PKCS8_B);
        assertEquals("key_pair_mismatch", assertThrows(CryptoException.class,
                () -> importer.parsePairPem(mismatched)).code());

        String barePkcs8 = PemCodec.privateKeyPem(VaultTestSupport.PKCS8_A);
        assertEquals("private_key_requires_public_key", assertThrows(CryptoException.class,
                () -> importer.parsePairPem(barePkcs8)).code());
        assertEquals("private_key_not_supported", assertThrows(CryptoException.class,
                () -> importer.parsePublicPem(barePkcs8)).code());

        String publicOnly = PemCodec.publicKeyPem(VaultTestSupport.SPKI_A);
        assertEquals("invalid_pair_file", assertThrows(CryptoException.class,
                () -> importer.parsePairPem(publicOnly)).code());

        String encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nZm9v\n"
                + "-----END ENCRYPTED PRIVATE KEY-----\n";
        assertEquals("unsupported_encrypted_private_key", assertThrows(CryptoException.class,
                () -> importer.parsePairPem(encrypted)).code());
        assertEquals("unsupported_encrypted_private_key", assertThrows(CryptoException.class,
                () -> importer.parsePublicPem(encrypted)).code());

        String multiplePairs = PemCodec.publicKeyPem(VaultTestSupport.SPKI_A)
                + PemCodec.privateKeyPem(VaultTestSupport.PKCS8_A)
                + PemCodec.publicKeyPem(VaultTestSupport.SPKI_B);
        assertEquals("invalid_pair_file", assertThrows(CryptoException.class,
                () -> importer.parsePairPem(multiplePairs)).code());
    }

    @Test
    void readsPubAndPairFilesFromDisk() throws Exception {
        KeyRecord pair = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, VaultCrypto.randomBytes(32), "磁盘测试",
                TrustState.OWN, 1L);
        Path pubFile = directory.resolve("张三.pub");
        Files.writeString(pubFile, PemCodec.publicKeyPem(VaultTestSupport.SPKI_A));
        KeyImportService.PublicKeyImport publicImport = importer.readPublicFile(pubFile);
        assertEquals(VaultFormat.keyIdOfSpki(VaultTestSupport.SPKI_A), publicImport.keyId());

        Path derFile = directory.resolve("张三.der");
        Files.write(derFile, VaultTestSupport.SPKI_A);
        assertEquals(publicImport.keyId(), importer.readPublicFile(derFile).keyId());

        Path pairFile = directory.resolve("张三.smpair");
        Files.writeString(pairFile, PemCodec.pairPem("张三", pair.keyId(),
                VaultTestSupport.SPKI_A, VaultTestSupport.PKCS8_A));
        KeyImportService.PairImport pairImport = importer.readPairFile(pairFile);
        assertEquals(pair.keyId(), pairImport.keyId());
        assertArrayEquals(VaultTestSupport.PKCS8_A, pairImport.pkcs8());
    }

    @Test
    void exportsToDiskAtomicallyAndSuggestsFileNames() throws Exception {
        KeyRecord pair = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, VaultCrypto.randomBytes(32), "张三/敏感:名称",
                TrustState.OWN, 1L);
        Path target = directory.resolve("张三.smpair");
        KeyExportService.ExportResult result = exporter.export(KeyExportService.FORMAT_PAIR_PEM,
                pair, VaultTestSupport.PKCS8_A, target);
        assertEquals("张三.smpair", result.fileName());
        assertEquals(pair.keyId(), result.keyId());
        assertTrue(Files.exists(target));
        KeyImportService.PairImport imported = importer.readPairFile(target);
        assertEquals(pair.keyId(), imported.keyId());

        String baseName = exporter.suggestedFileName(pair, KeyExportService.FORMAT_PAIR_PEM);
        assertTrue(baseName.endsWith(".smpair"));
        assertFalse(baseName.contains("/"));
        assertFalse(baseName.contains(":"));
        assertTrue(exporter.suggestedFileName(pair, KeyExportService.FORMAT_PUB_PEM).endsWith(".pub"));

        assertEquals(KeyExportService.FORMAT_PUB_PEM,
                exporter.normalizeFormat("SPKI-PEM"));
        assertTrue(exporter.isPrivateFormat("pair-pem"));
        assertFalse(exporter.isPrivateFormat("pub-pem"));
        assertEquals("unsupported_export_format", assertThrows(CryptoException.class,
                () -> exporter.normalizeFormat("p12")).code());

        CryptoException pathError = assertThrows(CryptoException.class,
                () -> exporter.write(directory.resolve("不存在/out.pub"), new byte[] {1}));
        assertEquals("invalid_export_path", pathError.code());
    }

    @Test
    void fingerprintConfirmationHelpers() {
        String keyId = VaultFormat.keyIdOfSpki(VaultTestSupport.SPKI_A);
        String fingerprint = KeyRecord.formatFingerprint(keyId);
        assertTrue(KeyImportService.fingerprintMatches(keyId, fingerprint));
        assertTrue(KeyImportService.fingerprintMatches(keyId, fingerprint.toLowerCase()));
        assertTrue(KeyImportService.fingerprintMatches(keyId, fingerprint.replace(" ", "")));
        assertFalse(KeyImportService.fingerprintMatches(keyId, "0000"));
        assertFalse(KeyImportService.fingerprintMatches(null, fingerprint));
        assertEquals(KeyRecord.formatFingerprint(keyId), KeyImportService.fingerprintOf(keyId));
    }

    @Test
    void vaultExportDeleteImportRoundTrip() throws Exception {
        Path main = directory.resolve("vault/keyring.wsk");
        Path backup = directory.resolve("vault/keyring.wsk.bak");
        VaultService service = VaultTestSupport.service(main, backup);
        service.init(VaultTestSupport.password("导出导入口令-1234"),
                VaultTestSupport.password("导出导入口令-1234"));
        KeyRecord stored = service.importPair(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, "往返密钥", "备注");

        byte[] pkcs8 = service.privateKeyPkcs8(stored.keyId());
        try {
            byte[] payload = exporter.encode(KeyExportService.FORMAT_PAIR_PEM, stored, pkcs8);
            Path exported = directory.resolve("往返密钥.smpair");
            Files.write(exported, payload);
            KeyImportService.PairImport parsed = importer.readPairFile(exported);
            assertEquals(stored.keyId(), parsed.keyId());

            // 记下导出前的私钥可用性
            KeyMaterial before = service.byKeyId(stored.keyId());
            assertTrue(signAndVerify(before.publicKey(), before.privateKey()));

            service.delete(stored.keyId());
            assertEquals(0, service.listKeys().size());
            assertNull(service.byKeyId(stored.keyId()));

            KeyRecord importedAgain = service.importPair(parsed.canonicalSpki(), parsed.pkcs8(),
                    "重新导入", "");
            assertEquals(stored.keyId(), importedAgain.keyId());
            assertEquals(KeyType.KEYPAIR, importedAgain.type());
            KeyMaterial after = service.byKeyId(importedAgain.keyId());
            assertTrue(signAndVerify(after.publicKey(), after.privateKey()));
        } finally {
            VaultCrypto.wipe(pkcs8);
        }
    }

    @Test
    void exportedAndReimportedPairStillDecryptsOldCiphertext() throws Exception {
        Path main = directory.resolve("vault2/keyring.wsk");
        Path backup = directory.resolve("vault2/keyring.wsk.bak");
        VaultService service = VaultTestSupport.service(main, backup);
        service.init(VaultTestSupport.password("旧密文测试口令-12"),
                VaultTestSupport.password("旧密文测试口令-12"));

        KeyRecord generated = service.generate("旧密文密钥");
        KeyMaterial original = service.byKeyId(generated.keyId());
        assertNotNull(original);

        Sm4GcmService sm4 = new Sm4GcmService();
        Sm2Envelope envelope = new Sm2Envelope();
        byte[] dataKey = sm4.randomKey();
        byte[] iv = sm4.randomIv();
        byte[] aad = "websm2-旧密文".getBytes(StandardCharsets.UTF_8);
        byte[] plaintext = "导出→删除→导入后仍能解开的旧密文".getBytes(StandardCharsets.UTF_8);
        byte[] cipherAndTag = sm4.encrypt(dataKey, iv, aad, plaintext);
        byte[] wrappedKey = envelope.wrap(original.publicKey(), dataKey);

        byte[] pkcs8 = service.privateKeyPkcs8(generated.keyId());
        try {
            byte[] payload = exporter.encode(KeyExportService.FORMAT_PAIR_PEM, generated, pkcs8);
            KeyImportService.PairImport parsed = importer.parsePairPem(
                    new String(payload, StandardCharsets.UTF_8));
            assertEquals(generated.keyId(), parsed.keyId());

            service.delete(generated.keyId());
            service.importPair(parsed.canonicalSpki(), parsed.pkcs8(), "重新导入", "");

            KeyMaterial restored = service.byKeyId(generated.keyId());
            assertNotNull(restored);
            assertTrue(restored.hasPrivateKey());
            byte[] recoveredDataKey = envelope.unwrap(restored.privateKey(), wrappedKey);
            try {
                assertArrayEquals(dataKey, recoveredDataKey);
                assertArrayEquals(plaintext,
                        sm4.decrypt(recoveredDataKey, iv, aad, cipherAndTag));
            } finally {
                VaultCrypto.wipe(recoveredDataKey);
                VaultCrypto.wipe(dataKey);
            }
        } finally {
            VaultCrypto.wipe(pkcs8);
        }
    }

    private static boolean signAndVerify(java.security.PublicKey publicKey,
                                         java.security.PrivateKey privateKey) throws Exception {
        VaultCrypto.ensureProvider();
        byte[] message = "websm2-import-export-test".getBytes();
        Signature signer = Signature.getInstance("SM3withSM2", VaultCrypto.PROVIDER);
        signer.initSign(privateKey);
        signer.update(message);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance("SM3withSM2", VaultCrypto.PROVIDER);
        verifier.initVerify(publicKey);
        verifier.update(message);
        return verifier.verify(signature);
    }

    @Test
    void pairImportWorksWithCrlfAndComments() {
        String pair = PemCodec.pairPem("换行测试", "aabb", VaultTestSupport.SPKI_C,
                VaultTestSupport.PKCS8_C);
        String crlf = pair.replace("\n", "\r\n");
        KeyImportService.PairImport imported = importer.parsePairPem(crlf);
        assertEquals(VaultFormat.keyIdOfSpki(VaultTestSupport.SPKI_C), imported.keyId());
    }

    @Test
    void exportedPublicPemMatchesImporterFormat() {
        KeyRecord record = VaultTestSupport.publicRecord(VaultTestSupport.SPKI_B, "乙",
                TrustState.TRUSTED, 1L);
        String pem = importer.publicKeyPem(record.spki());
        KeyImportService.PublicKeyImport imported = importer.parsePublicPem(pem);
        assertArrayEquals(VaultTestSupport.SPKI_B, imported.canonicalSpki());
    }

    @Test
    void tmpFilesAreNotLeftBehind() throws Exception {
        KeyRecord pair = VaultTestSupport.keyPairRecord(VaultTestSupport.SPKI_A,
                VaultTestSupport.PKCS8_A, VaultCrypto.randomBytes(32), "临时文件",
                TrustState.OWN, 1L);
        exporter.export(KeyExportService.FORMAT_PUB_PEM, pair, null,
                directory.resolve("out.pub"));
        try (var stream = Files.list(directory)) {
            assertFalse(stream.anyMatch(path -> path.getFileName().toString().contains(".tmp-")));
        }
    }
}
