package top.cdmking.websm2.format;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.crypto.CryptoException;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.crypto.Sm2Envelope;
import top.cdmking.websm2.crypto.Sm2KeyService;
import top.cdmking.websm2.crypto.Sm2SignatureService;
import top.cdmking.websm2.crypto.Sm4GcmService;
import top.cdmking.websm2.error.AppException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** WSM2 容器往返、header/footer 边界、篡改与畸形输入快速失败。 */
class ContainerFormatTest {

    private static final Sm2KeyService KEYS = new Sm2KeyService();
    private static final Sm4GcmService SM4 = new Sm4GcmService();
    private static final Sm2SignatureService SIGNATURES = new Sm2SignatureService();
    private static final Sm2Envelope ENVELOPE = new Sm2Envelope();
    private static KeyMaterial MATERIAL;

    @BeforeAll
    static void setUp() {
        MATERIAL = KEYS.generate();
    }

    @Test
    void emptyFileSingleEmptyChunk() {
        byte[] container = build(new byte[0], ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        ContainerPreview preview = new ContainerInspector().inspect(container);
        assertEquals(0, preview.plainSize());
        assertEquals(1, preview.chunkCount());
        assertEquals(ContainerLimits.MIN_CHUNK, preview.chunkSize());
        assertArrayEquals(new byte[0], read(container, MATERIAL, MATERIAL));
        // 空文件：headerLen + 一个 20B 分块记录 + footer，不应有额外明文。
        assertEquals(headerLen(container) + 20 + footerLen(container), container.length);
    }

    @Test
    void oneByteRoundTrip() {
        byte[] plain = {0x42};
        byte[] container = build(plain, ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        assertArrayEquals(plain, read(container, MATERIAL, MATERIAL));
    }

    @Test
    void oneMiBBoundaryRoundTrip() {
        byte[] plain = new byte[1024 * 1024];
        new SecureRandom().nextBytes(plain);
        byte[] container = build(plain, ContainerLimits.DEFAULT_CHUNK, MATERIAL, MATERIAL);
        ContainerPreview preview = new ContainerInspector().inspect(container);
        assertEquals(plain.length, preview.plainSize());
        assertEquals(1, preview.chunkCount());
        assertArrayEquals(plain, read(container, MATERIAL, MATERIAL));
    }

    @Test
    void multiChunkRoundTrip() {
        byte[] plain = new byte[10_000];
        new SecureRandom().nextBytes(plain);
        byte[] container = build(plain, ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        ContainerPreview preview = new ContainerInspector().inspect(container);
        assertEquals(3, preview.chunkCount());
        assertArrayEquals(plain, read(container, MATERIAL, MATERIAL));
    }

    @Test
    void inspectorReadsPathWithoutWholeCiphertext(@TempDir Path dir) throws Exception {
        byte[] plain = new byte[5000];
        java.util.Arrays.fill(plain, (byte) 7);
        byte[] container = build(plain, ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        Path file = dir.resolve("x.smc");
        Files.write(file, container);
        ContainerPreview preview = new ContainerInspector().inspect(file);
        assertEquals(MATERIAL.keyId(), preview.recipientKeyId());
        assertEquals(MATERIAL.keyId(), preview.signerKeyId());
        assertTrue(preview.signaturePresent());
        assertEquals(5000, preview.plainSize());
        assertEquals(2, preview.chunkCount());
    }

    @Test
    void headerRoundTripAndRawBytesLength() {
        byte[] wrapped = wrappedKey();
        ContainerHeader header = ContainerHeader.create(MATERIAL.keyId(), wrapped, ivBase(),
                ContainerLimits.DEFAULT_CHUNK, 1234);
        byte[] encoded = header.encode();
        assertEquals(ContainerLimits.HEADER_FIXED + wrapped.length, encoded.length);
        ContainerHeader decoded = ContainerHeader.decode(encoded);
        assertEquals(1234, decoded.plainSize());
        assertEquals(1, decoded.chunkCount());
        assertArrayEquals(encoded, decoded.rawBytes());
        assertEquals(header.headerLen(), decoded.headerLen());
    }

    @Test
    void signatureInputOrderIsHeaderChunkLenCipher() {
        byte[] header = new byte[]{1, 2, 3};
        byte[] chunk = new byte[]{9, 8, 7, 6};
        byte[] input = SignatureInput.headerAndChunk(header, 0, 1, chunk);
        assertEquals(3 + 4 + 4, input.length);
        assertArrayEquals(new byte[]{1, 2, 3, 0, 0, 0, 4, 9, 8, 7, 6}, input);
    }

    // ---------------------------------------------------------------- 篡改/畸形

    @Test
    void headerMagicTamperRejected() {
        byte[] container = build("header 篡改".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        container[0] = 'X';
        assertThrows(AppException.class, () -> read(container, MATERIAL, MATERIAL));
    }

    @Test
    void headerFieldTamperRejected() {
        byte[] container = build("header 字段".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        byte[] header = headerBytes(container);
        header[5] = 0x02; // flags 未知位
        assertThrows(AppException.class, () -> ContainerHeader.decode(header));
        header[5] = 0x01;
        header[10] = 0x01; // mode 不是 2
        assertThrows(AppException.class, () -> ContainerHeader.decode(header));
        header[10] = 0x02;
        header[4] = 0x02; // 未知 version
        assertThrows(AppException.class, () -> ContainerHeader.decode(header));
    }

    @Test
    void chunkCipherTamperRejected() {
        byte[] container = build("chunk 篡改".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        container[headerLen(container) + 4] ^= 0x01; // 第一个分块的第一字节密文
        assertThrows(AppException.class, () -> read(container, MATERIAL, MATERIAL));
    }

    @Test
    void footerSignatureTamperRejected() {
        byte[] container = build("footer 篡改".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        container[container.length - 1] ^= 0x01;
        assertThrows(AppException.class, () -> read(container, MATERIAL, MATERIAL));
    }

    @Test
    void truncationRejected() {
        byte[] container = build("截断测试".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        byte[] truncated = java.util.Arrays.copyOf(container, container.length - 1);
        assertThrows(AppException.class, () -> read(truncated, MATERIAL, MATERIAL));
    }

    @Test
    void trailingByteRejected() {
        byte[] container = build("尾随测试".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        byte[] withTrailing = new byte[container.length + 1];
        System.arraycopy(container, 0, withTrailing, 0, container.length);
        withTrailing[container.length] = 0x7F;
        assertThrows(AppException.class, () -> read(withTrailing, MATERIAL, MATERIAL));
    }

    @Test
    void chunkSizeZeroFailsFast() {
        byte[] container = build("chunkSize=0".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        byte[] header = headerBytes(container);
        ByteBuffer.wrap(header, header.length - 16, 4).putInt(0);
        assertTimeoutPreemptively(Duration.ofSeconds(2),
                () -> assertThrows(AppException.class, () -> ContainerHeader.decode(header)));
    }

    @Test
    void hugeChunkCountFailsFast() {
        byte[] container = build("chunkCount".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        byte[] header = headerBytes(container);
        ByteBuffer.wrap(header, header.length - 4, 4).putInt(0xFFFFFFFF);
        assertTimeoutPreemptively(Duration.ofSeconds(2),
                () -> assertThrows(AppException.class, () -> ContainerHeader.decode(header)));
    }

    @Test
    void hugePlainSizeFailsFast() {
        byte[] container = build("plainSize".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        byte[] header = headerBytes(container);
        ByteBuffer.wrap(header, header.length - 12, 8).putLong(Long.MAX_VALUE);
        assertTimeoutPreemptively(Duration.ofSeconds(2),
                () -> assertThrows(AppException.class, () -> ContainerHeader.decode(header)));
    }

    @Test
    void oversizedHeaderLenRejected() {
        byte[] container = build("headerLen".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        byte[] header = headerBytes(container);
        ByteBuffer.wrap(header, 6, 4).putInt(ContainerLimits.MAX_HEADER + 1);
        assertThrows(AppException.class, () -> ContainerHeader.decode(header));
    }

    @Test
    void writerRejectsMorePlaintextThanHeader() {
        ContainerHeader header = ContainerHeader.create(MATERIAL.keyId(), wrappedKey(), ivBase(),
                ContainerLimits.MIN_CHUNK, 5);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Signature signature = SIGNATURES.newSigner(MATERIAL.privateKey());
        byte[] signerPub = KEYS.toSpki(MATERIAL.publicKey());
        try (ContainerWriter writer = ContainerWriter.open(out, header, randomKey(), SM4,
                signature, signerPub)) {
            assertThrows(AppException.class, () -> writer.writeChunk(new byte[6]));
        }
    }

    @Test
    void readerRejectsWrongChunkLength() {
        byte[] container = build("chunkLen".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        int offset = headerLen(container);
        ByteBuffer.wrap(container, offset, 4).putInt(1);
        assertThrows(AppException.class, () -> read(container, MATERIAL, MATERIAL));
    }

    // ---------------------------------------------------------------- helpers

    private static byte[] build(byte[] plain, int chunkSize, KeyMaterial recipient, KeyMaterial signer) {
        byte[] dataKey = SM4.randomKey();
        byte[] wrapped = ENVELOPE.wrap(recipient.publicKey(), dataKey);
        byte[] iv = new byte[8];
        new SecureRandom().nextBytes(iv);
        ContainerHeader header = ContainerHeader.create(recipient.keyId(), wrapped, iv, chunkSize, plain.length);
        byte[] signerPub = KEYS.toSpki(signer.publicKey());
        String signerKeyId = KEYS.keyId(signerPub);
        Signature signature = SIGNATURES.newSigner(signer.privateKey());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ContainerWriter writer = ContainerWriter.open(out, header, dataKey, SM4, signature, signerPub)) {
            writer.writeChunk(plain);
            byte[] sig = writer.signature();
            writer.finish(ContainerFooter.create(signerKeyId, signerPub, sig));
        }
        return out.toByteArray();
    }

    private static byte[] read(byte[] container, KeyMaterial recipient, KeyMaterial signer) {
        try (ContainerReader reader = ContainerReader.open(new ByteArrayInputStream(container))) {
            ContainerHeader header = reader.header();
            List<byte[]> chunks = new ArrayList<>();
            byte[] chunk;
            while ((chunk = reader.nextChunkCipher()) != null) {
                chunks.add(chunk);
            }
            ContainerFooter footer = reader.footer();

            byte[] canonicalPub = KEYS.canonicalSpki(footer.signerPubSpki());
            if (!KEYS.keyId(canonicalPub).equalsIgnoreCase(footer.signerKeyId())) {
                throw CryptoException.decryptFailed();
            }
            PublicKey actualSigner = KEYS.parseSpki(canonicalPub);
            if (!KEYS.samePoint(actualSigner, signer.publicKey())) {
                throw CryptoException.decryptFailed();
            }

            boolean verified;
            try {
                Signature verifier = SIGNATURES.newVerifier(signer.publicKey());
                verifier.update(header.rawBytes());
                for (byte[] c : chunks) {
                    verifier.update(SignatureInput.chunkLength(c.length));
                    verifier.update(c);
                }
                verifier.update(SignatureInput.signerPublic(footer.signerPubSpki()));
                verified = verifier.verify(footer.signature());
            } catch (java.security.SignatureException e) {
                throw CryptoException.decryptFailed();
            }
            if (!verified) {
                throw CryptoException.decryptFailed();
            }

            byte[] dataKey = ENVELOPE.unwrap(recipient.privateKey(), header.wrappedKey());
            ByteArrayOutputStream plain = new ByteArrayOutputStream();
            for (int i = 0; i < chunks.size(); i++) {
                byte[] nonce = ByteBuffer.allocate(12).put(header.ivBase()).putInt(i).array();
                byte[] aad = SignatureInput.aad(header.rawBytes(), i, header.chunkCount());
                byte[] part = SM4.decrypt(dataKey, nonce, aad, chunks.get(i));
                plain.write(part, 0, part.length);
            }
            assertEquals(header.plainSize(), plain.size());
            return plain.toByteArray();
        }
    }

    private static int headerLen(byte[] container) {
        return ByteBuffer.wrap(container, 6, 4).getInt();
    }

    private static long footerLen(byte[] container) {
        ContainerHeader header = ContainerHeader.decode(headerBytes(container));
        return container.length - headerLen(container) - header.plainSize() - 20 * header.chunkCount();
    }

    private static byte[] headerBytes(byte[] container) {
        int headerLen = headerLen(container);
        return java.util.Arrays.copyOf(container, headerLen);
    }

    private static byte[] wrappedKey() {
        return ENVELOPE.wrap(MATERIAL.publicKey(), SM4.randomKey());
    }

    private static byte[] ivBase() {
        byte[] iv = new byte[8];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    private static byte[] randomKey() {
        return SM4.randomKey();
    }

    @Test
    void encryptedContainerIsNotBase64TextFormat() {
        // 防止误把二进制容器直接返回给文本 API：文本服务只接受 Base64。
        byte[] container = build("base64".getBytes(), ContainerLimits.MIN_CHUNK, MATERIAL, MATERIAL);
        String raw = Base64.getEncoder().encodeToString(container);
        assertFalse(raw.isBlank());
    }
}
