package top.cdmking.websm2.crypto;

import top.cdmking.websm2.format.ContainerException;
import top.cdmking.websm2.format.ContainerFooter;
import top.cdmking.websm2.format.ContainerHeader;
import top.cdmking.websm2.format.ContainerLimits;
import top.cdmking.websm2.format.ContainerReader;
import top.cdmking.websm2.format.ContainerWriter;
import top.cdmking.websm2.format.SignatureInput;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

/**
 * 文件流式加解密（计划 8.3）：内存占用与文件大小无关。
 * <p>
 * 加密：写入容器 → 重新读取刚写出的文件验签自检；
 * 解密：第一遍只验签，第二遍才解密写目标文件。
 * 两端都用 {@link BasicFileAttributes} 快照比较 size/mtime/fileKey，发现变化立即中止。
 * 调用方负责 {@code .part} 命名与最终原子移动；本类只写传入的 output 路径。
 */
public class FileCryptoService {

    private final Sm2KeyService keys = new Sm2KeyService();
    private final Sm2SignatureService signatures = new Sm2SignatureService();
    private final Sm4GcmService sm4 = new Sm4GcmService();
    private final Sm2Envelope envelope = new Sm2Envelope();
    private final SecureRandom random = new SecureRandom();

    public record EncryptRequest(Path input, Path output, KeyMaterial recipient, KeyMaterial signer,
                                 int chunkSize, JobProgress progress) {
    }

    public record Result(Path output, long plainSize, long cipherSize, long elapsedMillis) {
    }

    public Result encrypt(EncryptRequest request) throws IOException {
        Objects.requireNonNull(request, "request");
        Path input = requireInput(request.input());
        Path output = requireOutput(request.input(), request.output());
        KeyMaterial recipient = request.recipient();
        KeyMaterial signer = request.signer();
        if (recipient == null || recipient.publicKey() == null) {
            throw CryptoException.of("recipient_key_missing", "缺少接收方公钥",
                    "请先选择接收方公钥后再加密。");
        }
        if (signer == null || !signer.hasPrivateKey()) {
            throw CryptoException.of("signer_key_missing", "缺少签名私钥",
                    "请先选择可用于签名的私钥后再加密。");
        }
        int chunkSize = request.chunkSize();
        if (chunkSize < ContainerLimits.MIN_CHUNK || chunkSize > ContainerLimits.MAX_CHUNK) {
            throw CryptoException.of("invalid_chunk_size", "分块大小不正确",
                    "分块大小必须在 4 KB 到 16 MB 之间。");
        }
        JobProgress progress = progressOf(request.progress());
        long startedAt = System.currentTimeMillis();
        Snapshot before = snapshot(input);
        if (!before.regularFile()) {
            throw CryptoException.at(422, "input_unreadable", "无法读取输入文件",
                    "输入文件不存在、不是普通文件或无法读取。");
        }
        long plainSize = before.size();

        String recipientKeyId = keyId(recipient.publicKey());
        byte[] dataKey = sm4.randomKey();
        byte[] wrappedKey = envelope.wrap(recipient.publicKey(), dataKey);
        byte[] ivBase = new byte[8];
        random.nextBytes(ivBase);
        ContainerHeader header = ContainerHeader.create(recipientKeyId, wrappedKey, ivBase,
                chunkSize, plainSize);
        byte[] signerPub = keys.toSpki(signer.publicKey());
        String signerKeyId = keys.keyId(signerPub);

        boolean outputOpened = false;
        try {
            progress.phase(top.cdmking.websm2.job.JobPhase.READ);
            OutputStream out = openOutput(output);
            outputOpened = true;
            Signature signerAlgorithm = signatures.newSigner(signer.privateKey());
            try (ContainerWriter writer = ContainerWriter.open(out, header, dataKey, sm4,
                    signerAlgorithm, signerPub);
                 InputStream in = Files.newInputStream(input)) {
                progress.phase(top.cdmking.websm2.job.JobPhase.ENCRYPT);
                byte[] buffer = new byte[chunkSize];
                long processed = 0;
                while (true) {
                    progress.checkCanceled();
                    int n = in.read(buffer);
                    if (n < 0) {
                        break;
                    }
                    if (n == 0) {
                        continue;
                    }
                    writer.writeChunk(buffer, 0, n);
                    processed += n;
                    progress.bytes(processed, plainSize);
                }
                if (processed != plainSize) {
                    throw fileChanged("加密过程中输入文件大小发生变化");
                }
                progress.phase(top.cdmking.websm2.job.JobPhase.WRITE);
                byte[] signature = writer.signature();
                ContainerFooter footer = ContainerFooter.create(signerKeyId, signerPub, signature);
                writer.finish(footer);
            }
            requireUnchanged(input, before);

            // 计划 8.1：写入 footer 之前已自检签名；文件加密还需重新读取输出并验签。
            progress.phase(top.cdmking.websm2.job.JobPhase.VERIFY);
            if (!verifyContainer(output, signer.publicKey(), signerKeyId, progress, plainSize)) {
                throw CryptoException.internal("self_check_failed", "加密自检失败",
                        "写入的密文未通过签名自检，已删除输出。", null);
            }
            requireUnchanged(input, before);
            long cipherSize = Files.size(output);
            progress.phase(top.cdmking.websm2.job.JobPhase.DONE);
            return new Result(output, plainSize, cipherSize, System.currentTimeMillis() - startedAt);
        } catch (IOException | RuntimeException e) {
            if (outputOpened) {
                deleteQuietly(output);
            }
            throw e;
        }
    }

    public Result decrypt(Path inputArg, Path outputArg, KeyMaterial recipient, KeyMaterial signer,
                          JobProgress progressArg) throws IOException {
        Path input = requireInput(inputArg);
        Path output = requireOutput(inputArg, outputArg);
        if (!input.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".smc")) {
            throw ContainerException.notContainer();
        }
        if (recipient == null || !recipient.hasPrivateKey() || recipient.keyId() == null) {
            throw CryptoException.recipientKeyMissing("");
        }
        if (signer == null || signer.publicKey() == null || signer.keyId() == null) {
            throw CryptoException.signerUntrusted(signer == null ? "" : signer.keyId(), new byte[0]);
        }
        JobProgress progress = progressOf(progressArg);
        long startedAt = System.currentTimeMillis();
        Snapshot before = snapshot(input);
        if (!before.regularFile()) {
            throw CryptoException.at(422, "input_unreadable", "无法读取输入文件",
                    "输入文件不存在、不是普通文件或无法读取。");
        }
        long inputSize = before.size();

        // 第一遍：只验签，不产生任何输出。
        progress.phase(top.cdmking.websm2.job.JobPhase.VERIFY);
        ContainerHeader header;
        try (InputStream in = Files.newInputStream(input)) {
            header = verifyOnly(in, recipient, signer, progress);
        } catch (ContainerException e) {
            throw translateFormatError(e);
        }
        requireUnchanged(input, before);

        byte[] dataKey;
        try {
            dataKey = envelope.unwrap(recipient.privateKey(), header.wrappedKey());
        } catch (CryptoException e) {
            throw CryptoException.decryptFailed();
        }

        long plainSize = header.plainSize();
        boolean outputOpened = false;
        try {
            progress.phase(top.cdmking.websm2.job.JobPhase.DECRYPT);
            OutputStream out = openOutput(output);
            outputOpened = true;
            try (out;
                 InputStream in = Files.newInputStream(input);
                 ContainerReader reader = ContainerReader.open(in)) {
                if (!Arrays.equals(header.rawBytes(), reader.header().rawBytes())) {
                    throw fileChanged("解密第一遍与第二遍之间输入文件发生变化");
                }
                long processed = 0;
                byte[] chunk;
                while ((chunk = reader.nextChunkCipher()) != null) {
                    progress.checkCanceled();
                    byte[] nonce = nonce(header, reader.chunkIndex() - 1);
                    byte[] aad = SignatureInput.aad(header.rawBytes(), reader.chunkIndex() - 1,
                            header.chunkCount());
                    byte[] plain = sm4.decrypt(dataKey, nonce, aad, chunk);
                    out.write(plain);
                    processed += plain.length;
                    progress.bytes(processed, plainSize);
                }
                // 读 footer 同时校验“精确 EOF”；任何截断/尾随字节都在此失败。
                reader.footer();
                if (processed != plainSize) {
                    throw ContainerException.chunkInvalid(
                            "实际解密明文=" + processed + " 期望=" + plainSize);
                }
                progress.phase(top.cdmking.websm2.job.JobPhase.WRITE);
            } catch (ContainerException e) {
                throw translateFormatError(e);
            }
            requireUnchanged(input, before);
            progress.phase(top.cdmking.websm2.job.JobPhase.DONE);
            return new Result(output, plainSize, inputSize, System.currentTimeMillis() - startedAt);
        } catch (IOException | RuntimeException e) {
            if (outputOpened) {
                deleteQuietly(output);
            }
            throw e;
        }
    }

    // ---------------------------------------------------------------- 内部

    /**
     * 第一遍：读取 header、逐块更新签名输入、解析 footer、比较收件人/签名者并验签。
     * 返回 header 供第二遍使用；不读取明文、不写文件。
     */
    private ContainerHeader verifyOnly(InputStream in, KeyMaterial recipient, KeyMaterial signer,
                                       JobProgress progress) {
        try (ContainerReader reader = ContainerReader.open(in)) {
            ContainerHeader header = reader.header();
            if (!header.recipientKeyId().equalsIgnoreCase(recipient.keyId())) {
                throw CryptoException.recipientKeyMissing(header.recipientKeyId());
            }
            Signature verifier = signatures.newVerifier(signer.publicKey());
            verifier.update(header.rawBytes());
            long processed = 0;
            byte[] chunk;
            while ((chunk = reader.nextChunkCipher()) != null) {
                progress.checkCanceled();
                verifier.update(SignatureInput.chunkLength(chunk.length));
                verifier.update(chunk);
                processed += chunk.length - ContainerLimits.TAG_BYTES;
                progress.bytes(processed, header.plainSize());
            }
            ContainerFooter footer = reader.footer();
            byte[] canonicalPub;
            String computedKeyId;
            PublicKey actualSigner;
            try {
                canonicalPub = keys.canonicalSpki(footer.signerPubSpki());
                computedKeyId = keys.keyId(canonicalPub);
                actualSigner = keys.parseSpki(canonicalPub);
            } catch (CryptoException e) {
                throw CryptoException.decryptFailed();
            }
            if (!computedKeyId.equalsIgnoreCase(footer.signerKeyId())) {
                throw CryptoException.decryptFailed();
            }
            if (!computedKeyId.equalsIgnoreCase(signer.keyId())
                    || !keys.samePoint(signer.publicKey(), actualSigner)) {
                throw CryptoException.signerUntrusted(computedKeyId, canonicalPub);
            }
            verifier.update(SignatureInput.signerPublic(footer.signerPubSpki()));
            if (!verifier.verify(footer.signature())) {
                throw CryptoException.decryptFailed();
            }
            return header;
        } catch (CryptoException e) {
            if ("job_canceled".equals(e.code()) || "recipient_key_missing".equals(e.code())) {
                throw e;
            }
            throw CryptoException.decryptFailed();
        } catch (GeneralSecurityException e) {
            throw CryptoException.decryptFailed();
        }
    }

    /** 加密自检：重新读取输出，按规范顺序验签。真实 IO 错误向上抛出。 */
    private boolean verifyContainer(Path output, PublicKey expectedSigner, String expectedSignerKeyId,
                                    JobProgress progress, long expectedPlainSize) throws IOException {
        try (InputStream in = Files.newInputStream(output);
             ContainerReader reader = ContainerReader.open(in)) {
            ContainerHeader header = reader.header();
            if (header.plainSize() != expectedPlainSize) {
                return false;
            }
            Signature verifier = signatures.newVerifier(expectedSigner);
            verifier.update(header.rawBytes());
            long processed = 0;
            byte[] chunk;
            while ((chunk = reader.nextChunkCipher()) != null) {
                progress.checkCanceled();
                verifier.update(SignatureInput.chunkLength(chunk.length));
                verifier.update(chunk);
                processed += chunk.length - ContainerLimits.TAG_BYTES;
                progress.bytes(processed, expectedPlainSize);
            }
            ContainerFooter footer = reader.footer();
            byte[] canonicalPub = keys.canonicalSpki(footer.signerPubSpki());
            String computedKeyId = keys.keyId(canonicalPub);
            if (!computedKeyId.equalsIgnoreCase(footer.signerKeyId())
                    || !expectedSignerKeyId.equalsIgnoreCase(computedKeyId)) {
                return false;
            }
            PublicKey actualSigner = keys.parseSpki(canonicalPub);
            if (!keys.samePoint(expectedSigner, actualSigner)) {
                return false;
            }
            verifier.update(SignatureInput.signerPublic(footer.signerPubSpki()));
            return verifier.verify(footer.signature());
        } catch (CryptoException e) {
            if ("job_canceled".equals(e.code())) {
                throw e;
            }
            return false;
        } catch (ContainerException | GeneralSecurityException e) {
            return false;
        }
    }

    private Path requireInput(Path input) throws IOException {
        if (input == null) {
            throw CryptoException.at(422, "input_unreadable", "无法读取输入文件", "没有选择输入文件。");
        }
        Path normalized = input.toAbsolutePath().normalize();
        if (!Files.isRegularFile(normalized) || !Files.isReadable(normalized)) {
            throw CryptoException.at(422, "input_unreadable", "无法读取输入文件",
                    "输入文件不存在、不是普通文件或无法读取。");
        }
        return normalized;
    }

    private Path requireOutput(Path input, Path output) {
        if (output == null) {
            throw CryptoException.at(422, "output_unavailable", "无法确定输出位置",
                    "没有提供输出文件路径。");
        }
        Path normalized = output.toAbsolutePath().normalize();
        if (input != null && normalized.equals(input.toAbsolutePath().normalize())) {
            throw CryptoException.at(422, "output_unavailable", "输出位置不正确",
                    "输出文件不能与输入文件相同。");
        }
        return normalized;
    }

    /** 输出路径必须新建；允许调用方预创建的空占位文件（.part），但不覆盖已有内容。 */
    private static OutputStream openOutput(Path output) throws IOException {
        if (Files.exists(output)) {
            if (Files.isRegularFile(output) && Files.size(output) == 0) {
                return Files.newOutputStream(output, StandardOpenOption.WRITE);
            }
            throw CryptoException.at(409, "output_exists", "输出文件已存在",
                    "目标文件已存在，未覆盖。请换一个输出位置。");
        }
        return Files.newOutputStream(output, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    }

    private static Snapshot snapshot(Path file) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(file, BasicFileAttributes.class);
        return new Snapshot(attributes.isRegularFile(), attributes.size(),
                attributes.lastModifiedTime(), attributes.fileKey());
    }

    private static void requireUnchanged(Path file, Snapshot before) throws IOException {
        BasicFileAttributes now = Files.readAttributes(file, BasicFileAttributes.class);
        if (now.size() != before.size()
                || !now.lastModifiedTime().equals(before.modifiedTime())
                || !Objects.equals(now.fileKey(), before.fileKey())) {
            throw fileChanged("输入文件在处理过程中被其他程序修改");
        }
    }

    private static CryptoException fileChanged(String detail) {
        return CryptoException.configured(422, "file_changed", "文件已被修改",
                "文件在处理过程中被其他程序修改了，已中止，未产生输出。",
                b -> b.reason("size/mtime/fileKey 发生变化")
                        .detail(detail)
                        .next("确认文件未被其他程序写入")
                        .next("重新选择文件后重试"));
    }

    private static RuntimeException translateFormatError(ContainerException e) {
        if ("container_newer_version".equals(e.code()) || "not_container".equals(e.code())) {
            return e;
        }
        return CryptoException.decryptFailed();
    }

    private static byte[] nonce(ContainerHeader header, int chunkIndex) {
        return ByteBuffer.allocate(12)
                .put(header.ivBase())
                .putInt(chunkIndex)
                .array();
    }

    private static JobProgress progressOf(JobProgress progress) {
        return progress == null ? JobProgress.NONE : progress;
    }

    private static void deleteQuietly(Path output) {
        try {
            Files.deleteIfExists(output);
        } catch (IOException ignored) {
            // 清理失败不掩盖原始异常；调用方/PendingFileRegistry 仍会按 .part 清单清理。
        }
    }

    private String keyId(PublicKey publicKey) {
        String id = keys.keyId(publicKey);
        if (id == null || id.length() != 64) {
            throw CryptoException.invalidKey(null);
        }
        return id;
    }

    private record Snapshot(boolean regularFile, long size, FileTime modifiedTime, Object fileKey) {
    }
}
