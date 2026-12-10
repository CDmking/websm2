package top.cdmking.websm2.job;

import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import top.cdmking.websm2.config.AppConfig;
import top.cdmking.websm2.crypto.KeyMaterial;
import top.cdmking.websm2.error.AppException;
import top.cdmking.websm2.format.ContainerException;
import top.cdmking.websm2.windows.AclService;
import top.cdmking.websm2.windows.FileChangeGuard;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 文件任务管理（计划 10.8）：进程内只允许一个活动文件任务、幂等键、阶段/进度/取消、TTL、
 * 锁定时仍可查询与定位输出。
 * <p>
 * 事务约定（计划 8.3 / 11.5）：
 * <ol>
 *   <li>预检（输入可读、目录可写、剩余空间、输出名可用）在提交时同步完成，失败直接返回错误；</li>
 *   <li>在最终输出目录下创建 {@code .<jobId>.part}，立即收紧 ACL 并登记到 {@link PendingFileRegistry}；</li>
 *   <li>加解密只写 {@code .part}；成功后先校验目标名可用，再用 {@code CREATE_NEW} 抢占名称并
 *       {@code ATOMIC_MOVE} 转正，绝不覆盖他人文件；</li>
 *   <li>失败/取消删除 {@code .part} 并清除登记；不会把不完整内容留在最终路径。</li>
 * </ol>
 * 结果只暴露显示元数据（文件名/输出目录末级名/大小/别名/耗时），不返回绝对路径。
 */
@Service
public class JobManager {

    private static final Logger log = LoggerFactory.getLogger(JobManager.class);

    /** 保留的最近任务数（供页面刷新后重建结果视图）。 */
    private static final int MAX_RETAINED = 20;

    /** 移动最终文件时最多重试几次重名编号。 */
    private static final int MAX_MOVE_ATTEMPTS = 5;

    private final AppConfig appConfig;
    private final PendingFileRegistry pendingParts;
    private final FileCryptoRunner runner;
    private final KeyAliasResolver aliasResolver;
    private final Clock clock;
    private final ExecutorService worker;
    private final Object lock = new Object();
    /**
     * 任务期间暂停密钥库自动锁定（计划 7.6 / 16.2）。用 {@code ObjectProvider} 注入，
     * 便于单元测试与无 Spring 场景；为 null 时不影响任务本身（任务已持有密钥快照）。
     */
    private volatile top.cdmking.websm2.vault.VaultService vault;

    private final Map<String, CryptoJob> jobs = new LinkedHashMap<>();
    private final Map<String, String> idempotent = new HashMap<>();
    private final Map<String, Long> expiredIds = new LinkedHashMap<>();
    private CryptoJob active;
    private volatile boolean shuttingDown;

    @Autowired
    public JobManager(AppConfig appConfig, PendingFileRegistry pendingParts,
                      ObjectProvider<KeyAliasResolver> aliasResolverProvider,
                      ObjectProvider<top.cdmking.websm2.vault.VaultService> vaultProvider) {
        this(appConfig, pendingParts, new DefaultFileCryptoRunner(), Clock.systemDefaultZone(),
                aliasResolverProvider == null ? KeyAliasResolver.NONE : aliasResolverProvider.getIfAvailable());
        this.vault = vaultProvider == null ? null : vaultProvider.getIfAvailable();
    }

    /** 测试/嵌入构造：注入假执行器与可控时钟。 */
    JobManager(AppConfig appConfig, PendingFileRegistry pendingParts, FileCryptoRunner runner,
               Clock clock, KeyAliasResolver aliasResolver) {
        this.appConfig = appConfig;
        this.pendingParts = pendingParts;
        this.runner = runner;
        this.clock = clock == null ? Clock.systemDefaultZone() : clock;
        this.aliasResolver = aliasResolver == null ? KeyAliasResolver.NONE : aliasResolver;
        AtomicInteger counter = new AtomicInteger();
        ThreadFactory factory = runnable -> {
            Thread thread = new Thread(runnable, "websm2-job-" + counter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
        this.worker = Executors.newSingleThreadExecutor(factory);
    }

    // ================================================================ 提交

    public String submitEncrypt(Path input, Path output, KeyMaterial recipient, KeyMaterial signer,
                                String idempotencyKey) {
        return submitEncrypt(input, output, recipient, signer, idempotencyKey, null, null);
    }

    /** 额外支持显式别名（前端/控制器已知别名时优先使用，避免再去密钥库查）。 */
    public String submitEncrypt(Path input, Path output, KeyMaterial recipient, KeyMaterial signer,
                                String idempotencyKey, String recipientAlias, String signerAlias) {
        return submit(FileTask.encrypt(input, output, idempotencyKey), recipient, signer,
                recipientAlias, signerAlias);
    }

    public String submitDecrypt(Path input, Path output, KeyMaterial recipient, KeyMaterial signer,
                                String idempotencyKey) {
        return submitDecrypt(input, output, recipient, signer, idempotencyKey, null, null);
    }

    /** 额外支持显式别名（签名者别名在 UI 里显示为“由 张三 签名”）。 */
    public String submitDecrypt(Path input, Path output, KeyMaterial recipient, KeyMaterial signer,
                                String idempotencyKey, String recipientAlias, String signerAlias) {
        return submit(FileTask.decrypt(input, output, idempotencyKey), recipient, signer,
                recipientAlias, signerAlias);
    }

    private String submit(FileTask task, KeyMaterial recipient, KeyMaterial signer,
                          String recipientAlias, String signerAlias) {
        Objects.requireNonNull(task, "task");
        synchronized (lock) {
            if (shuttingDown) {
                throw AppException.builder(503, "app_shutting_down", "应用正在退出",
                                "应用正在退出，不能再开始新的文件任务。")
                        .reason("生命周期已进入退出流程")
                        .next("重新启动应用后再试")
                        .build();
            }
            expireStale();

            String idempotencyKey = normalizeKey(task.idempotencyKey());
            if (idempotencyKey != null) {
                String existingId = idempotent.get(idempotencyKey);
                if (existingId != null && jobs.containsKey(existingId)) {
                    // 双击/刷新重复提交：返回同一任务，不再创建第二份 .part。
                    return existingId;
                }
                idempotent.remove(idempotencyKey);
            }
            if (active != null && active.isActive()) {
                throw busy();
            }

            validateInput(task);
            validateKeys(task.kind(), recipient, signer);

            Path input = task.input().toAbsolutePath().normalize();
            Path desired = resolveDesiredTarget(task.kind(), input, task.output());
            Path target = OutputNaming.unique(desired);
            Path dir = target.getParent();
            if (!Files.isDirectory(dir)) {
                throw outputUnavailable("目标目录不存在，请重新选择保存位置。");
            }
            if (!isWritableDirectory(dir)) {
                throw outputUnavailable("目标目录不可写，请使用「另存为」换一个位置。");
            }
            final long inputSize;
            final FileChangeGuard.Snapshot snapshot;
            try {
                inputSize = Files.size(input);
                snapshot = FileChangeGuard.capture(input);
            } catch (IOException e) {
                throw AppException.unprocessable("input_unreadable", "无法读取输入文件",
                        "输入文件可能已被移动或删除，请重新选择。");
            }
            // 留出与文件等量以上的空间：.part 与最终文件在转正前同时存在，计划 8.3 预检。
            FileChangeGuard.requireFreeSpace(dir, inputSize);

            String jobId = UUID.randomUUID().toString();
            Path part = dir.resolve("." + jobId + ".part");
            String resolvedRecipientAlias = resolveAlias(recipientAlias, recipient);
            String resolvedSignerAlias = resolveAlias(signerAlias, signer);
            CryptoJob job = new CryptoJob(jobId, task.kind(), input, part, target,
                    recipient, signer, resolvedRecipientAlias, resolvedSignerAlias,
                    appConfig.getChunkSize(), clock.millis(), idempotencyKey, snapshot);

            createPart(job);
            try {
                jobs.put(jobId, job);
                if (idempotencyKey != null) {
                    idempotent.put(idempotencyKey, jobId);
                }
                active = job;
                pruneRetained();
                worker.execute(() -> runJob(job));
            } catch (RuntimeException e) {
                discardPart(job);
                jobs.remove(jobId);
                if (idempotencyKey != null) {
                    idempotent.remove(idempotencyKey);
                }
                if (active == job) {
                    active = null;
                }
                if (e instanceof RejectedExecutionException) {
                    throw AppException.internal("job_submit_failed", "任务没有开始",
                            "线程池已关闭，任务没有开始。请重启应用后重试。", e);
                }
                throw e;
            }
            log.info("文件任务已提交 id={} kind={} size={} target={}", jobId, task.kind(),
                    inputSize, target.getFileName());
            return jobId;
        }
    }

    private void validateInput(FileTask task) {
        if (task.input() == null) {
            throw AppException.unprocessable("input_unreadable", "无法读取输入文件", "没有选择输入文件。");
        }
        Path input = task.input().toAbsolutePath().normalize();
        if (!Files.isRegularFile(input) || !Files.isReadable(input)) {
            throw AppException.unprocessable("input_unreadable", "无法读取输入文件",
                    "输入文件不存在、不是普通文件或无法读取。");
        }
        if (task.kind() == JobKind.FILE_DECRYPT
                && !OutputNaming.isEncryptedName(input.getFileName().toString())) {
            // 计划 8.3：不以 .smc 结尾时直接拒绝，不猜测扩展名。
            throw ContainerException.notContainer();
        }
    }

    private void validateKeys(JobKind kind, KeyMaterial recipient, KeyMaterial signer) {
        if (kind == JobKind.FILE_ENCRYPT) {
            if (recipient == null || recipient.publicKey() == null) {
                throw AppException.unprocessable("recipient_key_missing", "缺少接收方公钥",
                        "请选择用于加密的接收方密钥后再试。");
            }
            if (signer == null || !signer.hasPrivateKey()) {
                throw AppException.unprocessable("signer_key_missing", "缺少签名私钥",
                        "请选择用于签名的密钥后再试。");
            }
        } else {
            if (recipient == null || !recipient.hasPrivateKey()) {
                throw AppException.unprocessable("recipient_key_missing", "本机没有能解密它的私钥",
                        "这份文件不是发给你的密钥，或本机缺少对应私钥。");
            }
            if (signer == null || signer.publicKey() == null) {
                throw AppException.forbidden("signer_untrusted", "签名者尚未信任",
                        "本机尚未信任签名此文件的密钥，无法解密。");
            }
        }
    }

    /** 期望输出：{@code null} 用默认名；目录用默认名；具体文件名保留调用方给出的名字。 */
    private Path resolveDesiredTarget(JobKind kind, Path input, Path requested) {
        Path desired;
        if (requested == null) {
            desired = kind == JobKind.FILE_ENCRYPT
                    ? OutputNaming.defaultEncryptTarget(input)
                    : OutputNaming.defaultDecryptTarget(input);
        } else {
            Path candidate = requested.toAbsolutePath().normalize();
            if (Files.isDirectory(candidate)) {
                String name = input.getFileName().toString();
                desired = candidate.resolve(kind == JobKind.FILE_ENCRYPT
                        ? OutputNaming.encryptFileName(name)
                        : OutputNaming.decryptFileName(name));
            } else {
                desired = candidate;
            }
        }
        if (kind == JobKind.FILE_ENCRYPT && !OutputNaming.isEncryptedName(desired.getFileName().toString())) {
            // 密文一律 .smc；调用方给的文件名缺少扩展名时补上，避免产生无法识别的输出。
            desired = desired.resolveSibling(desired.getFileName() + OutputNaming.ENCRYPTED_SUFFIX);
        }
        if (desired.equals(input)) {
            throw outputUnavailable("输出文件不能与输入文件相同，请换一个输出位置。");
        }
        return desired;
    }

    /**
     * 目录可写预检：{@code Files.isWritable} 在 Windows 上受 ACL/沙箱影响可能误报，
     * 因此直接创建并删除一个隐藏探针文件，用真实写入判断。探针创建失败即视为不可写。
     */
    private static boolean isWritableDirectory(Path dir) {
        Path probe = dir.resolve("." + UUID.randomUUID() + ".probe");
        try {
            Files.createFile(probe);
            return true;
        } catch (IOException | RuntimeException e) {
            log.warn("目标目录不可写预检失败（{}）", e.getClass().getSimpleName());
            return false;
        } finally {
            try {
                Files.deleteIfExists(probe);
            } catch (IOException | RuntimeException e) {
                log.debug("删除权限探针失败（{}）", e.getClass().getSimpleName());
            }
        }
    }

    private String resolveAlias(String explicit, KeyMaterial material) {
        if (explicit != null && !explicit.isBlank()) {
            return explicit;
        }
        if (material == null || material.keyId() == null) {
            return null;
        }
        try {
            return aliasResolver.aliasForKeyId(material.keyId());
        } catch (RuntimeException e) {
            log.warn("查询密钥别名失败（{}），结果不显示别名", e.getClass().getSimpleName());
            return null;
        }
    }

    /**
     * 创建空的 {@code .part}：CREATE_NEW 语义 + 立即收紧 ACL + 登记崩溃清理清单。
     * ACL 失败不算任务失败，但必须记录并通过任务警告明确告知调用方，不能静默。
     */
    private void createPart(CryptoJob job) {
        Path part = job.part();
        try {
            Files.createFile(part);
        } catch (FileAlreadyExistsException e) {
            throw AppException.builder(409, "output_exists", "临时文件已存在",
                            "输出目录里已有同名临时文件，请稍后重试。")
                    .reason(".part 名称冲突")
                    .next("重试一次")
                    .build();
        } catch (IOException e) {
            throw AppException.builder(422, "output_unavailable", "无法创建输出文件",
                            "程序无法在目标目录创建文件，请使用「另存为」换一个位置。")
                    .reason("创建 .part 失败")
                    .detail(e.getClass().getSimpleName())
                    .next("换一个输出目录")
                    .throwable(e)
                    .build();
        }
        if (!AclService.restrictToCurrentUser(part)) {
            job.addWarning("临时文件所在位置不支持收紧权限，其他本机账户可能读取处理中的临时文件。");
            log.warn("无法收紧临时文件 ACL：id={} file={}", job.id(), part.getFileName());
        }
        pendingParts.register(part);
    }

    // ================================================================ 执行

    private void runJob(CryptoJob job) {
        beginVaultTask();
        try {
            if (job.cancelRequested()) {
                discardPart(job);
                job.markCanceled();
                log.info("文件任务已取消（尚未开始）id={}", job.id());
                return;
            }
            job.markStarted();
            runner.run(job, job);
            // 任务层独立复核输入：即使加密服务内部已比较过快照，也不能漏掉“提交后、开始前”的修改。
            FileChangeGuard.requireUnchanged(job.input(), job.inputSnapshot());
            if (job.cancelRequested()) {
                discardPart(job);
                job.markCanceled();
                log.info("文件任务已取消 id={}", job.id());
                return;
            }
            job.phase(JobPhase.MOVE);
            moveIntoPlace(job);
            if (job.cancelRequested()) {
                // 极端情况：文件刚转正就被取消。删除刚生成的输出（它一定是本任务创建的），保证“取消不产生输出”。
                Path justCreated = job.target();
                try {
                    if (Files.deleteIfExists(justCreated)) {
                        pendingParts.clear(job.part());
                        job.markCanceled();
                        log.info("文件任务已取消（转正后）id={}", job.id());
                        return;
                    }
                } catch (IOException | RuntimeException e) {
                    log.warn("取消时删除刚生成的输出失败（{}），按已完成处理 id={}",
                            e.getClass().getSimpleName(), job.id());
                }
            }
            pendingParts.clear(job.part());
            long size;
            try {
                size = Files.size(job.target());
            } catch (IOException e) {
                size = job.view().totalBytes();
            }
            JobView.JobResult result = new JobView.JobResult(
                    job.target().getFileName().toString(), directoryName(job.target()),
                    size, job.signerAlias(), job.recipientAlias(),
                    job.elapsedMillis(), true);
            job.markSuccess(result);
            log.info("文件任务完成 id={} kind={} size={} durationMs={}", job.id(), job.kind(),
                    size, result.durationMillis());
        } catch (Throwable t) {
            discardPart(job);
            if (isCancel(t) || job.cancelRequested()) {
                job.markCanceled();
                log.info("文件任务已取消 id={}", job.id());
            } else {
                JobView.JobError error = toJobError(job, t);
                job.markFailed(error);
                log.warn("文件任务失败 id={} code={} detail={}", job.id(), error.code(), error.detail());
            }
        } finally {
            endVaultTask();
            synchronized (lock) {
                if (active == job) {
                    active = null;
                }
            }
        }
    }

    /** 任务开始：暂停自动锁定（失败不影响任务）。 */
    private void beginVaultTask() {
        top.cdmking.websm2.vault.VaultService current = vault;
        if (current == null) {
            return;
        }
        try {
            current.beginTask();
        } catch (RuntimeException e) {
            log.debug("暂停自动锁定失败（{}）", e.getClass().getSimpleName());
        }
    }

    /** 任务结束：恢复自动锁定计时。 */
    private void endVaultTask() {
        top.cdmking.websm2.vault.VaultService current = vault;
        if (current == null) {
            return;
        }
        try {
            current.endTask();
        } catch (RuntimeException e) {
            log.debug("恢复自动锁定计时失败（{}）", e.getClass().getSimpleName());
        }
    }

    /**
     * 把 {@code .part} 转正到最终路径：
     * 先检查目标名，若已被他人创建则重新编号；再用 {@code CREATE_NEW} 抢占名称（确保绝不覆盖），
     * 最后 {@code ATOMIC_MOVE} 覆盖自己刚创建的空占位文件，完成原子转正。
     */
    private void moveIntoPlace(CryptoJob job) throws IOException {
        for (int attempt = 0; attempt < MAX_MOVE_ATTEMPTS; attempt++) {
            Path target = job.target();
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                job.target(OutputNaming.unique(target));
                continue;
            }
            Path claim;
            try {
                claim = Files.createFile(target);
            } catch (FileAlreadyExistsException e) {
                job.target(OutputNaming.unique(target));
                continue;
            }
            try {
                try {
                    Files.move(job.part(), target, StandardCopyOption.ATOMIC_MOVE);
                    return;
                } catch (AtomicMoveNotSupportedException | FileAlreadyExistsException e) {
                    // 个别文件系统不支持“原子替换”：删除占位后用不覆盖的普通移动
                    //（同目录重命名在 Windows 上对应 MoveFileEx 无 REPLACE_EXISTING，目标已存在会失败）。
                    Files.deleteIfExists(claim);
                    Files.move(job.part(), target);
                    return;
                }
            } catch (FileAlreadyExistsException e) {
                Files.deleteIfExists(claim);
                job.target(OutputNaming.unique(target));
            } catch (IOException e) {
                Files.deleteIfExists(claim);
                throw e;
            }
        }
        throw AppException.builder(409, "output_exists", "无法确定输出文件名",
                        "连续多次尝试都被占用，没能确定一个可用的输出文件名。")
                .reason("目标目录里同名文件过多")
                .next("使用「另存为」保存到其他目录")
                .build();
    }

    /** 删除 {@code .part}；删除成功才清除登记（失败则保留给下次启动清理）。 */
    private void discardPart(CryptoJob job) {
        Path part = job.part();
        boolean gone;
        try {
            Files.deleteIfExists(part);
            gone = !Files.exists(part, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException | SecurityException e) {
            log.warn("临时文件清理失败 id={} err={}", job.id(), e.getClass().getSimpleName());
            gone = false;
        }
        if (gone) {
            pendingParts.clear(part);
        }
    }

    private static String directoryName(Path file) {
        Path parent = file.getParent();
        if (parent == null) {
            return "";
        }
        Path name = parent.getFileName();
        return name == null ? "" : name.toString();
    }

    private static boolean isCancel(Throwable t) {
        return t instanceof AppException ae && "job_canceled".equals(ae.code());
    }

    /** 转成前端可见错误摘要：不含堆栈、绝对路径、口令、私钥。 */
    private JobView.JobError toJobError(CryptoJob job, Throwable t) {
        if (t instanceof AppException ae) {
            return new JobView.JobError(ae.code(), ae.title(), ae.userMessage(),
                    sanitize(ae.detail(), job));
        }
        if (t instanceof IOException) {
            String title = "文件读写失败";
            String message = "读写文件时出错，任务已中止，没有产生最终文件。";
            if (t instanceof AccessDeniedException) {
                message = "程序没有权限读写这个位置，任务已中止，没有产生最终文件。";
            } else if (t instanceof DirectoryNotEmptyException) {
                message = "目标目录状态异常，任务已中止，没有产生最终文件。";
            }
            return new JobView.JobError("io_error", title, message, t.getClass().getSimpleName());
        }
        return new JobView.JobError("internal_error", "任务没有完成",
                "程序遇到未预期的问题，任务已中止，没有产生最终文件。", t.getClass().getSimpleName());
    }

    /** 去掉可能混进 detail 的任务相关绝对路径，并限制长度。 */
    private static String sanitize(String detail, CryptoJob job) {
        if (detail == null) {
            return "";
        }
        String value = detail;
        List<Path> paths = new ArrayList<>(4);
        paths.add(job.input());
        paths.add(job.part());
        paths.add(job.target());
        if (job.target().getParent() != null) {
            paths.add(job.target().getParent());
        }
        for (Path path : paths) {
            String text = path.toString();
            if (!text.isBlank()) {
                value = value.replace(text, "<路径已隐藏>");
            }
        }
        return value.length() > 200 ? value.substring(0, 200) + "…" : value;
    }

    // ================================================================ 查询

    /** 未知任务 404；超过 TTL 410。 */
    public JobView get(String jobId) {
        synchronized (lock) {
            expireStale();
            CryptoJob job = jobs.get(jobId);
            if (job == null) {
                throw notFound(jobId);
            }
            return job.view();
        }
    }

    /** 当前进程最近任务（含运行中/已完成/失败），供页面刷新后重建结果视图。 */
    public List<JobView> recent() {
        synchronized (lock) {
            expireStale();
            List<JobView> views = new ArrayList<>();
            List<CryptoJob> ordered = new ArrayList<>(jobs.values());
            for (int i = ordered.size() - 1; i >= 0 && views.size() < MAX_RETAINED; i--) {
                views.add(ordered.get(i).view());
            }
            return views;
        }
    }

    /** 取消任务并清理 {@code .part}；未知任务 404。 */
    public void cancel(String jobId) {
        CryptoJob job;
        synchronized (lock) {
            expireStale();
            job = jobs.get(jobId);
            if (job == null) {
                throw notFound(jobId);
            }
        }
        if (job.requestCancel()) {
            log.info("已请求取消文件任务 id={}", jobId);
        }
        // 实际停止在任务的分块边界发生；随后由任务线程删除 .part 并置为 CANCELED。
    }

    /** 任务输出路径（仅服务端使用，绝不返回给前端）；未知/过期/不存在 404。 */
    public Path outputPath(String jobId) {
        synchronized (lock) {
            expireStale();
            CryptoJob job = jobs.get(jobId);
            if (job == null) {
                throw notFound(jobId);
            }
            Path target = job.target();
            if (job.state() != JobState.SUCCEEDED || !Files.isRegularFile(target)) {
                throw AppException.builder(404, "job_not_found", "输出文件不存在",
                                "任务没有完成，或输出文件已被移动/删除。")
                        .reason("任务结果中没有可用输出")
                        .next("重新发起文件任务")
                        .build();
            }
            return target;
        }
    }

    public int activeCount() {
        synchronized (lock) {
            return active != null && active.isActive() ? 1 : 0;
        }
    }

    /** 是否还能取消：未知/已完成/已请求取消返回 false。 */
    public boolean cancelable(String jobId) {
        synchronized (lock) {
            CryptoJob job = jobs.get(jobId);
            return job != null && job.cancelable();
        }
    }

    /** 任务警告（例如 ACL 无法收紧）；未知任务返回空列表。 */
    public List<String> warnings(String jobId) {
        synchronized (lock) {
            CryptoJob job = jobs.get(jobId);
            return job == null ? List.of() : job.warnings();
        }
    }

    /** 取消当前活动任务（退出/诊断清理用）；没有活动任务时无操作。 */
    public void cancelActive() {
        CryptoJob job;
        synchronized (lock) {
            job = active;
        }
        if (job != null && job.requestCancel()) {
            log.info("退出前请求取消文件任务 id={}", job.id());
        }
    }

    /** 等待活动任务结束（含被取消后的清理）；超时返回 false。 */
    public boolean awaitIdle(long timeoutMillis) {
        long deadline = System.currentTimeMillis() + Math.max(0, timeoutMillis);
        while (System.currentTimeMillis() < deadline) {
            if (activeCount() == 0) {
                return true;
            }
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return activeCount() == 0;
    }

    /** 诊断：只包含进行中任务的 ID/类型/状态/耗时，不含路径。 */
    public List<String> activeDiagnostics() {
        synchronized (lock) {
            List<String> lines = new ArrayList<>();
            for (CryptoJob job : jobs.values()) {
                if (job.isActive()) {
                    lines.add(job.diagnosticText(clock.millis()));
                }
            }
            return lines;
        }
    }

    // ================================================================ TTL

    private void expireStale() {
        long now = clock.millis();
        Duration ttl = appConfig.getJobTtl() == null ? Duration.ofMinutes(30) : appConfig.getJobTtl();
        long ttlMillis = Math.max(0, ttl.toMillis());
        List<String> remove = new ArrayList<>();
        for (CryptoJob job : jobs.values()) {
            if (job.isTerminal() && job.state() != JobState.EXPIRED
                    && job.finishedAt() > 0 && now - job.finishedAt() > ttlMillis) {
                remove.add(job.id());
            }
        }
        for (String id : remove) {
            CryptoJob job = jobs.remove(id);
            if (job != null) {
                job.markExpired();
                expiredIds.put(id, now);
                if (job.idempotencyKey() != null && id.equals(idempotent.get(job.idempotencyKey()))) {
                    idempotent.remove(job.idempotencyKey());
                }
            }
        }
        // 过期 ID 只保留一段时间用于返回 410
        long retention = Math.max(ttlMillis, Duration.ofMinutes(30).toMillis());
        expiredIds.entrySet().removeIf(entry -> now - entry.getValue() > retention);
        while (expiredIds.size() > 200) {
            String first = expiredIds.keySet().iterator().next();
            expiredIds.remove(first);
        }
    }

    private void pruneRetained() {
        while (jobs.size() > MAX_RETAINED) {
            String oldestId = null;
            for (CryptoJob job : jobs.values()) {
                if (job.isTerminal()) {
                    oldestId = job.id();
                    break;
                }
            }
            if (oldestId == null) {
                break;
            }
            CryptoJob removed = jobs.remove(oldestId);
            if (removed != null) {
                expiredIds.put(oldestId, clock.millis());
                if (removed.idempotencyKey() != null
                        && oldestId.equals(idempotent.get(removed.idempotencyKey()))) {
                    idempotent.remove(removed.idempotencyKey());
                }
            }
        }
    }

    private AppException notFound(String jobId) {
        if (jobId != null && expiredIds.containsKey(jobId)) {
            Duration ttl = appConfig.getJobTtl() == null ? Duration.ofMinutes(30) : appConfig.getJobTtl();
            long minutes = Math.max(1, ttl.toMinutes());
            return AppException.builder(410, "job_not_found", "任务结果已过期",
                            "任务结果只保留 " + minutes + " 分钟，这个任务已经过期。")
                    .reason("超过任务 TTL")
                    .next("重新发起文件任务")
                    .build();
        }
        return AppException.builder(404, "job_not_found", "任务不存在",
                        "找不到这个文件任务：可能已过期，或应用重启过。")
                .reason("未知任务 ID")
                .next("重新发起文件任务")
                .build();
    }

    private AppException busy() {
        return AppException.builder(409, "job_busy", "还有文件任务在进行",
                        "上一个文件任务还没结束。请等它完成或取消后再开始新任务。")
                .reason("进程内只允许一个活动文件任务")
                .next("等待当前任务完成")
                .next("取消当前任务")
                .retryable(true)
                .build();
    }

    private static AppException outputUnavailable(String message) {
        return AppException.builder(422, "output_unavailable", "无法使用这个输出位置", message)
                .reason("输出目录不可用")
                .next("使用「另存为」换一个位置")
                .build();
    }

    private static String normalizeKey(String key) {
        if (key == null) {
            return null;
        }
        String trimmed = key.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    // ================================================================ 生命周期

    @PreDestroy
    public void shutdown() {
        synchronized (lock) {
            shuttingDown = true;
        }
        cancelActive();
        awaitIdle(TimeUnit.SECONDS.toMillis(5));
        worker.shutdownNow();
        log.info("文件任务管理器已关闭");
    }
}
