package top.cdmking.websm2.dialog;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.error.AppException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link DialogManager} 状态机测试：使用 fake {@link DialogInvoker}，绝不弹出真实 Windows 窗口。
 * <p>
 * 覆盖：IDLE → OPENING → SELECTED / CANCELLED / ERROR / EXPIRED、忙 409、peek 不消费、
 * consume 后 410、TTL 过期、过期/取消后迟到结果不覆盖状态、路径不向前端泄露。
 */
class DialogManagerTest {

    private static final Instant T0 = Instant.parse("2026-12-10T10:00:00Z");

    @TempDir
    Path tempDir;

    private MutableClock clock;
    private FakeInvoker invoker;
    private DialogManager manager;
    private Path selectedFile;

    @BeforeEach
    void setUp() throws IOException {
        clock = new MutableClock(T0);
        invoker = new FakeInvoker();
        manager = new DialogManager(Duration.ofMinutes(30), invoker, clock);
        Path contractDir = Files.createDirectory(tempDir.resolve("合同"));
        selectedFile = Files.writeString(contractDir.resolve("合同.pdf"), "测试内容");
    }

    @AfterEach
    void tearDown() {
        manager.close();
    }

    @Test
    void openIsAsyncAndExposesOnlyDisplayMetadataAfterSelection() throws IOException {
        String dialogId = manager.open(DialogPurpose.FILE_ENCRYPT);
        assertNotNull(dialogId);
        assertTrue(manager.isOpen());

        DialogInfo opening = manager.get(dialogId);
        assertEquals(DialogState.OPENING, opening.state());
        assertEquals(DialogPurpose.FILE_ENCRYPT, opening.purpose());
        assertNull(opening.fileName());

        invoker.completeSelected(selectedFile);
        assertFalse(manager.isOpen());

        DialogInfo info = manager.get(dialogId);
        assertEquals(DialogState.SELECTED, info.state());
        assertEquals("合同.pdf", info.fileName());
        assertEquals("合同", info.directoryName());
        assertEquals(Files.size(selectedFile), info.size());
        assertNotNull(info.modifiedAt());
        assertTrue(info.modifiedAt().endsWith("Z"), "modifiedAt 必须是 ISO-8601 UTC");
        assertNotNull(Instant.parse(info.modifiedAt()));
        assertNull(info.error());

        // 只暴露显示元数据：DialogInfo 的任何字段都不允许出现绝对路径。
        String absolute = selectedFile.toAbsolutePath().normalize().toString();
        assertFalse(info.toString().contains(absolute));
        assertFalse(info.fileName().contains(tempDir.toString()));
        assertEquals(selectedFile.toAbsolutePath().normalize(), manager.peekPath(dialogId));
    }

    @Test
    void peekDoesNotConsumeAndConsumeInvalidatesDialogId() {
        String dialogId = manager.open(DialogPurpose.FILE_DECRYPT);
        invoker.completeSelected(selectedFile);

        Path first = manager.peekPath(dialogId);
        Path second = manager.peekPath(dialogId);
        assertEquals(first, second);
        assertEquals(DialogState.SELECTED, manager.get(dialogId).state());

        Path consumed = manager.consumePath(dialogId);
        assertEquals(first, consumed);

        // 消费后：get/peek/consume 都是 410，current 回到 IDLE。
        AppException gone = assertThrows(AppException.class, () -> manager.get(dialogId));
        assertEquals(410, gone.status());
        assertEquals("dialog_not_found", gone.code());
        AppException peekGone = assertThrows(AppException.class, () -> manager.peekPath(dialogId));
        assertEquals(410, peekGone.status());
        AppException consumeAgain = assertThrows(AppException.class, () -> manager.consumePath(dialogId));
        assertEquals(410, consumeAgain.status());
        assertEquals(DialogState.IDLE, manager.current().state());
    }

    @Test
    void cancelWhileOpeningClosesNativeWindowAndReleasesBusy() {
        String dialogId = manager.open(DialogPurpose.FILE_ENCRYPT);
        FakeInvoker.Call call = invoker.lastCall();
        assertTrue(manager.isOpen());

        manager.cancel(dialogId);
        assertTrue(call.closeRequested, "取消必须向 STA worker 请求关闭原生窗口");
        assertEquals(2000L, call.closeWaitMillis);
        assertEquals(DialogState.CANCELLED, manager.get(dialogId).state());
        assertFalse(manager.isOpen());

        // 取消是幂等的；再次取消不应报错。
        manager.cancel(dialogId);
        assertEquals(DialogState.CANCELLED, manager.get(dialogId).state());
        assertThrows(AppException.class, () -> manager.peekPath(dialogId));

        // 取消后迟到的选中结果必须被忽略，不能被覆盖成 SELECTED。
        invoker.completeSelected(selectedFile);
        assertEquals(DialogState.CANCELLED, manager.get(dialogId).state());
        assertNull(manager.get(dialogId).fileName());
    }

    @Test
    void cancelAfterSelectionClearsPath() {
        String dialogId = manager.open(DialogPurpose.KEY_IMPORT_PUB);
        invoker.completeSelected(selectedFile);
        assertEquals(DialogState.SELECTED, manager.get(dialogId).state());

        manager.cancel(dialogId);
        assertEquals(DialogState.CANCELLED, manager.get(dialogId).state());
        AppException ex = assertThrows(AppException.class, () -> manager.consumePath(dialogId));
        assertEquals(410, ex.status());
        assertEquals(DialogState.IDLE, manager.current().state());
    }

    @Test
    void busyWhileAnotherDialogIsOpeningReturns409() {
        String first = manager.open(DialogPurpose.FILE_ENCRYPT);

        AppException busy = assertThrows(AppException.class,
                () -> manager.open(DialogPurpose.FILE_DECRYPT));
        assertEquals(409, busy.status());
        assertEquals("dialog_busy", busy.code());
        assertTrue(busy.userMessage().contains("另一个窗口正在选择文件。请先完成或取消它。"));
        assertTrue(busy.next().contains("取消那个对话框"));
        assertEquals(first, busy.data().get("dialogId"));

        // 第一个对话框被消费后，才允许再次打开；SELECTED 状态本身也允许重新选择。
        invoker.completeSelected(selectedFile);
        String second = manager.open(DialogPurpose.FILE_DECRYPT);
        assertNotEquals(first, second);
    }

    @Test
    void nativeFailureBecomesErrorStateWithHresultOnly() {
        String dialogId = manager.open(DialogPurpose.VAULT_RESTORE);
        invoker.complete(NativeDialogResult.failed(NativeDialogResult.Failure.COM_CALL,
                "SetOptions 失败", "0x80004005"));

        DialogInfo info = manager.get(dialogId);
        assertEquals(DialogState.ERROR, info.state());
        assertNotNull(info.error());
        assertTrue(info.error().contains("没有打开文件选择窗口"));
        assertTrue(info.error().contains("0x80004005"));
        assertNull(info.fileName());
        assertFalse(manager.isOpen());

        AppException ex = assertThrows(AppException.class, () -> manager.peekPath(dialogId));
        assertEquals(410, ex.status());
        assertEquals("dialog_not_selected", ex.code());
    }

    @Test
    void noDesktopFailureGetsReadableMessage() {
        String dialogId = manager.open(DialogPurpose.KEY_EXPORT_PAIR);
        invoker.complete(NativeDialogResult.failed(NativeDialogResult.Failure.NO_DESKTOP,
                "GetForegroundWindow() 返回 NULL", null));
        DialogInfo info = manager.get(dialogId);
        assertEquals(DialogState.ERROR, info.state());
        assertTrue(info.error().contains("交互式桌面"));
    }

    @Test
    void ttlExpiryProducesExpiredThenPurgesTombstone() {
        String dialogId = manager.open(DialogPurpose.FILE_ENCRYPT);
        invoker.completeSelected(selectedFile);

        clock.advance(Duration.ofMinutes(29));
        assertEquals(DialogState.SELECTED, manager.get(dialogId).state());

        clock.advance(Duration.ofMinutes(2));
        DialogInfo expired = manager.get(dialogId);
        assertEquals(DialogState.EXPIRED, expired.state());
        assertTrue(expired.error().contains("过期"));
        assertNull(expired.fileName());
        assertEquals(DialogState.IDLE, manager.current().state());

        AppException ex = assertThrows(AppException.class, () -> manager.peekPath(dialogId));
        assertEquals(410, ex.status());
        assertEquals("dialog_expired", ex.code());

        // 过期墓碑自身 TTL 到期后彻底清理：之后同一 id 是未知的 410。
        clock.advance(Duration.ofMinutes(31));
        AppException gone = assertThrows(AppException.class, () -> manager.get(dialogId));
        assertEquals(410, gone.status());
        assertEquals("dialog_not_found", gone.code());
    }

    @Test
    void ttlExpiryWhileOpeningRequestsNonBlockingClose() {
        String dialogId = manager.open(DialogPurpose.FILE_DECRYPT);
        FakeInvoker.Call call = invoker.lastCall();
        clock.advance(Duration.ofMinutes(31));

        assertEquals(DialogState.EXPIRED, manager.get(dialogId).state());
        assertFalse(manager.isOpen());
        assertTrue(call.closeRequested, "过期时也要尽力关闭仍在等待的原生窗口");
        assertEquals(0L, call.closeWaitMillis, "过期清理不能阻塞 HTTP 线程");
    }

    @Test
    void openSaveValidatesNameAndUsesServerCanonicalExtension() {
        // 路径分隔符 / .. 一律拒绝。
        assertThrows(AppException.class,
                () -> manager.openSave(DialogPurpose.KEY_EXPORT_PUB, "..\\evil.pub", "pub"));
        assertThrows(AppException.class,
                () -> manager.openSave(DialogPurpose.KEY_EXPORT_PUB, "a/b.pub", "pub"));
        assertThrows(AppException.class,
                () -> manager.openSave(DialogPurpose.KEY_EXPORT_PUB, "..", "pub"));
        AppException invalid = assertThrows(AppException.class,
                () -> manager.openSave(DialogPurpose.KEY_EXPORT_PUB, "a:b.pub", "pub"));
        assertEquals(400, invalid.status());
        assertEquals("dialog_name_invalid", invalid.code());

        // 导出类用途的扩展名由服务端权威决定，忽略前端传入的 exe。
        String dialogId = manager.openSave(DialogPurpose.KEY_EXPORT_PUB, "我的公钥", "exe");
        FakeInvoker.Call call = invoker.lastCall();
        assertTrue(call.request.save());
        assertEquals("pub", call.request.defaultExtension());
        assertEquals("我的公钥", call.request.suggestedName());
        assertEquals(DialogState.OPENING, manager.get(dialogId).state());

        // OUTPUT_SAVE 允许安全的来源扩展名（解密后“另存为”），但拒绝非法 token。
        manager.cancel(dialogId);
        assertThrows(AppException.class,
                () -> manager.openSave(DialogPurpose.OUTPUT_SAVE, "报告.pdf", "p@th"));
        String saveId = manager.openSave(DialogPurpose.OUTPUT_SAVE, "报告.pdf", ".pdf");
        assertEquals("pdf", invoker.lastCall().request.defaultExtension());
        assertEquals(DialogState.OPENING, manager.get(saveId).state());
    }

    @Test
    void unknownDialogIdIs410AndNullPurposeIs400() {
        AppException unknown = assertThrows(AppException.class,
                () -> manager.get(UUID.randomUUID().toString()));
        assertEquals(410, unknown.status());
        assertEquals("dialog_not_found", unknown.code());

        AppException purpose = assertThrows(AppException.class, () -> manager.open(null));
        assertEquals(400, purpose.status());
        assertEquals("dialog_purpose_invalid", purpose.code());
    }

    @Test
    void currentTracksActiveSelectionNotTerminalTombstones() {
        assertEquals(DialogState.IDLE, manager.current().state());
        assertNull(manager.current().dialogId());

        String first = manager.open(DialogPurpose.FILE_ENCRYPT);
        assertEquals(first, manager.current().dialogId());
        invoker.completeSelected(selectedFile);
        assertEquals(first, manager.current().dialogId());
        assertEquals(DialogState.SELECTED, manager.current().state());

        // 新对话框取消后，最近一次有效选择仍是 current，便于页面刷新/多标签重建。
        String second = manager.open(DialogPurpose.KEY_IMPORT_PUB);
        manager.cancel(second);
        assertEquals(first, manager.current().dialogId());
        assertEquals(DialogState.SELECTED, manager.current().state());
    }

    // ---- fakes ----

    /** 可手动推进的 Clock，避免测试依赖真实睡眠。 */
    private static final class MutableClock extends Clock {
        private Instant now;

        private MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    /** 记录请求、手动触发完成回调的 fake 执行器；不碰任何原生 API。 */
    private static final class FakeInvoker implements DialogInvoker {
        private final List<Call> calls = new ArrayList<>();
        private Call last;

        @Override
        public Handle submit(DialogRequest request, Consumer<NativeDialogResult> completion) {
            Call call = new Call(request, completion);
            calls.add(call);
            last = call;
            return new Handle() {
                @Override
                public boolean isDone() {
                    return call.done;
                }

                @Override
                public boolean requestClose(long waitMillis) {
                    call.closeRequested = true;
                    call.closeWaitMillis = waitMillis;
                    call.done = true;
                    return true;
                }
            };
        }

        void completeSelected(Path path) {
            complete(NativeDialogResult.selected(path));
        }

        void complete(NativeDialogResult result) {
            Call call = last;
            assertNotNull(call, "没有待完成的对话框");
            call.done = true;
            call.completion.accept(result);
        }

        Call lastCall() {
            assertNotNull(last, "没有待完成的对话框");
            return last;
        }

        private static final class Call {
            private final DialogRequest request;
            private final Consumer<NativeDialogResult> completion;
            private boolean done;
            private boolean closeRequested;
            private long closeWaitMillis = -1L;

            private Call(DialogRequest request, Consumer<NativeDialogResult> completion) {
                this.request = request;
                this.completion = completion;
            }
        }
    }
}
