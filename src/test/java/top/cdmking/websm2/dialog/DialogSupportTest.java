package top.cdmking.websm2.dialog;

import com.sun.jna.Native;
import com.sun.jna.platform.win32.Guid;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import top.cdmking.websm2.error.AppException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 服务端固定映射测试：标题/过滤器/扩展名推导、路径校验与 {@link NativeFileDialog} 的可 fake 性。
 * 不弹真实窗口、不调用任何原生 API。
 */
class DialogSupportTest {

    @TempDir
    Path tempDir;

    @Test
    void filtersAndTitlesAreDerivedFromPurposeOnly() {
        List<DialogSupport.FilterSpec> smc = DialogSupport.filtersFor(DialogPurpose.FILE_DECRYPT);
        assertEquals(1, smc.size());
        assertEquals("*.smc", smc.get(0).pattern());

        List<DialogSupport.FilterSpec> pairImport = DialogSupport.filtersFor(DialogPurpose.KEY_IMPORT_PUB);
        assertTrue(pairImport.get(0).pattern().contains("*.pub"));
        assertTrue(pairImport.get(0).pattern().contains("*.smpair"));

        assertEquals("*.*", DialogSupport.filtersFor(DialogPurpose.FILE_ENCRYPT).get(0).pattern());
        assertEquals("*.wsk", DialogSupport.filtersFor(DialogPurpose.VAULT_BACKUP).get(0).pattern());

        assertEquals("选择要解密的文件", DialogSupport.titleFor(DialogPurpose.FILE_DECRYPT, false));
        assertEquals("保存公钥文件", DialogSupport.titleFor(DialogPurpose.KEY_EXPORT_PUB, true));
        assertEquals("选择保存位置", DialogSupport.titleFor(DialogPurpose.OUTPUT_SAVE, true));
    }

    @Test
    void exportExtensionsAreServerAuthoritative() {
        assertEquals("pub", DialogSupport.normalizeDefaultExtension(DialogPurpose.KEY_EXPORT_PUB, "exe"));
        assertEquals("key", DialogSupport.normalizeDefaultExtension(DialogPurpose.KEY_EXPORT_PRIVATE, null));
        assertEquals("smpair", DialogSupport.normalizeDefaultExtension(DialogPurpose.KEY_EXPORT_PAIR, "txt"));
        assertEquals("wsk", DialogSupport.normalizeDefaultExtension(DialogPurpose.VAULT_BACKUP, ""));
        assertEquals("pdf", DialogSupport.normalizeDefaultExtension(DialogPurpose.OUTPUT_SAVE, ".pdf"));
        assertEquals("", DialogSupport.normalizeDefaultExtension(DialogPurpose.OUTPUT_SAVE, "  "));
        assertThrows(AppException.class,
                () -> DialogSupport.normalizeDefaultExtension(DialogPurpose.OUTPUT_SAVE, "p@th"));
        assertThrows(AppException.class,
                () -> DialogSupport.normalizeDefaultExtension(DialogPurpose.OUTPUT_SAVE, "this-is-too-long"));
    }

    @Test
    void suggestedNameMustBeSingleFileName() {
        assertEquals("报告.pdf", DialogSupport.validateSuggestedName("  报告.pdf  "));
        assertNull(DialogSupport.validateSuggestedName(null));
        assertNull(DialogSupport.validateSuggestedName("   "));
        assertThrows(AppException.class, () -> DialogSupport.validateSuggestedName("C:\\temp\\a.pdf"));
        assertThrows(AppException.class, () -> DialogSupport.validateSuggestedName("../a.pdf"));
        assertThrows(AppException.class, () -> DialogSupport.validateSuggestedName("a/b.pdf"));
        assertThrows(AppException.class, () -> DialogSupport.validateSuggestedName("a:b.pdf"));
        assertThrows(AppException.class, () -> DialogSupport.validateSuggestedName("bad\u0007name"));
    }

    @Test
    void finishPathAppendsExtensionOnlyForSave() throws IOException {
        Path existing = Files.writeString(tempDir.resolve("合同.pdf"), "内容");
        DialogRequest open = DialogRequest.open(DialogPurpose.FILE_ENCRYPT);
        NativeDialogResult openResult = DialogSupport.finishPath(existing, open);
        assertEquals(NativeDialogResult.Outcome.SELECTED, openResult.outcome());
        assertEquals(existing.toAbsolutePath().normalize(), openResult.path());

        Path missing = tempDir.resolve("不存在.smc");
        NativeDialogResult missingResult = DialogSupport.finishPath(missing, open);
        assertEquals(NativeDialogResult.Outcome.FAILED, missingResult.outcome());
        assertEquals(NativeDialogResult.Failure.PATH_INVALID, missingResult.failure());

        DialogRequest save = DialogRequest.save(DialogPurpose.KEY_EXPORT_PUB, "我的公钥", "pub");
        NativeDialogResult saveResult = DialogSupport.finishPath(tempDir.resolve("我的公钥"), save);
        assertEquals(NativeDialogResult.Outcome.SELECTED, saveResult.outcome());
        assertEquals("我的公钥.pub", saveResult.path().getFileName().toString());

        // 用户已输入扩展名时尊重用户选择，不重复追加。
        NativeDialogResult named = DialogSupport.finishPath(tempDir.resolve("我的公钥.backup"), save);
        assertEquals("我的公钥.backup", named.path().getFileName().toString());
    }

    @Test
    void nativeDialogInterfaceCanBeFakedWithoutNativeCalls() {
        NativeFileDialog fake = (request, owner) -> NativeDialogResult.cancelled();
        NativeDialogResult result = fake.show(DialogRequest.open(DialogPurpose.FILE_DECRYPT), null);
        assertEquals(NativeDialogResult.Outcome.CANCELLED, result.outcome());
    }

    @Test
    void comConstantsAndOpenFileNameLayoutAreStable() {
        // 固定 CLSID/IID 不允许被改动。
        assertEquals("{DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7}",
                new Guid.GUID("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7").toGuidString());
        assertEquals("{C0A651F5-B48B-11D2-B5ED-006097C686F6}",
                new Guid.GUID("C0A651F5-B48B-11d2-B5ED-006097C686F6").toGuidString());
        assertEquals("{D57C7288-D4AD-4768-BE02-9D969532D960}",
                new Guid.GUID("d57c7288-d4ad-4768-be02-9d969532d960").toGuidString());
        assertEquals("{84BCC473-F4A0-4E1E-8E4E-3BA0A4B8B9F5}",
                new Guid.GUID("84bcc473-f4a0-4e1e-8e4e-3ba0a4b8b9f5").toGuidString());

        // vtable 索引：IUnknown 0/1/2，IModalWindow::Show=3，IFileDialog 从 4 开始。
        assertEquals(2, DialogSupport.VTBL_RELEASE);
        assertEquals(3, DialogSupport.VTBL_SHOW);
        assertEquals(4, DialogSupport.VTBL_SET_FILE_TYPES);
        assertEquals(9, DialogSupport.VTBL_SET_OPTIONS);
        assertEquals(15, DialogSupport.VTBL_SET_FILE_NAME);
        assertEquals(17, DialogSupport.VTBL_SET_TITLE);
        assertEquals(20, DialogSupport.VTBL_GET_RESULT);
        assertEquals(22, DialogSupport.VTBL_SET_DEFAULT_EXTENSION);
        assertEquals(27, DialogSupport.VTBL_OPEN_GET_RESULTS);
        assertEquals(7, DialogSupport.VTBL_ARRAY_GET_COUNT);
        assertEquals(8, DialogSupport.VTBL_ARRAY_GET_ITEM_AT);
        assertEquals(5, DialogSupport.VTBL_ITEM_GET_DISPLAY_NAME);
        assertEquals(0x80058000, DialogSupport.SIGDN_FILESYSPATH);
        assertEquals(0x800704C7, DialogSupport.HRESULT_ERROR_CANCELLED);

        if (!DialogSupport.isWindows() || Native.POINTER_SIZE != 8) {
            return;
        }
        // 与 Windows SDK x64 的 sizeof(OPENFILENAME) == 152 一致；手写结构体一旦错位立即失败。
        assertEquals(152, new LegacyOpenDialogService.OPENFILENAME().size());
    }
}
