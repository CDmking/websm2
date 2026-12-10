package top.cdmking.websm2.windows;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileOwnerAttributeView;
import java.nio.file.attribute.UserPrincipal;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * 仅当前用户 ACL（计划 7.2 / 11.5）：密钥库、{@code .part}、导出的明文密钥创建后立即收紧。
 * <p>
 * 失败必须返回 false，由调用方明确警告，不得静默继续。已知限制（Windows NIO 没有关闭 ACL 继承的 API）：
 * 父目录继承下来的 ACE 仍可能生效，因此本方法只能保证“显式 ACL 只剩当前用户”。
 */
public final class AclService {

    private static final Logger log = LoggerFactory.getLogger(AclService.class);

    private static final Set<AclEntryPermission> OWNER_PERMISSIONS = EnumSet.of(
            AclEntryPermission.READ_DATA,
            AclEntryPermission.WRITE_DATA,
            AclEntryPermission.APPEND_DATA,
            AclEntryPermission.READ_NAMED_ATTRS,
            AclEntryPermission.WRITE_NAMED_ATTRS,
            AclEntryPermission.EXECUTE,
            AclEntryPermission.DELETE_CHILD,
            AclEntryPermission.READ_ATTRIBUTES,
            AclEntryPermission.WRITE_ATTRIBUTES,
            AclEntryPermission.DELETE,
            AclEntryPermission.READ_ACL,
            AclEntryPermission.WRITE_ACL,
            AclEntryPermission.WRITE_OWNER,
            AclEntryPermission.SYNCHRONIZE);

    private AclService() {
    }

    /** 收紧到当前用户可读写；返回是否成功（FAT32/网络共享等可能失败）。 */
    public static boolean restrictToCurrentUser(Path path) {
        if (path == null) {
            return false;
        }
        try {
            AclFileAttributeView view = Files.getFileAttributeView(
                    path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (view == null) {
                log.warn("文件系统不支持 ACL，无法收紧权限：file={}", safeName(path));
                return false;
            }
            UserPrincipal owner = currentUserPrincipal(path);
            if (owner == null) {
                log.warn("无法确定文件所有者，无法收紧 ACL：file={}", safeName(path));
                return false;
            }
            AclEntry entry = AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(owner)
                    .setPermissions(OWNER_PERMISSIONS)
                    .build();
            view.setAcl(List.of(entry));
            return true;
        } catch (IOException | UnsupportedOperationException | SecurityException | IllegalArgumentException e) {
            // 日志只记异常类型与文件名，不记录完整路径。
            log.warn("收紧文件 ACL 失败（{}）：file={}", e.getClass().getSimpleName(), safeName(path));
            return false;
        }
    }

    /**
     * 只读地判断该路径是否支持 ACL（用于预检/诊断，不修改权限）。
     */
    public static boolean supportsAcl(Path path) {
        if (path == null) {
            return false;
        }
        try {
            return Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS) != null;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** 优先用文件所有者（通常是创建它的当前用户）；取不到时按系统用户名查。 */
    private static UserPrincipal currentUserPrincipal(Path path) throws IOException {
        FileOwnerAttributeView ownerView = Files.getFileAttributeView(
                path, FileOwnerAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (ownerView != null) {
            try {
                UserPrincipal owner = ownerView.getOwner();
                if (owner != null) {
                    return owner;
                }
            } catch (IOException | UnsupportedOperationException e) {
                // 回退到按用户名查
            }
        }
        String userName = System.getProperty("user.name");
        if (userName == null || userName.isBlank()) {
            return null;
        }
        UserPrincipalLookupService lookup = FileSystems.getDefault().getUserPrincipalLookupService();
        return lookup.lookupPrincipalByName(userName);
    }

    private static String safeName(Path path) {
        Path name = path.getFileName();
        return name == null ? "<目录>" : name.toString();
    }
}
