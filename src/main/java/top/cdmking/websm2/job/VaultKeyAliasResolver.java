package top.cdmking.websm2.job;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;
import top.cdmking.websm2.vault.KeyRecord;
import top.cdmking.websm2.vault.VaultService;

/**
 * 从密钥库查别名，只用于任务结果展示（计划 10.8 的 signedByAlias / recipientAlias）。
 * <p>
 * 密钥库锁定、未装配或解析异常时返回 {@code null}，不让任务失败、不抛 500；
 * 日志只记录异常类型，不记录密钥内容与路径。
 */
@Component
public class VaultKeyAliasResolver implements KeyAliasResolver {

    private static final Logger log = LoggerFactory.getLogger(VaultKeyAliasResolver.class);

    private final ObjectProvider<VaultService> vaultProvider;

    public VaultKeyAliasResolver(ObjectProvider<VaultService> vaultProvider) {
        this.vaultProvider = vaultProvider;
    }

    @Override
    public String aliasForKeyId(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            return null;
        }
        try {
            VaultService vault = vaultProvider.getIfAvailable();
            if (vault == null || !vault.isUnlocked()) {
                return null;
            }
            for (KeyRecord record : vault.listKeys()) {
                if (keyId.equalsIgnoreCase(record.keyId())) {
                    return record.alias();
                }
            }
        } catch (RuntimeException e) {
            log.warn("解析密钥别名失败（{}），任务结果将不显示别名", e.getClass().getSimpleName());
        }
        return null;
    }
}
