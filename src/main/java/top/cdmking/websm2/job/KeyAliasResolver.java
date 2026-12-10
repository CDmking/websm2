package top.cdmking.websm2.job;

/**
 * 根据 keyId 查密钥别名（任务结果里的 signedByAlias / recipientAlias）。
 * <p>
 * 只用于展示：查不到、密钥库锁定或解析失败时返回 {@code null}，绝不因此让任务失败，
 * 也绝不把口令/私钥带进结果。生产实现见 {@link VaultKeyAliasResolver}。
 */
public interface KeyAliasResolver {

    /** 未知或不可用时返回 {@code null}。 */
    String aliasForKeyId(String keyId);

    /** 什么都不返回的实现：用于单测或未装配密钥库的场景。 */
    KeyAliasResolver NONE = keyId -> null;
}
