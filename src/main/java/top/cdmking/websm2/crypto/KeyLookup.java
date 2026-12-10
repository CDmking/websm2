package top.cdmking.websm2.crypto;

/**
 * 服务端查表回调：解密/验签所需的密钥从密钥库取，crypto 包不依赖 vault。
 * <p>
 * 由 {@code vault.VaultService} 实现（它就是 {@code KeyLookup}）。
 */
public interface KeyLookup {

    /** 任意记录（含 UNVERIFIED）；不存在返回 {@code null}。 */
    KeyMaterial byKeyId(String keyId);

    /** 仅 OWN/TRUSTED 记录（可用于验签）；不存在或未信任返回 {@code null}。 */
    KeyMaterial trustedForVerify(String keyId);
}
