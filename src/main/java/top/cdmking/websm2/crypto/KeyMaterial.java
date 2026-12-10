package top.cdmking.websm2.crypto;

import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * 内存中的密钥快照：keyId（规范化 SPKI 的 SM3 十六进制）+ 公钥 + 可选私钥。
 * <p>
 * 任务开始时快照所需密钥，任务持有快照，不依赖后续密钥库变更；
 * 快照只存在于内存，不写入任务结果/日志。
 */
public record KeyMaterial(String keyId, PublicKey publicKey, PrivateKey privateKey) {

    public boolean hasPrivateKey() {
        return privateKey != null;
    }
}
