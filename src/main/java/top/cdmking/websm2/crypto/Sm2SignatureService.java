package top.cdmking.websm2.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

/**
 * {@code SM3withSM2} 签名/验签；SM2 ID 固定为 Kona 默认 {@code 1234567812345678}，不提供配置项（计划 8.1）。
 */
public class Sm2SignatureService {

    /** v1 固定 ID；header 记录该值，读取时要求相等。 */
    public static final byte[] DEFAULT_SM2_ID = "1234567812345678".getBytes(StandardCharsets.UTF_8);

    public Sm2SignatureService() {
        KonaSupport.ensureProvider();
    }

    public byte[] sign(PrivateKey key, byte[] message) {
        if (key == null) {
            throw CryptoException.internal("sign_failed", "签名失败",
                    "缺少签名私钥，未产生输出。", null);
        }
        if (message == null) {
            throw CryptoException.internal("sign_failed", "签名失败",
                    "签名的内容为空，未产生输出。", null);
        }
        try {
            Signature signer = newSigner(key);
            signer.update(message);
            return signer.sign();
        } catch (GeneralSecurityException e) {
            throw CryptoException.internal("sign_failed", "签名失败",
                    "签名过程中出现内部错误，未产生输出。", e);
        }
    }

    public boolean verify(PublicKey key, byte[] message, byte[] signature) {
        if (key == null || message == null || signature == null || signature.length == 0) {
            return false;
        }
        try {
            Signature verifier = newVerifier(key);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | RuntimeException e) {
            // 签名编码不合法、公钥不匹配等一律视为“验签失败”，不向调用方区分原因。
            return false;
        }
    }

    /**
     * 流式签名器：调用方按规范化顺序 update(header)、update(每个分块的 chunkLen‖密文‖tag)、
     * update(signerPubLen‖signerPub)，最后 sign()。用于文件容器，避免把整份签名输入读入内存。
     */
    public Signature newSigner(PrivateKey key) {
        if (key == null) {
            throw CryptoException.internal("sign_failed", "签名失败", "缺少签名私钥，未产生输出。", null);
        }
        try {
            Signature signer = Signature.getInstance("SM3withSM2", KonaSupport.PROVIDER);
            signer.initSign(key);
            return signer;
        } catch (GeneralSecurityException e) {
            throw CryptoException.internal("sign_failed", "签名失败",
                    "签名组件初始化失败，未产生输出。", e);
        }
    }

    /**
     * 流式验签器：用法与 {@link #newSigner(PrivateKey)} 对称；verify(signature) 返回是否通过。
     */
    public Signature newVerifier(PublicKey key) {
        if (key == null) {
            throw CryptoException.internal("verify_failed", "验签失败", "缺少签名者公钥，无法验签。", null);
        }
        try {
            Signature verifier = Signature.getInstance("SM3withSM2", KonaSupport.PROVIDER);
            verifier.initVerify(key);
            return verifier;
        } catch (GeneralSecurityException e) {
            throw CryptoException.internal("verify_failed", "验签失败",
                    "验签组件初始化失败。", e);
        }
    }
}
