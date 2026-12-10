package top.cdmking.websm2.crypto;

import com.tencent.kona.crypto.KonaCryptoProvider;

import java.security.Security;

/**
 * Kona Provider 安装兜底：应用启动时由 {@code AppBootstrap}/{@code CryptoProviders} 安装，
 * 但单元测试、未来 CLI 或组件被单独调用时也必须可用，因此这里做一次幂等兜底。
 * <p>
 * 所有算法查找仍显式指定 {@code "KonaCrypto"}，不使用默认 Provider。
 */
final class KonaSupport {

    static final String PROVIDER = "KonaCrypto";

    private KonaSupport() {
    }

    static synchronized void ensureProvider() {
        if (Security.getProvider(PROVIDER) == null) {
            Security.addProvider(new KonaCryptoProvider());
        }
    }
}
