package top.cdmking.websm2.config;

import com.tencent.kona.crypto.KonaCryptoProvider;

import java.security.Security;

/**
 * 在 Spring 启动之前显式安装 Kona Provider（计划 6.2）。
 * <p>
 * 不用 {@code @Configuration} 静态块（类加载顺序不可控）；所有算法查找显式指定 {@code "KonaCrypto"}。
 * 只注册 {@code KonaCryptoProvider}：聚合 Provider 有全局副作用，当前不需要。
 */
public final class CryptoProviders {

    public static final String NAME = "KonaCrypto";

    private CryptoProviders() {
    }

    public static synchronized void install() {
        if (Security.getProvider(NAME) != null) {
            return;
        }
        Security.addProvider(new KonaCryptoProvider());
    }

    /** 供测试断言使用：Provider 是否就绪。 */
    public static boolean installed() {
        return Security.getProvider(NAME) != null;
    }
}
