package top.cdmking.websm2.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import top.cdmking.websm2.crypto.FileCryptoService;
import top.cdmking.websm2.crypto.Sm2Envelope;
import top.cdmking.websm2.crypto.Sm2KeyService;
import top.cdmking.websm2.crypto.Sm2SignatureService;
import top.cdmking.websm2.crypto.Sm4GcmService;
import top.cdmking.websm2.crypto.TextCryptoService;
import top.cdmking.websm2.format.ContainerInspector;

/**
 * 把不依赖 Spring 的 crypto/format 服务注册成 Bean（计划 5：crypto/format 不依赖 Spring）。
 * <p>
 * Provider 已由 {@code AppBootstrap} 在 Spring 启动前安装；这里只是构造无状态组件。
 */
@Configuration
public class CryptoConfig {

    @Bean
    public Sm2KeyService sm2KeyService() {
        return new Sm2KeyService();
    }

    @Bean
    public Sm2SignatureService sm2SignatureService() {
        return new Sm2SignatureService();
    }

    @Bean
    public Sm4GcmService sm4GcmService() {
        return new Sm4GcmService();
    }

    @Bean
    public Sm2Envelope sm2Envelope() {
        return new Sm2Envelope();
    }

    @Bean
    public TextCryptoService textCryptoService() {
        return new TextCryptoService();
    }

    @Bean
    public FileCryptoService fileCryptoService() {
        return new FileCryptoService();
    }

    @Bean
    public ContainerInspector containerInspector() {
        return new ContainerInspector();
    }
}
