package top.cdmking.websm2.web.dto;

/** {@code POST /api/keys/generate}：别名可选，默认“我的密钥/我的密钥 2”。 */
public record KeyGenerateRequest(String alias) {
}
