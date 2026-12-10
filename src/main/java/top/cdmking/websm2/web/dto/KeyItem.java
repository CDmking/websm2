package top.cdmking.websm2.web.dto;

import top.cdmking.websm2.export.PemCodec;
import top.cdmking.websm2.vault.KeyRecord;

import java.util.List;

/**
 * 密钥列表项（计划 10.5）：不含私钥、不含绝对路径；指纹为分组显示形式。
 * {@code publicKeyPem} 是公钥本身（可公开分享），供页面“复制公钥”使用。
 */
public record KeyItem(
        String keyId,
        String alias,
        String type,
        String trust,
        List<String> usage,
        String fingerprint,
        String shortFingerprint,
        String createdAt,
        String updatedAt,
        boolean hasPrivateKey,
        String note,
        String publicKeyPem) {

    public static KeyItem of(KeyRecord record) {
        String pem;
        try {
            pem = PemCodec.publicKeyPem(record.spki());
        } catch (RuntimeException e) {
            pem = "";
        }
        return new KeyItem(
                record.keyId(),
                record.alias(),
                record.type().name(),
                record.trust().name(),
                record.usages().stream().map(Enum::name).toList(),
                record.groupedFingerprint(),
                KeyRecord.shortFingerprint(record.keyId()),
                java.time.Instant.ofEpochMilli(record.createdAt()).toString(),
                java.time.Instant.ofEpochMilli(record.updatedAt()).toString(),
                record.hasPrivateKey(),
                record.note() == null ? "" : record.note(),
                pem);
    }
}
