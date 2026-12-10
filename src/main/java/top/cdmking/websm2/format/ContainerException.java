package top.cdmking.websm2.format;

import top.cdmking.websm2.error.AppException;

/**
 * 容器格式/校验失败。默认映射为 422；错误码区分 not_container/tampered 等公开预检分类。
 * <p>
 * 面向用户的文案必须为简体中文；技术细节放在 {@code detail}，不含绝对路径、密钥或堆栈。
 */
public class ContainerException extends AppException {

    private ContainerException(Builder builder) {
        super(builder);
    }

    public static ContainerException of(String code, String message) {
        return new ContainerException(AppException.builder(422, code, "容器格式不正确", message)
                .reason("容器字节不符合 WSM2 格式")
                .next("确认文件未被修改")
                .next("让发送方重新生成"));
    }

    public static ContainerException of(String code, String title, String message) {
        return new ContainerException(AppException.builder(422, code, title, message));
    }

    public static ContainerException internal(String code, String title, String message, Throwable t) {
        return new ContainerException(AppException.builder(500, code, title, message).throwable(t));
    }

    /** 输入不是本工具生成的容器；文本解密统一使用该文案。 */
    public static ContainerException notContainer() {
        return new ContainerException(AppException.builder(422, "not_container", "无法识别的密文",
                "这看起来不是本工具的密文")
                .reason("缺少 WSM2 容器头或 Base64 内容无法解析")
                .next("确认粘贴的是本工具生成的密文")
                .next("重新复制完整内容"));
    }

    public static ContainerException newerVersion(int version) {
        return new ContainerException(AppException.builder(422, "container_newer_version", "密文版本过新",
                "这个密文由更新版本的工具生成，当前版本无法读取。请升级程序。")
                .reason("容器 version 高于当前支持的版本")
                .detail("containerVersion=" + version)
                .next("升级 websm2 后重试"));
    }

    public static ContainerException tampered() {
        return new ContainerException(AppException.builder(422, "container_tampered", "密文可能被修改",
                "密文的完整性校验未通过，可能被其他程序修改过。未产生输出。")
                .reason("内容长度/分块记录/签名区不一致")
                .next("让发送方重新发送")
                .next("确认文件未被其他程序改写"));
    }

    public static ContainerException truncated() {
        return new ContainerException(AppException.builder(422, "container_truncated", "密文不完整",
                "密文在传输或保存过程中被截断，无法读取。未产生输出。")
                .reason("文件长度小于容器声明的所需长度")
                .next("重新复制或重新下载完整文件"));
    }

    public static ContainerException trailingData() {
        return new ContainerException(AppException.builder(422, "container_trailing_data", "密文尾部有多余数据",
                "密文结束位置之后还有多余字节，本工具拒绝读取。未产生输出。")
                .reason("footer 之后不是精确 EOF")
                .next("确认文件未被追加内容"));
    }

    public static ContainerException unsigned() {
        return new ContainerException(AppException.builder(422, "container_unsigned", "密文没有签名",
                "这个容器没有签名，本工具无法验证来源，因此拒绝解密。")
                .reason("header flags 未声明签名")
                .next("让发送方使用本工具重新生成带签名的密文"));
    }

    public static ContainerException fieldInvalid(String field) {
        return new ContainerException(AppException.builder(422, "container_field_invalid", "密文头部字段不正确",
                "密文头部有不符合规范的字段，可能已损坏。未产生输出。")
                .reason("字段校验失败")
                .detail(field == null ? "" : "field=" + field)
                .next("让发送方重新生成"));
    }

    public static ContainerException chunkInvalid(String detail) {
        return new ContainerException(AppException.builder(422, "container_chunk_invalid", "密文分块长度不正确",
                "密文分块长度与头部声明不一致，可能已损坏。未产生输出。")
                .reason("chunkLen 与 chunkSize/plainSize 不一致")
                .detail(detail == null ? "" : detail)
                .next("让发送方重新发送"));
    }
}
