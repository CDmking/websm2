<p align="center">
  <img src="src/main/resources/static/img/websm2-icon.svg" alt="websm2" width="96" height="96">
</p>

# websm2

Windows 上纯本地运行的国密（SM2 / SM3 / SM4）文件与文本加解密工具。浏览器只作界面，**文件内容不经过 HTTP 上传**，由服务端直接按本机路径流式读写。

## 功能

- **文件加解密**：SM2 信封 + SM4-GCM 流式加密 + SM3withSM2 签名，输出 `.smc` 容器；解密前先验签
- **文本加解密**：同一容器格式，Base64 输出，适合聊天窗口粘贴
- **密钥库**：WSK1 单文件密钥库，主口令解锁，私钥只以 SM4-GCM 密文落盘
- **密钥交换**：`.pub`（SPKI）/ `.smpair`（PKCS#8 + SPKI）/ PKCS#8 导入导出
- **原生体验**：Windows Explorer 文件对话框（JNA）、单实例、端口占用自动切换

不做：纯口令加密、公网 / 多用户、证书链、批量处理、浏览器持久化。

## 环境要求

- Windows 10 / 11
- JDK 25
- Maven 3.10+（未安装时脚本自动回退到仓库自带的 `mvnw.cmd`）

## 快速开始

```bat
scripts\run.cmd
```

脚本会自动构建并启动，浏览器打开 `http://127.0.0.1:10030`（端口被占用时自动换端口）。

其他命令：

```bat
scripts\mvn.cmd test          rem 运行测试
scripts\mvn.cmd package       rem 仅构建
scripts\run.cmd /skip-build   rem 跳过构建直接启动
```

程序需放在**可写目录**运行，数据保存在程序目录下：

```text
config/application.yml   # 配置（首次运行自动生成）
data/keyring.wsk         # 密钥库
data/tmp/                # JVM 临时目录（Tomcat base/docbase），不使用 %TEMP%
logs/websm2.log          # 滚动日志
```

## 打包为 app-image

```bat
scripts\package-app-image.cmd
```

生成 `dist\websm2`（含 jlink 精简运行时，不需要目标机器装 JDK）。把整个目录解压到**可写目录**后双击 `websm2.exe`。

## 安全边界

- 仅监听 `127.0.0.1`，校验 `Host` / `Origin` / `Referer` / `Sec-Fetch-Site`，进程内 CSRF Token，所有响应 `no-store`
- 浏览器零持久化：无 Cookie、`localStorage`、IndexedDB、Service Worker
- 文件字节只在服务端与磁盘之间流动，HTTP 仅传 `dialogId` / `jobId` / `keyId` 等标识
- 解密先写 `.part` 临时文件，成功后原子移动；失败 / 取消 / 崩溃自动清理
- 主口令丢失无法找回；口令与 KEK 清零为 best-effort，不宣称可清除 JVM / GC 副本

## 技术栈

JDK 25 · Spring Boot 4.1 · Thymeleaf · 腾讯 Kona 1.0.25 · JNA 5.19 · Bootstrap 5.3（资源全部本地化，无 CDN / npm）

## 许可证

[MIT](LICENSE)
