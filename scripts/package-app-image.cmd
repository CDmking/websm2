@echo off
setlocal EnableExtensions
chcp 65001 >nul
rem ==========================================================================
rem  打包为 Windows app-image（计划 14.3）。
rem
rem  说明：
rem   - 生成目录可直接压缩分发，不需要 WiX；必须解压/安装到可写目录再运行。
rem   - AppPaths 以 jpackage 的 jpackage.app-path 父目录作为程序目录，
rem     data/logs/config 落在其下。
rem   - app-image 没有控制台，日志必须写文件：<程序目录>/logs/websm2.log。
rem   - 运行时模块必须显式补齐（jlink 只带 --add-modules 及其依赖）。少一个模块的表现是
rem     “启动失败”弹窗 + 没有 logs\websm2.log，而不是缺模块本身，容易误判成目录不可写：
rem       java.desktop       -> java.beans（Spring Boot 属性绑定、logback 配置都要用；
rem                             缺它连日志文件 appender 建不起来，所以日志也不会出现）
rem       java.sql           -> java.sql.Date（Thymeleaf 3.1 的 ExpressionUtils 静态初始化会
rem                             加载 java.sql.*；缺它时首页渲染直接 NoClassDefFoundError，
rem                             表现是 HTTP 500 + 冒烟失败，而不是启动失败）
rem       java.security.jgss -> org.ietf.jgss（Tomcat 默认 Realm 引用）
rem       java.security.sasl -> 由 java.security.jgss 传递带入
rem       java.naming        -> Tomcat JNDI
rem       java.management    -> JMX / 管理端点
rem       java.instrument    -> 字节码增强
rem       jdk.unsupported    -> sun.misc.Unsafe（JNA / Kona）
rem       jdk.localedata     -> 非英语 Locale 数据
rem
rem   - --input 指向 .tmp\app-image-input（只含 fat jar），不能直接指向 target：
rem     否则 classes\、test-classes\、maven-status\ 等构建中间产物会一起进 app\。
rem   - 打包后做两次冒烟：runtime\release 的模块列表 + 真正启动 app-image
rem     （headless，探测 instance.json 里的端口与 HTTP 200）。
rem
rem   - 必须显式把 JVM 临时目录指到程序目录（-Djava.io.tmpdir=$APPDIR/../data/tmp）：
rem     Spring Boot 4.1 的 Tomcat 启动时会在 java.io.tmpdir 下建 tomcat.* 与
rem     tomcat-docbase.*，只设 server.tomcat.basedir 不够；而运行期
rem     System.setProperty 也无效（TempFileHelper 在 JVM 启动时已缓存该属性）。
rem     $APPDIR 由 jpackage 启动器展开；data\tmp 由 AppBootstrap 在启动早期创建。
rem
rem  用法：scripts\package-app-image.cmd
rem  可选环境变量：WSM2_APP_VERSION（默认 0.0.1）
rem ==========================================================================
call "%~dp0env.cmd"

if not defined WSM2_APP_VERSION set "WSM2_APP_VERSION=0.0.1"

if not defined JAVA_HOME (
    echo [package] 错误：找不到 JDK。请安装 JDK 25 并设置 JAVA_HOME，或把 JDK 的 bin 目录加入 PATH。
    exit /b 1
)
set "JPACKAGE=%JAVA_HOME%\bin\jpackage.exe"
if not exist "%JPACKAGE%" set "JPACKAGE="
if not defined JPACKAGE for %%P in (jpackage.exe) do set "JPACKAGE=%%~$PATH:P"
if not defined JPACKAGE (
    echo [package] 错误：找不到 jpackage.exe，请使用 JDK 16 及以上版本。
    exit /b 1
)
if not defined MVN_CMD (
    echo [package] 错误：找不到 Maven。请安装 Maven 3.10+ 并加入 PATH，或设置 MAVEN_HOME。
    exit /b 1
)

pushd "%ROOT%"

call "%MVN_CMD%" %REPO_ARGS% package -DskipTests
if errorlevel 1 (
    popd
    exit /b 1
)

set "APP_JAR="
for %%F in ("target\websm2-*.jar") do (
    echo %%~nxF | findstr /i /e /c:"-sources.jar" /c:"-javadoc.jar" >nul
    if errorlevel 1 set "APP_JAR=%%~fF"
)
if not defined APP_JAR (
    echo [package] 错误：找不到 target\websm2-*.jar。
    popd
    exit /b 1
)
for %%F in ("%APP_JAR%") do set "APP_JAR_NAME=%%~nxF"

rem 只把可执行 fat jar 放进 --input（见文件头说明）
set "STAGE=%ROOT%\.tmp\app-image-input"
if exist "%STAGE%" rmdir /s /q "%STAGE%"
mkdir "%STAGE%" 2>nul
copy /y "%APP_JAR%" "%STAGE%" >nul
if errorlevel 1 (
    echo [package] 错误：无法把 %APP_JAR% 复制到 %STAGE%。
    popd
    exit /b 1
)

if exist "dist" rmdir /s /q "dist"
mkdir "dist" 2>nul

"%JPACKAGE%" --type app-image ^
    --name websm2 ^
    --app-version "%WSM2_APP_VERSION%" ^
    --input "%STAGE%" ^
    --main-jar "%APP_JAR_NAME%" ^
    --main-class org.springframework.boot.loader.launch.JarLauncher ^
    --java-options "-Dfile.encoding=UTF-8" ^
    --java-options "-Djava.io.tmpdir=$APPDIR/../data/tmp" ^
    --add-modules java.desktop,java.sql,java.security.jgss,java.naming,java.management,java.instrument,jdk.unsupported,jdk.localedata ^
    --dest "%ROOT%\dist"
if errorlevel 1 (
    popd
    exit /b 1
)

rem 冒烟检查：运行时必须带齐上面这些模块，否则打出来的包一启动就“启动失败”
for %%M in (java.desktop java.sql java.security.jgss java.naming java.management java.instrument jdk.unsupported jdk.localedata) do (
    findstr /C:"%%M" "%ROOT%\dist\websm2\runtime\release" >nul
    if errorlevel 1 (
        echo [package] 错误：运行时缺少模块 %%M，请检查 --add-modules。
        popd
        exit /b 1
    )
)

rem 冒烟检查 2：app\ 里不应出现构建中间目录（--input 指错目录时会混进来）
for %%D in (classes test-classes maven-status maven-archiver generated-sources generated-test-sources) do (
    if exist "%ROOT%\dist\websm2\app\%%D" (
        echo [package] 错误：app-image 里混入了构建中间目录 app\%%D，请检查 --input。
        popd
        exit /b 1
    )
)

rem 冒烟检查 3：真正启动 app-image。app-image 没有控制台，只读进程/日志无法判定，
rem 必须等到 instance.json 里的端口能返回 HTTP 200 才算「能启动」。
echo [package] 启动冒烟：dist\websm2\websm2.exe（headless）
call "%~dp0smoke-app-image.cmd" "%ROOT%\dist\websm2\websm2.exe"
if errorlevel 1 (
    echo [package] 错误：app-image 启动冒烟失败，日志副本：%ROOT%\.tmp\smoke\websm2-fail.log
    popd
    exit /b 1
)

echo 已生成：%ROOT%\dist\websm2
echo 提示：把 dist\websm2 解压到可写目录后运行 websm2.exe；启动失败时看 logs\websm2.log。
popd
exit /b 0
