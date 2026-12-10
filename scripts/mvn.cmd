@echo off
setlocal EnableExtensions
chcp 65001 >nul
rem ==========================================================================
rem  websm2 构建入口（可移植）：自动探测 JDK 与 Maven，无需修改本文件。
rem
rem  用法：
rem    scripts\mvn.cmd test
rem    scripts\mvn.cmd package -DskipTests
rem
rem  依赖环境变量（见 scripts\env.cmd）：JAVA_HOME、MAVEN_HOME、WSM2_M2REPO
rem ==========================================================================
call "%~dp0env.cmd"

if not defined JAVA_HOME (
    echo [mvn] 错误：找不到 JDK。请安装 JDK 25 并设置 JAVA_HOME，或把 JDK 的 bin 目录加入 PATH。
    exit /b 1
)
if not defined MVN_CMD (
    echo [mvn] 错误：找不到 Maven。请安装 Maven 3.10+ 并加入 PATH，或设置 MAVEN_HOME。
    exit /b 1
)

pushd "%ROOT%"
call "%MVN_CMD%" %REPO_ARGS% %*
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
