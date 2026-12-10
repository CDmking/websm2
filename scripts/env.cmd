@echo off
rem ==========================================================================
rem  websm2 公共环境探测（由 scripts\*.cmd 通过 call 加载，不单独运行）
rem
rem  可选环境变量覆盖（都不需要改脚本）：
rem    WSM2_JAVA_HOME  指定 JDK 目录（需含 bin\java.exe）
rem    MAVEN_HOME      指定 Maven 目录（需含 bin\mvn.cmd）
rem    WSM2_M2REPO     指定 Maven 本地仓库目录
rem ==========================================================================

rem 项目根目录 = scripts 的上一级
for %%I in ("%~dp0..") do set "ROOT=%%~fI"

rem ---------- 1. 定位 JDK ----------
set "WSM2_JAVA_EXE="
if defined WSM2_JAVA_HOME set "JAVA_HOME=%WSM2_JAVA_HOME%"
if defined JAVA_HOME if not exist "%JAVA_HOME%\bin\java.exe" set "JAVA_HOME="
if not defined JAVA_HOME for %%J in (java.exe) do set "WSM2_JAVA_EXE=%%~$PATH:J"
if not defined JAVA_HOME if defined WSM2_JAVA_EXE for %%I in ("%WSM2_JAVA_EXE%\..\..") do set "JAVA_HOME=%%~fI"
if defined JAVA_HOME set "PATH=%JAVA_HOME%\bin;%PATH%"

rem ---------- 2. 定位 Maven ----------
set "MVN_CMD="
if defined MAVEN_HOME if exist "%MAVEN_HOME%\bin\mvn.cmd" set "MVN_CMD=%MAVEN_HOME%\bin\mvn.cmd"
if not defined MVN_CMD for %%M in (mvn.cmd) do set "MVN_CMD=%%~$PATH:M"
if not defined MVN_CMD if exist "%ROOT%\mvnw.cmd" set "MVN_CMD=%ROOT%\mvnw.cmd"

rem ---------- 3. 本地仓库 ----------
rem 工作区内存在 .tmp\m2repo 时按离线仓库构建（依赖已预置）；否则使用 Maven 默认仓库。
set "REPO_ARGS=-B"
if defined WSM2_M2REPO set "REPO_ARGS=-o -B -Dmaven.repo.local=%WSM2_M2REPO% -Dmaven.legacyLocalRepo=true"
if not defined WSM2_M2REPO if exist "%ROOT%\.tmp\m2repo" set "REPO_ARGS=-o -B -Dmaven.repo.local=%ROOT%\.tmp\m2repo -Dmaven.legacyLocalRepo=true"
