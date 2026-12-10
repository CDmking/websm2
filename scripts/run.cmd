@echo off
setlocal EnableExtensions
chcp 65001 >nul
rem ==========================================================================
rem  开发运行：先构建，再把 data/ logs/ config/ 固定在工作区启动。
rem
rem  用法：
rem    scripts\run.cmd              先构建再启动
rem    scripts\run.cmd /skip-build 跳过构建直接启动
rem ==========================================================================
call "%~dp0env.cmd"

if not defined JAVA_HOME (
    echo [run] 错误：找不到 JDK。请安装 JDK 25 并设置 JAVA_HOME，或把 JDK 的 bin 目录加入 PATH。
    exit /b 1
)

set "SKIP_BUILD="
:parse_args
if "%~1"=="" goto :args_done
if /i "%~1"=="/skip-build" set "SKIP_BUILD=1"
if /i "%~1"=="/nobuild" set "SKIP_BUILD=1"
shift
goto :parse_args
:args_done

pushd "%ROOT%"

if not defined SKIP_BUILD (
    if not defined MVN_CMD (
        echo [run] 错误：找不到 Maven。请安装 Maven 3.10+ 并加入 PATH，或设置 MAVEN_HOME。
        popd
        exit /b 1
    )
    call "%MVN_CMD%" %REPO_ARGS% package -DskipTests
    if errorlevel 1 (
        popd
        exit /b 1
    )
)

rem 忽略 -sources.jar / -javadoc.jar 之类的附属产物
set "APP_JAR="
for %%F in ("target\websm2-*.jar") do (
    echo %%~nxF | findstr /i /e /c:"-sources.jar" /c:"-javadoc.jar" >nul
    if errorlevel 1 set "APP_JAR=%%~fF"
)
if not defined APP_JAR (
    echo [run] 错误：找不到 target\websm2-*.jar，请先执行 scripts\mvn.cmd package -DskipTests。
    popd
    exit /b 1
)

echo [run] 程序目录：%CD%
echo [run] 启动：%APP_JAR%
rem 临时目录固定到程序目录：%TEMP% 不可写时 Tomcat 启动会直接失败，
rem 且运行期改 java.io.tmpdir 无效（TempFileHelper 在 JVM 启动时就已缓存）。
"%JAVA_HOME%\bin\java.exe" -Dwebsm2.home=. -Djava.io.tmpdir="%ROOT%\data\tmp" -jar "%APP_JAR%"
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
