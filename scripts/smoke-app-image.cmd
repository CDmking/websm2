@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

rem ==========================================================================
rem  app-image 启动冒烟测试（计划 14.3）。
rem
rem  真正启动 dist\websm2\websm2.exe（headless），等 data\instance.json 出现后
rem  用 curl 探测 http://127.0.0.1:<port>/，最后结束进程并清掉运行期生成的
rem  config\ / data\ / logs\，让 app-image 保持可直接分发。
rem
rem  为什么必须真跑一次：app-image 没有控制台，只检查 runtime\release 的模块
rem  列表发现不了「一启动就弹窗失败」的问题（例如临时目录不可写）。
rem
rem  为什么不把 --websm2.home 指到别处：启动参数里的
rem  -Djava.io.tmpdir=$APPDIR/../data/tmp 是相对 app-image 的，改 home 会让
rem  临时目录和 home 对不上；这里直接对打出来的 image 做冒烟。
rem
rem  依赖：curl.exe（Windows 10 1803+ 自带）、powershell.exe（失败时截取日志用，
rem  Windows 10/11 自带）。端口与 pid 从 data\instance.json 读，tasklist 只用于
rem  「已有实例」守卫，取不到时自动跳过。
rem
rem  退出码：0 通过；1 冒烟失败；2 找不到启动器；3 环境不满足（缺 curl / 已有实例）。
rem
rem  用法：scripts\smoke-app-image.cmd ["<启动器 exe 路径>"] [超时秒数]
rem    默认：<仓库>\dist\websm2\websm2.exe，90 秒
rem ==========================================================================

for %%I in ("%~dp0..") do set "ROOT=%%~fI"

set "EXE=%~1"
if not defined EXE set "EXE=%ROOT%\dist\websm2\websm2.exe"
for %%I in ("%EXE%") do (
    set "EXE=%%~fI"
    set "IMAGE_DIR=%%~dpI"
    set "EXE_NAME=%%~nxI"
)
if "%IMAGE_DIR:~-1%"=="\" set "IMAGE_DIR=%IMAGE_DIR:~0,-1%"

set "TIMEOUT_SECONDS=%~2"
if not defined TIMEOUT_SECONDS set "TIMEOUT_SECONDS=90"

if not exist "%EXE%" (
    echo [smoke] 找不到启动器：%EXE%
    exit /b 2
)

where.exe curl.exe >nul 2>nul
if errorlevel 1 (
    echo [smoke] 错误：找不到 curl.exe（Windows 10 1803+ 自带），无法探测 HTTP。
    exit /b 3
)

rem 已有实例在跑会让端口/文件锁互相干扰，而且冒烟会杀掉它，先拒绝
tasklist /FI "IMAGENAME eq %EXE_NAME%" /FO CSV /NH 2>nul | findstr /i /c:"%EXE_NAME%" >nul
if not errorlevel 1 (
    echo [smoke] 错误：已有 %EXE_NAME% 在运行，请先退出再冒烟。
    exit /b 3
)

set "WORK=%ROOT%\.tmp\smoke"
if not exist "%WORK%" mkdir "%WORK%" 2>nul
set "INSTANCE=%IMAGE_DIR%\data\instance.json"
set "LOG=%IMAGE_DIR%\logs\websm2.log"

rem 从干净状态开始：残留的 instance.json / 锁文件会让「启动失败」看起来像成功
for %%D in (config data logs) do (
    if exist "%IMAGE_DIR%\%%D" call :rmtree "%IMAGE_DIR%\%%D"
)

set "PID="
set "PORT="
set /a WAITED=0

rem 只带 headless：启动参数里的 -Djava.io.tmpdir 已经指向 image 自己的 data\tmp
start "" "%EXE%" --websm2.headless=true
echo [smoke] 已启动：%EXE_NAME%（headless）

:wait
call :read_state
if defined PORT goto :ready
if !WAITED! GEQ %TIMEOUT_SECONDS% (
    echo [smoke] %TIMEOUT_SECONDS% 秒内没等到可用端口（instance.json 缺失或端口无效）
    goto :fail
)
ping -n 2 127.0.0.1 >nul 2>nul
set /a WAITED+=1
goto :wait

:ready
set "URL=http://127.0.0.1:%PORT%/"
echo [smoke] 探测：%URL%
set "CODE="
curl.exe -s -o "%WORK%\body.html" -w "%%{http_code}" "%URL%" > "%WORK%\code.txt"
set /p CODE=<"%WORK%\code.txt"
set "SIZE=0"
if exist "%WORK%\body.html" for %%A in ("%WORK%\body.html") do set "SIZE=%%~zA"
set "TMP_DIRS=0"
for /f %%N in ('dir /b /ad "%IMAGE_DIR%\data\tmp" 2^>nul ^| find /c /v ""') do set "TMP_DIRS=%%N"
echo [smoke] HTTP %CODE%，正文 %SIZE% 字节
echo [smoke] 临时目录 data\tmp：%TMP_DIRS% 项（JVM 临时目录落在这里）

if not "%CODE%"=="200" goto :fail
if %SIZE% LEQ 0 goto :fail

call :stop
for %%D in (config data logs) do (
    if exist "%IMAGE_DIR%\%%D" call :rmtree "%IMAGE_DIR%\%%D"
)
rem 被结束的进程可能还占着 instance.json / 锁文件，rmtree 已带重试
if exist "%WORK%" rmdir /s /q "%WORK%" 2>nul
echo [smoke] 通过
exit /b 0

:fail
call :stop
echo [smoke] 失败。
rem 日志先复制到 WORK：失败后同样要清理 image（否则 app-image 不可直接分发，而且
rem 下一次脚本开头的 rmdir /s /q dist 会被这些运行期文件挡住）
set "FAILED_LOG="
if exist "%LOG%" (
    if not exist "%WORK%" mkdir "%WORK%" 2>nul
    copy /y "%LOG%" "%WORK%\websm2-fail.log" >nul 2>nul
    if exist "%WORK%\websm2-fail.log" set "FAILED_LOG=%WORK%\websm2-fail.log"
)
if defined FAILED_LOG (
    echo [smoke] 日志副本：%FAILED_LOG%
) else (
    echo [smoke] 日志：%LOG%
)
rem 非 200 时先把响应体首行打出来：GlobalExceptionHandler 的 JSON 里带 detail / requestId，
rem 是区分「模板渲染炸了」「端口指向了别的服务」的最快线索，不必去翻日志
if exist "%WORK%\body.html" (
    echo ----- 响应正文首行 -----
    call :body_head
    echo ------------------------
)
if exist "%LOG%" (
    echo ----- 日志：第一条 ERROR 起的 25 行 -----
    call :from_error
    echo ----- 日志末尾 20 行 -----
    call :tail_log
    echo --------------------
)
for %%D in (config data logs) do (
    if exist "%IMAGE_DIR%\%%D" call :rmtree "%IMAGE_DIR%\%%D"
)
exit /b 1

rem ==========================================================================
rem  子过程
rem ==========================================================================

:read_state
rem 从 data\instance.json 取 !PORT! 与 !PID!：
rem   {"port":10030,"startedAt":"2026-..","pid":4321}
rem 文件可能正在写入 / 被占用，取不到就保持为空，由外层重试
set "PORT="
set "PID="
set "CAND="
set "CAND_PID="
set "JSON="
if not exist "%INSTANCE%" exit /b 0
for /f "usebackq delims=" %%L in ("%INSTANCE%") do if not defined JSON set "JSON=%%L"
if not defined JSON exit /b 0
set "T=!JSON:*"port":=!"
for /f "delims=," %%P in ("!T!") do set "CAND=%%P"
echo(!CAND!| findstr /r /c:"^[0-9][0-9]*$" >nul || exit /b 0
set "T=!JSON:*"pid":=!"
for /f "delims=}" %%P in ("!T!") do set "CAND_PID=%%P"
echo(!CAND_PID!| findstr /r /c:"^[0-9][0-9]*$" >nul || exit /b 0
set "PORT=!CAND!"
set "PID=!CAND_PID!"
exit /b 0

:stop
rem 结束启动器进程（/T 连带子进程），最多等 10 秒
if not defined PID exit /b 0
taskkill /PID !PID! /T /F >nul 2>nul
for /l %%A in (1,1,10) do (
    tasklist /FI "PID eq !PID!" 2>nul | findstr /r /c:"!PID!" >nul
    if errorlevel 1 exit /b 0
    ping -n 2 127.0.0.1 >nul 2>nul
)
echo [smoke] 警告：进程 !PID! 仍未退出
exit /b 0

:tail_log
rem 打印日志最后 20 行（more +N，行数不够时从头打）
set "TOTAL="
for /f %%N in ('type "%LOG%" 2^>nul ^| find /c /v ""') do set "TOTAL=%%N"
if not defined TOTAL set "TOTAL=0"
set /a SKIP=TOTAL-20
if !SKIP! LSS 0 set "SKIP=0"
more +!SKIP! "%LOG%"
exit /b 0

:from_error
rem 从日志第一条 ERROR 行开始打印 25 行：root cause 通常在头部堆栈里，
rem 只打末尾 20 行时看到的往往是第二个异常（错误页自身写失败的堆栈）
rem 用 PowerShell 截取而不是 for /f：cmd 在 EnableDelayedExpansion 下会吃掉日志里的
rem “!”，而堆栈里的 jar!/ 路径正好带这个字符；powershell.exe 是 Windows 10/11 自带。
set "FIRST="
for /f "usebackq tokens=1 delims=:" %%A in (`findstr /n /c:" ERROR " "%LOG%" 2^>nul`) do (
    if not defined FIRST set "FIRST=%%A"
)
if not defined FIRST (
    echo （日志里没有 ERROR 行）
    exit /b 0
)
set /a SKIP=!FIRST!-1
powershell -NoProfile -Command "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-Content -LiteralPath '%LOG%' | Select-Object -Skip %SKIP% -First 25"
exit /b 0

:body_head
rem 只打第一行：错误 JSON 是单行，够看出 code / detail；HTML 正文则只给首行
set "HEAD="
for /f "usebackq delims=" %%L in ("%WORK%\body.html") do if not defined HEAD set "HEAD=%%L"
if defined HEAD echo(!HEAD!
exit /b 0

:rmtree
rem 带重试地删目录：刚被结束的进程可能还持有句柄
if not exist "%~1" exit /b 0
for /l %%A in (1,1,5) do (
    rmdir /s /q "%~1" 2>nul
    if not exist "%~1" exit /b 0
    ping -n 2 127.0.0.1 >nul 2>nul
)
echo [smoke] 清理失败（仍被占用）：%~1
exit /b 1
