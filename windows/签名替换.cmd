@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
if exist "%~dp0签名替换.exe" (
    "%~dp0签名替换.exe" %*
) else (
    set "PY=%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
    if exist "%PY%" (
        "%PY%" "%~dp0签名替换.py" %*
    ) else (
        python "%~dp0签名替换.py" %*
    )
)