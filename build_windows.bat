@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo == Installing build dependencies ==
python -m pip install -r requirements-build.txt || goto :error
echo == Running tests ==
python -m unittest discover -s tests -v || goto :error
echo == Building Windows x64 exe ==
pyinstaller --noconfirm --clean Socks5Proxy.spec || goto :error
echo == Done: dist\Socks5Proxy-win64.exe ==
pause
exit /b 0
:error
echo Build failed.
pause
exit /b 1
