@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>&1 || (echo [ERR] Python not found in PATH. Install Python 3.14 x64 first. & exit /b 1)
python -m pip install -r requirements.txt || exit /b 1
if not exist dist mkdir dist
if not exist dist\rclone.exe (
  echo [1/4] downloading rclone.exe from Release v1.17.0 ...
  powershell -NoProfile -Command "Invoke-WebRequest -Uri 'https://github.com/IDChinaXU/AlistDisk/releases/download/v1.17.0/rclone.exe' -OutFile 'dist\rclone.exe' -UseBasicParsing" || exit /b 1
)
if not exist dist\winfsp-2.0.23075.msi (
  echo [2/4] downloading winfsp msi from Release v1.17.0 ...
  powershell -NoProfile -Command "Invoke-WebRequest -Uri 'https://github.com/IDChinaXU/AlistDisk/releases/download/v1.17.0/winfsp-2.0.23075.msi' -OutFile 'dist\winfsp-2.0.23075.msi' -UseBasicParsing" || exit /b 1
)
echo [3/4] building AlistDisk.exe + AuthServer.exe ...
python -m PyInstaller build\AlistDisk.spec --distpath dist --workpath build_work --noconfirm || exit /b 1
python -m PyInstaller build\AuthServer.spec --distpath dist --workpath build_work --noconfirm || exit /b 1
echo [4/4] building AlistDiskSetup.exe ...
python -m PyInstaller build\AlistDiskSetup.spec --distpath dist --workpath build_work --noconfirm || exit /b 1
echo.
echo BUILD OK: dist\AlistDisk.exe  dist\AuthServer.exe  dist\AlistDiskSetup.exe
endlocal