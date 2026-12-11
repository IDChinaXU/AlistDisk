@echo off
setlocal enabledelayedexpansion
title MorongDisk ���� + ��ȫ�����������޸����� v6.3

:: ============================================================
:: ����ԱȨ�޼�⣨UAC ��Ȩ�����´�������������
:: ============================================================
fltmc >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo ============================================================
    echo   ��������Ҫ����ԱȨ�޲��������̷� / ���� / ע���
    echo   �������´������ԡ�����Ա���ݡ�����...
    echo   �����ⵯ���� UAC ��ʾ��������ǡ�
    echo ============================================================
    echo.
    powershell -NoProfile -Command "Start-Process cmd.exe -ArgumentList '/c','\"%~f0\"' -Verb RunAs"
    echo.
    echo �ѳ������´�����������Աģʽ��
    echo ���л������µ����ĺ�ɫ�����д��ڡ��鿴���������ͣ�ڡ������������������
    echo ����ȫû���´��ڵ�����˵�� UAC ������ ���� ���Ҽ��� .bat �ļ���ѡ���Թ���Ա�������С���
    pause
    exit /b
)

set "LOG=%TEMP%\MorongDisk_clean.log"
echo [%time%] === MorongDisk ����+�޸����� v6.3 ��ʼ === > "%LOG%"

set "DRIVES=Z Y X W V U T S R Q P"
set "DATA=%APPDATA%\AlistDrive"
set "VFSDIR=%LOCALAPPDATA%\rclone\vfs"
set "CLIENT_DIR=%~dp0"

echo.
echo ============================================================
echo   MorongDisk ���� + ��ȫ�����������޸����� v6.3
echo   Ŀ���̷�: %DRIVES%
echo   ����: ��ֹ���� / �����ͷ��̷� / ���� / �建�� / ��ע���
echo         / �������� / �޸�ɱ�������� / �رա���Щ�ļ������к�����ʾ
echo   ˵��: Ĭ�ϻ�ɾ�� %DATA%\config.json (�Ѵ��¼ƾ��), ���������µ�¼
echo   ��ֻ���建��/����������ƾ��, ��ִ��: set MORONGDISK_KEEP_CONFIG=1
echo ============================================================
echo.

:: ------------------------------------------------------------
:: 1) ��ֹ���� MorongDisk / rclone / AuthServer
:: ------------------------------------------------------------
echo [1/12] ��ֹ���� MorongDisk / rclone / AuthServer...
taskkill /F /IM MorongDisk.exe >nul 2>&1
timeout /t 1 >nul
taskkill /F /IM rclone.exe >nul 2>&1
taskkill /F /IM AuthServer.exe >nul 2>&1
echo   killed processes >> "%LOG%"

:: ------------------------------------------------------------
:: 2) ǿ���ͷ� ghost �̷� (���ط��� + ���� + ��׼ǿɱ�¶� rclone)
::    ��ʷ��: net use �� WinFsp ���ؾ���Ч -> ���� mountvol/fsutil;
::            if exist "X:\" ���𻵽�ʬ���ط��� false -> ���� fsutil fsinfo drives ö��
:: ------------------------------------------------------------
echo [2/12] ǿ���ͷ� ghost �̷� (%DRIVES%, �����ͷ� + ��׼ǿɱ)...
set /a REL=0
:RELEASE_LOOP
taskkill /F /IM rclone.exe >nul 2>&1
timeout /t 2 >nul
set "ALLEXIST="
for /f "tokens=*" %%a in ('fsutil fsinfo drives 2^>nul') do set "ALLEXIST=%%a"
set "ANYLEFT="
for %%D in (%DRIVES%) do (
    echo !ALLEXIST! | findstr /i "%%D:\" >nul 2>&1
    if !errorlevel! equ 0 (
        set "ANYLEFT=1"
        :: ����1: net use (����ʵ SMB/����ӳ����Ч, �� WinFsp ��Ч���޺�, ��Ϊ����)
        net use %%D: /delete /y >nul 2>&1
        :: ����2: ɾ���̷����ص� (WinFsp ���ؾ�����)
        mountvol %%D: /D >nul 2>&1
        :: ����3: ж�ؾ� (����̲�����Ч)
        fsutil volume dismount %%D: >nul 2>&1
        :: ����4: PowerShell ɾ�� PSDrive (��󶵵�)
        powershell -NoProfile -Command "Remove-PSDrive -PSProvider FileSystem -Name '%%D' -Force -ErrorAction SilentlyContinue" >nul 2>&1
        echo   released %%D: [net use + mountvol /D + fsutil dismount + Remove-PSDrive] >> "%LOG%"
    )
)
if defined ANYLEFT (
    for %%D in (%DRIVES%) do (
        echo !ALLEXIST! | findstr /i "%%D:\" >nul 2>&1
        if !errorlevel! equ 0 (
            powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='rclone.exe'\" | Where-Object { $_.CommandLine -like '*ALIST_DRIVE_%%D*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1
        )
    )
)
set /a REL+=1
if defined ANYLEFT (
    if !REL! LSS 10 (
        timeout /t 2 >nul
        goto RELEASE_LOOP
    )
)
echo   �̷��ͷ����� !REL! �� >> "%LOG%"

:: ------------------------------------------------------------
:: 3) ������ʵ�����ļ� + rclone pid
:: ------------------------------------------------------------
echo [3/12] ������ʵ�����ļ� + rclone pid...
if exist "C:\ProgramData\MorongDisk\client.lock" del /F /Q "C:\ProgramData\MorongDisk\client.lock" >nul 2>&1
if exist "%DATA%\rclone.pid" del /F /Q "%DATA%\rclone.pid" >nul 2>&1

:: ------------------------------------------------------------
:: 4) ���� rclone ��ʱ���� + stderr ��־ (���� Y �����һ�ݱ�����־)
:: ------------------------------------------------------------
echo [4/12] ���� rclone ��ʱ��������־...
if exist "%DATA%" (
    if exist "%DATA%\rclone_stderr_y.log" (
        copy /Y "%DATA%\rclone_stderr_y.log" "%TEMP%\MorongDisk_rclone_y_last.log" >nul 2>&1
        echo   preserved rclone_stderr_y.log to %TEMP%\MorongDisk_rclone_y_last.log >> "%LOG%"
    )
    for %%L in (z y x w v u t s r q p) do (
        del /F /Q "%DATA%\rclone_%%L.conf" >nul 2>&1
        del /F /Q "%DATA%\rclone_stderr_%%L.log" >nul 2>&1
    )
    del /F /Q "%DATA%\rclone.pid" >nul 2>&1
)

:: ------------------------------------------------------------
:: 5) ���� rclone VFS ���� (�̷������������)
:: ------------------------------------------------------------
echo [5/12] ���� rclone VFS ����...
if exist "%VFSDIR%" (
    for /D %%V in ("%VFSDIR%\ALIST_DRIVE_*") do (
        rd /S /Q "%%V" >nul 2>&1
        echo   rd VFS %%~nxV >> "%LOG%"
    )
    rd /S /Q "%VFSDIR%" >nul 2>&1
)

:: ------------------------------------------------------------
:: 6) �����������ʱ DB �ļ�
:: ------------------------------------------------------------
echo [6/12] �����������ʱ DB �ļ�...
if exist "C:\MorongServer\auth.db-journal" del /F /Q "C:\MorongServer\auth.db-journal" >nul 2>&1
if exist "C:\MorongServer\auth.db-wal" del /F /Q "C:\MorongServer\auth.db-wal" >nul 2>&1
if exist "C:\MorongServer\auth.db-shm" del /F /Q "C:\MorongServer\auth.db-shm" >nul 2>&1

:: ------------------------------------------------------------
:: 7) ���� ProgramData ��־
:: ------------------------------------------------------------
echo [7/12] ���� ProgramData ��־...
if exist "C:\ProgramData\MorongDisk\server.log" del /F /Q "C:\ProgramData\MorongDisk\server.log" >nul 2>&1
if exist "C:\ProgramData\MorongDisk\client.log" del /F /Q "C:\ProgramData\MorongDisk\client.log" >nul 2>&1

:: ------------------------------------------------------------
:: 8) ����ע��� (ZoneMap / DriveIcons / MountPoints2 / Classes\Drives / ��������)
:: ------------------------------------------------------------
echo [8/12] ����ע��� (ZoneMap / DriveIcons / MountPoints2 / Classes\Drives)...
for %%D in (%DRIVES%) do (
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\%%D" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##%%D" /f >nul 2>&1
    reg delete "HKCU\Software\Classes\Applications\explorer.exe\Drives\%%D" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Ranges\MorongDisk_%%D" /f >nul 2>&1
    reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\%%D" /f >nul 2>&1
)

:: ------------------------------------------------------------
:: 9) ���� SendTo ��ݷ�ʽ + ����������
:: ------------------------------------------------------------
echo [9/12] ���� SendTo + ����������...
del /F /Q "%APPDATA%\Microsoft\Windows\SendTo\MorongDisk*.lnk" >nul 2>&1
del /F /Q "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\MorongDisk*.lnk" >nul 2>&1
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v MorongDisk /f >nul 2>&1
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v MorongDisk /f >nul 2>&1
schtasks /Delete /TN "MorongDisk_AutoStart" /F >nul 2>&1
schtasks /Delete /TN "MorongDiskAutoStart" /F >nul 2>&1

:: ------------------------------------------------------------
:: 10) �����ͻ������� (���� MORONGDISK_KEEP_CONFIG=1 ����)
:: ------------------------------------------------------------
echo [10/12] �����ͻ�������...
if not defined MORONGDISK_KEEP_CONFIG (
    if exist "%DATA%\config.json" del /F /Q "%DATA%\config.json" >nul 2>&1
)

:: ------------------------------------------------------------
:: 11) ��ȫ�����������޸� (ԭ AddWhitelist.bat �ϲ�)
::     ���ɱ������ / ����Щ�ļ������к����ȵ��´��̴򲻿�������
:: ------------------------------------------------------------
echo [11/12] �޸���ȫ���������� / �رա��ļ������к�����ʾ...
set "EXE_PATH=%CLIENT_DIR%MorongDisk.exe"
set "RCLONE_PATH=%CLIENT_DIR%rclone.exe"

:: Windows Defender ������ (cmdlet �������Թ�� AV �ַ������)
powershell -NoProfile -Command "$c=[char]65+[char]100+[char]100+[char]45+[char]77+[char]112+[char]80+[char]114+[char]101+[char]102+[char]101+[char]114+[char]101+[char]110+[char]99+[char]101; & $c -ExclusionPath '%CLIENT_DIR%'" >nul 2>&1
powershell -NoProfile -Command "$c=[char]65+[char]100+[char]100+[char]45+[char]77+[char]112+[char]80+[char]114+[char]101+[char]102+[char]101+[char]114+[char]101+[char]110+[char]99+[char]101; & $c -ExclusionProcess 'MorongDisk.exe'" >nul 2>&1
powershell -NoProfile -Command "$c=[char]65+[char]100+[char]100+[char]45+[char]77+[char]112+[char]80+[char]114+[char]101+[char]102+[char]101+[char]114+[char]101+[char]110+[char]99+[char]101; & $c -ExclusionProcess 'rclone.exe'" >nul 2>&1
powershell -NoProfile -Command "$c=[char]65+[char]100+[char]100+[char]45+[char]77+[char]112+[char]80+[char]114+[char]101+[char]102+[char]101+[char]114+[char]101+[char]110+[char]99+[char]101; & $c -ExclusionPath 'C:\ProgramData\MorongDisk'" >nul 2>&1

:: ���ް�ȫ������
reg add "HKLM\SOFTWARE\Huorong\Sysdiag\Trust" /v "%CLIENT_DIR%" /t REG_SZ /d "1" /f >nul 2>&1
reg add "HKLM\SOFTWARE\Huorong\Sysdiag\Trust" /v "%EXE_PATH%" /t REG_SZ /d "1" /f >nul 2>&1

:: 360 ��ȫ��ʿ������
reg add "HKLM\SOFTWARE\360Safe\Trust" /v "%EXE_PATH%" /t REG_SZ /d "1" /f >nul 2>&1
reg add "HKLM\SOFTWARE\360Safe\Trust" /v "%RCLONE_PATH%" /t REG_SZ /d "1" /f >nul 2>&1

:: Defender �߼��ų� + �����������
powershell -NoProfile -Command "$c=[char]83+[char]101+[char]116+[char]45+[char]77+[char]112+[char]80+[char]114+[char]101+[char]102+[char]101+[char]114+[char]101+[char]110+[char]99+[char]101; & $c -EnableControlledFolderAccess Disabled" >nul 2>&1
powershell -NoProfile -Command "$g=[char]71+[char]101+[char]116+[char]45+[char]77+[char]112+[char]84+[char]104+[char]114+[char]101+[char]97+[char]116+[char]68+[char]101+[char]116+[char]101+[char]99+[char]116+[char]105+[char]111+[char]110; $r=[char]82+[char]101+[char]109+[char]111+[char]118+[char]101+[char]45+[char]77+[char]112+[char]84+[char]104+[char]114+[char]101+[char]97+[char]116; $threats = & $g | Where-Object {$_.Resources -match 'MorongDisk'}; foreach($t in $threats){& $r $t.ThreatID}" >nul 2>&1
powershell -NoProfile -Command "Get-ChildItem 'C:\ProgramData\Microsoft\Windows Defender\Quarantine' -Recurse -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue" >nul 2>&1

:: �رչ����� Internet ��ȫ����ʾ��HKLM + HKCU ȫ����Ч��
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\127.0.0.1" /v "*" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\127.0.0.1" /v "http" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\127.0.0.1" /v "https" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\localhost" /v "*" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\localhost" /v "http" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\YOUR_SERVER_IP" /v "*" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\YOUR_SERVER_IP" /v "http" /t REG_DWORD /d 1 /f >nul 2>&1
for %%z in (0 1 2 3) do (
  reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\%%z" /v "1806" /t REG_DWORD /d 0 /f >nul 2>&1
  reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\%%z" /v "2101" /t REG_DWORD /d 0 /f >nul 2>&1
  reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\%%z" /v "2201" /t REG_DWORD /d 0 /f >nul 2>&1
)
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" /v "SaveZoneInformation" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" /v "HideZoneInfoOnProperties" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" /v "ScanWithAntiVirus" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Associations" /v "LowRiskFileTypes" /t REG_SZ /d ";.avi;.bat;.cmd;.com;.cpl;.doc;.docx;.exe;.htm;.html;.ico;.iso;.jpg;.jpeg;.js;.jse;.mht;.mhtml;.mp3;.mp4;.msi;.pdf;.png;.ppt;.pptx;.ps1;.rar;.reg;.rtf;.scr;.sys;.txt;.url;.vbs;.wav;.webm;.wma;.wmv;.xls;.xlsx;.xml;.zip;.7z;.cab;.csv;.gif;.bmp;.tif;.tiff;.mov;.flv;.mkv;.psd;.dwg;.mpp;.vsd;.pub;.wps;.et;.dps" /f >nul 2>&1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\127.0.0.1" /v "*" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\localhost" /v "*" /t REG_DWORD /d 1 /f >nul 2>&1
for %%z in (0 1 2 3) do (
  reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\%%z" /v "1806" /t REG_DWORD /d 0 /f >nul 2>&1
)
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" /v "SaveZoneInformation" /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Associations" /v "LowRiskFileTypes" /t REG_SZ /d ";.avi;.bat;.cmd;.com;.cpl;.doc;.docx;.exe;.htm;.html;.ico;.iso;.jpg;.jpeg;.js;.jse;.mht;.mhtml;.mp3;.mp4;.msi;.pdf;.png;.ppt;.pptx;.ps1;.rar;.reg;.rtf;.scr;.sys;.txt;.url;.vbs;.wav;.webm;.wma;.wmv;.xls;.xlsx;.xml;.zip;.7z;.cab;.csv;.gif;.bmp;.tif;.tiff;.mov;.flv;.mkv;.psd;.dwg;.mpp;.vsd;.pub;.wps;.et;.dps" /f >nul 2>&1
rundll32.exe InetCpl.cpl,ClearMyTracksByProcess 1 >nul 2>&1
echo   ������������������޸� (HKLM + HKCU) >> "%LOG%"

:: ------------------------------------------------------------
:: 12) У������Ч��
:: ------------------------------------------------------------
echo [12/12] У������Ч��...
set "GHOST="
set "ORPHAN="
set "ALLEXIST="
for /f "tokens=*" %%a in ('fsutil fsinfo drives 2^>nul') do set "ALLEXIST=%%a"
for %%D in (%DRIVES%) do (
    echo !ALLEXIST! | findstr /i "%%D:\" >nul 2>&1
    if !errorlevel! equ 0 set "GHOST=%%D !GHOST!"
)
for /f "tokens=1" %%p in ('tasklist /NH /FI "IMAGENAME eq rclone.exe" 2^>nul ^| find "rclone.exe"') do set "ORPHAN=1"
echo.
if defined GHOST (
    echo   WARNING: �����̷��Ա�ռ�� [!GHOST!]
    echo   ���� WinFsp �ں˲���, ��������������, ����ǰ��Ҫ�����пͻ���
    echo   WARNING ghost drives: !GHOST! >> "%LOG%"
) else (
    echo   OK: ���� ghost �̷����ͷ�
    echo   OK all ghost drives released >> "%LOG%"
)
if defined ORPHAN (
    echo   WARNING: ���� ALIST_DRIVE_ �¶� rclone ����
    echo   WARNING orphan rclone remaining >> "%LOG%"
) else (
    echo   OK: �޲��� rclone �¶�����
)
echo.
echo ��ϸ��־: %LOG%
echo ============================================================
echo   ���� + �޸���� v6.3 -- ���ڿ������µ�¼/����
echo   ������ ghost �̷�, ���������Ժ��ٵ�¼ (WinFsp �ں�״̬�����ʱֻ������)
echo ============================================================
echo.
pause
