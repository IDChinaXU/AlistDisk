# -*- mode: python ; coding: utf-8 -*-
import os

ROOT = os.path.dirname(SPECPATH)

a = Analysis(
    [os.path.join(ROOT, 'installer.py')],
    pathex=[],
    binaries=[],
    datas=[
        (os.path.join(ROOT, 'dist', 'AlistDisk.exe'), '.'),
        (os.path.join(ROOT, 'dist', 'rclone.exe'), '.'),
        (os.path.join(ROOT, 'dist', 'winfsp-2.0.23075.msi'), '.'),
        (os.path.join(ROOT, 'scripts', 'CleanAlistDisk_Pro.bat'), '.'),
    ],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'unittest', 'test', 'tests', 'doctest', 'idlelib', 'pydoc_data', 'pydoc',
        'IPython', 'jupyter', 'notebook',
        'numpy', 'pandas', 'matplotlib', 'scipy',
        'PIL', 'cv2',
        'tornado', 'gevent', 'zmq',
        'sphinx', 'docutils', 'pygments',
        'flask', 'werkzeug', 'jinja2', 'click', 'itsdangerous', 'markupsafe',
        'watchdog', 'cryptography', 'bcrypt', 'cffi',
        'requests', 'urllib3', 'charset_normalizer', 'certifi', 'idna',
    ],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='AlistDiskSetup',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=True,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    version=os.path.join(SPECPATH, 'version_setup.txt'),
    icon=[os.path.join(SPECPATH, 'alistdisk.ico')],
    manifest=os.path.join(SPECPATH, 'AlistDiskSetup.manifest'),
)