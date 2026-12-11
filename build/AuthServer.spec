# -*- mode: python ; coding: utf-8 -*-
import os

ROOT = os.path.dirname(SPECPATH)

a = Analysis(
    [os.path.join(ROOT, 'auth_server.py')],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'PyQt5', 'PyQt6', 'PySide2', 'PySide6', 'PyQt5.QtCore', 'PyQt6.QtCore',
        'tkinter', '_tkinter', 'Tkinter',
        'unittest', 'test', 'tests', 'doctest', 'idlelib', 'pydoc_data', 'pydoc',
        'IPython', 'jupyter', 'notebook',
        'numpy', 'pandas', 'matplotlib', 'scipy',
        'PIL', 'cv2',
        'tornado', 'gevent', 'zmq',
        'sphinx', 'docutils', 'pygments',
        'lxml', 'nacl',
        'watchdog',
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
    name='AuthServer',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    version=os.path.join(SPECPATH, 'version_server.txt'),
    icon=[os.path.join(SPECPATH, 'alistdisk.ico')],
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)