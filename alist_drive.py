#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AlistDisk Client v1.17.0
远程磁盘挂载客户端 (原生托盘图标 + 自动重连 + 卸载保护 + 心跳上报 + 自动更新)
"""

CLIENT_VERSION = "1.17.0"

import os
import re
import sys
import json
import time
import base64
import ctypes
import ctypes.wintypes as wt
import struct
import shutil
import subprocess
import threading
import queue
import hashlib
import logging
import tempfile
import tkinter as tk
from tkinter import simpledialog, messagebox
import winreg

import requests

HAS_CRYPTOGRAPHY = False
try:
    from cryptography.hazmat.primitives.asymmetric import padding as _crypto_padding
    from cryptography.hazmat.primitives import hashes as _crypto_hashes, serialization as _crypto_serial
    HAS_CRYPTOGRAPHY = True
except ImportError:
    pass

# 可选依赖：文件监控
HAS_WATCHDOG = False
PollingObserver = None
FileSystemEventHandler = object
try:
    from watchdog.observers.polling import PollingObserver as _PollingObserver
    from watchdog.events import FileSystemEventHandler as _FileSystemEventHandler
    HAS_WATCHDOG = True
    PollingObserver = _PollingObserver
    FileSystemEventHandler = _FileSystemEventHandler
except ImportError:
    pass

# ============================================================
# Paths & Config
# ============================================================

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
    IS_FROZEN = True
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    IS_FROZEN = False

DATA_DIR = os.path.join(os.environ.get("APPDATA", ""), "AlistDisk")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
RCLONE_EXE = os.path.join(BASE_DIR, "rclone.exe")
WINFSP_MSI = os.path.join(BASE_DIR, "winfsp-2.0.23075.msi")
PID_FILE = os.path.join(DATA_DIR, "rclone.pid")

DEFAULT_CONFIG = {
    "server": "http://YOUR_SERVER_IP:9800",
    "username": "",
    "password": "",
    "remember_password": False,
    "auto_login": False,
    "drive": "Z:",
    "label": "远程磁盘",
    "drives": [],
}

# 全局状态
_rclone_procs = {}  # drive_letter -> subprocess
_rclone_lock = threading.Lock()  # 保护 _rclone_procs 的线程安全
_obscured_pwd_cache = {}  # 缓存 rclone obscure 结果
_app_state = {"tray": None, "monitor": None, "root": None, "on_login_success": None}
_auto_retry_count = 0
_main_thread_queue = queue.Queue()

def _pwd_cache_key(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()[:32]
_obscured_pwd_cache_lock = threading.Lock()


def _ensure_auto_reconnect_tray():

    if _app_state.get("tray") is not None:
        return
    root = _app_state.get("root")
    if not root:
        return

    def on_exit_reconnect():
        global _file_log_observer, _all_file_log_observers, _file_log_uploader_stop
        if _file_log_uploader_stop:
            _file_log_uploader_stop.set()
        for obs in _all_file_log_observers:
            stop_file_log_monitor(obs)
        _all_file_log_observers.clear()
        _file_log_observer = None
        if _app_state.get("monitor"):
            _app_state["monitor"].stop()
            _app_state["monitor"] = None
        if _app_state.get("tray"):
            _app_state["tray"].stop()
            _app_state["tray"] = None
        try:
            root.destroy()
        except Exception:
            pass

    tray = NativeTrayIcon(
        "AlistDisk远程磁盘 - 重连中...",
        on_unmount=lambda: None,
        on_exit=on_exit_reconnect,
        on_open=lambda: None,
        root_ref=root)
    tray.start()
    _app_state["tray"] = tray


def _schedule_auto_background_retry():
    global _auto_retry_count

    root = _app_state.get("root")
    if not root:
        return
    _auto_retry_count += 1
    n = _auto_retry_count
    if n > 20:
        _auto_retry_count = 0
        n = 1
    delay = min(10 + 5 * n, 120)
    tray = _app_state.get("tray")
    if tray:
        tray.update_tooltip(f"AlistDisk远程磁盘 - {delay}s后第{n}次重连")
    print(f"[AutoRetry] 第{n}次后台重连 ({delay}s后)")


    def _do():
        cfg = load_config()
        server = cfg.get("server", "")
        username = cfg.get("username", "")
        password = cfg.get("password", "")
        if not server or not username or not password:
            _main_thread_queue.put(("schedule_retry", delay))
            return
        for _ in range(12):
            if is_network_available(server):
                break
            time.sleep(5)
        else:
            print(f"[AutoRetry] 第{n}次重连失败: 网络不可达")
            _main_thread_queue.put(("schedule_retry", delay))
            return
        try:
            enc_pwd, encrypted = _rsa_encrypt_password(server, password)
            r = requests.post(
                f"{server}/api/auth/login",
                json={"username": username, "password": enc_pwd, "encrypted": encrypted},
                timeout=10)
            if r.status_code != 200:
                raise Exception("认证失败")
            data = r.json()
            if not data.get("success"):
                raise Exception(data.get("error", "认证失败"))
            print(f"[AutoRetry] 第{n}次重连成功!")
            _auto_retry_count = 0
            on_success = _app_state.get("on_login_success")
            if on_success:
                _main_thread_queue.put(("auto_retry_success", data, password))
        except Exception as e:
            print(f"[AutoRetry] 第{n}次重连失败: {e}")
            if tray:
                try:
                    tray.update_tooltip(f"AlistDisk远程磁盘 - 重连失败，{delay}s后重试")
                except Exception:
                    pass
            _main_thread_queue.put(("schedule_retry", delay))

    threading.Thread(target=_do, daemon=True).start()


def load_config():
    config = DEFAULT_CONFIG.copy()
    if not os.path.exists(CONFIG_PATH):
        return config
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            raw_text = f.read().strip()
        if not raw_text:
            return config
        # 尝试 DPAPI 解密（新格式）
        try:
            decrypted = _dpapi_decrypt(raw_text)
            if decrypted:
                data = json.loads(decrypted)
                config.update(data)
                # 内层密码仍是 DPAPI 加密的，解密
                if config.get("password"):
                    p = config["password"]
                    for _ in range(3):
                        if p.startswith(("aes:", "dpapi:", "b64:")):
                            p = _decrypt_password(p)
                        else:
                            break
                    config["password"] = p
                # 迁移：保存为新的全量加密格式
                save_config(config)
                return config
        except (json.JSONDecodeError, Exception):
            pass
        # 回退：尝试明文 JSON（旧格式，向后兼容）
        try:
            data = json.loads(raw_text)
            config.update(data)
            if config.get("password"):
                p = config["password"]
                for _ in range(3):
                    if p.startswith(("aes:", "dpapi:", "b64:")):
                        p = _decrypt_password(p)
                    else:
                        break
                config["password"] = p
            # 迁移：保存为新的全量加密格式
            save_config(config)
            return config
        except (json.JSONDecodeError, Exception):
            pass
        # DPAPI 解密失败且非明文 JSON → 配置文件损坏，备份后返回默认
        try:
            backup_path = CONFIG_PATH + ".bak"
            shutil.copy2(CONFIG_PATH, backup_path)
            print(f"[Config] 配置文件损坏，已备份到 {backup_path}")
        except Exception:
            pass
    except Exception:
        pass
    return config


def save_config(config):
    os.makedirs(DATA_DIR, exist_ok=True)
    save_data = config.copy()
    # 内层密码 DPAPI 加密
    if save_data.get("password"):
        save_data["password"] = _encrypt_password(save_data["password"])
    json_text = json.dumps(save_data, indent=2, ensure_ascii=False)
    # 外层：整个 JSON 用 DPAPI 加密
    encrypted = _dpapi_encrypt(json_text)
    if encrypted:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            f.write(encrypted)
    else:
        # DPAPI 失败时的回退：至少密码是加密的
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            f.write(json_text)


# ============================================================
# Password Encryption (Windows DPAPI)
# ============================================================

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _aes_local_encrypt(plaintext):
    """使用 AES-GCM 加密本地密码（替代 DPAPI，避免杀软误报）"""
    if not HAS_CRYPTOGRAPHY:
        return ""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        machine_id = os.environ.get("COMPUTERNAME", "default") + os.environ.get("USERNAME", "user")
        salt = b"alistdisk-local-v2"
        kdf = PBKDF2HMAC(algorithm=_crypto_hashes.SHA256(), length=32, salt=salt, iterations=100000)
        key = kdf.derive(machine_id.encode("utf-8"))
        iv = os.urandom(12)
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
        encryptor = cipher.encryptor()
        ct = encryptor.update(plaintext.encode("utf-8")) + encryptor.finalize()
        return base64.b64encode(iv + encryptor.tag + ct).decode("ascii")
    except Exception:
        return ""


def _aes_local_decrypt(b64_encrypted):
    """使用 AES-GCM 解密本地密码"""
    if not HAS_CRYPTOGRAPHY:
        return ""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        machine_id = os.environ.get("COMPUTERNAME", "default") + os.environ.get("USERNAME", "user")
        salt = b"alistdisk-local-v2"
        kdf = PBKDF2HMAC(algorithm=_crypto_hashes.SHA256(), length=32, salt=salt, iterations=100000)
        key = kdf.derive(machine_id.encode("utf-8"))
        raw = base64.b64decode(b64_encrypted)
        iv = raw[:12]
        tag = raw[12:28]
        ct = raw[28:]
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag))
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ct) + decryptor.finalize()
        return plaintext.decode("utf-8")
    except Exception:
        return ""


def _dpapi_encrypt(plaintext):
    try:
        blob_in = _DATA_BLOB()
        blob_out = _DATA_BLOB()
        data = plaintext.encode("utf-8")
        blob_in.cbData = len(data)
        blob_in.pbData = ctypes.cast(ctypes.create_string_buffer(data), ctypes.POINTER(ctypes.c_char))
        ok = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(blob_in), None, None, None, None,
            0x01, ctypes.byref(blob_out))
        if not ok:
            return ""
        encrypted = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)
        return base64.b64encode(encrypted).decode("ascii")
    except Exception:
        return ""


def _dpapi_decrypt(b64_encrypted):
    try:
        encrypted = base64.b64decode(b64_encrypted)
        blob_in = _DATA_BLOB()
        blob_out = _DATA_BLOB()
        blob_in.cbData = len(encrypted)
        blob_in.pbData = ctypes.cast(ctypes.create_string_buffer(encrypted), ctypes.POINTER(ctypes.c_char))
        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None,
            0x01, ctypes.byref(blob_out))
        if not ok:
            return ""
        decrypted = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)
        return decrypted.decode("utf-8")
    except Exception:
        return ""


def _encrypt_password(password):
    aes = _aes_local_encrypt(password)
    if aes:
        return "aes:" + aes
    dpapi = _dpapi_encrypt(password)
    if dpapi:
        return "dpapi:" + dpapi
    print("[Security] AES 和 DPAPI 均不可用，拒绝存储密码")
    return ""


def _decrypt_password(stored):
    if not stored:
        return ""
    if stored.startswith("aes:"):
        result = _aes_local_decrypt(stored[4:])
        if result:
            return result
        return ""
    if stored.startswith("dpapi:"):
        return _dpapi_decrypt(stored[6:])
    if stored.startswith("b64:"):
        try:
            return base64.b64decode(stored[4:]).decode("utf-8")
        except Exception:
            return ""
    return ""


# ============================================================
# Input Sanitization
# ============================================================

def sanitize_label(label):
    safe = re.sub(r'[^\w\u4e00-\u9fff\s\-]', '', label).strip()
    # Windows 卷标上限 32 字符；超长时 WMI 设置 VolumeName 会失败且被静默吞掉，
    # 表现为"卷标设不上"。这里统一截断。
    return (safe or "远程磁盘")[:32]


def sanitize_drive_letter(drive):
    # 兼容带/不带冒号的盘符（如 "Y" 或 "Y:"），均规范为 "Y:"。
    # 注意：旧实现对不带冒号的盘符（如服务器返回的 "Y"）因正则 ^[A-Za-z]:$
    # 不匹配而回落默认 "Z:"，导致多盘场景第二个盘被错当成 Z、与 Z 冲突挂不上
    #（典型表现：切换账号后登录接口返回不带冒号的盘符时 Y 盘挂载超时）。
    if not drive:
        return "Z:"
    drive = str(drive).strip().upper()
    if not drive.endswith(":"):
        drive += ":"
    if re.match(r'^[A-Z]:$', drive):
        return drive
    return "Z:"


_rsa_public_key_cache = {"key": None, "fetched": 0}
_rsa_cache_lock = threading.Lock()

def _rsa_encrypt_password(server, password):
    if not HAS_CRYPTOGRAPHY:
        return password, False
    try:
        now = time.time()
        with _rsa_cache_lock:
            need_fetch = _rsa_public_key_cache["key"] is None or now - _rsa_public_key_cache["fetched"] > 3600
        if need_fetch:
            r = requests.get(f"{server}/api/auth/public-key", timeout=5)
            if r.status_code != 200:
                with _rsa_cache_lock:
                    _rsa_public_key_cache["key"] = None
                return password, False
            pem = r.json().get("public_key", "")
            if not pem:
                with _rsa_cache_lock:
                    _rsa_public_key_cache["key"] = None
                return password, False
            pub_key = _crypto_serial.load_pem_public_key(pem.encode())
            with _rsa_cache_lock:
                _rsa_public_key_cache["key"] = pub_key
                _rsa_public_key_cache["fetched"] = now
        with _rsa_cache_lock:
            pub_key = _rsa_public_key_cache["key"]
        ciphertext = pub_key.encrypt(
            password.encode("utf-8"),
            _crypto_padding.OAEP(
                mgf=_crypto_padding.MGF1(algorithm=_crypto_hashes.SHA256()),
                algorithm=_crypto_hashes.SHA256(),
                label=None))
        return base64.b64encode(ciphertext).decode("ascii"), True
    except Exception:
        with _rsa_cache_lock:
            _rsa_public_key_cache["key"] = None
            _rsa_public_key_cache["fetched"] = 0
        return password, False


# ============================================================
# WinFsp
# ============================================================

_winfsp_checked = False
_winfsp_result = False


def is_winfsp_installed():
    global _winfsp_checked, _winfsp_result
    if _winfsp_checked:
        return _winfsp_result
    # 检查 System32 驱动（WinFsp 2.0 及更早版本）
    if os.path.exists(r"C:\Windows\System32\drivers\winfsp-x64.sys"):
        _winfsp_checked = True
        _winfsp_result = True
        return True
    # 检查 WinFsp 2.1+ SxS 安装目录
    for base in [r"C:\Program Files\WinFsp", r"C:\Program Files (x86)\WinFsp"]:
        sxs_dir = os.path.join(base, "SxS")
        if os.path.isdir(sxs_dir):
            for entry in os.listdir(sxs_dir):
                bin_dir = os.path.join(sxs_dir, entry, "bin")
                if os.path.exists(os.path.join(bin_dir, "winfsp-x64.sys")):
                    _winfsp_checked = True
                    _winfsp_result = True
                    return True
        bin_dir = os.path.join(base, "bin")
        if os.path.exists(os.path.join(bin_dir, "winfsp-x64.sys")):
            _winfsp_checked = True
            _winfsp_result = True
            return True
    # 检查注册表
    try:

        for path in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ]:
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
                i = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        subkey = winreg.OpenKey(key, subkey_name)
                        try:
                            name, _ = winreg.QueryValueEx(subkey, "DisplayName")
                            if "winfsp" in name.lower():
                                winreg.CloseKey(subkey)
                                winreg.CloseKey(key)
                                _winfsp_checked = True
                                _winfsp_result = True
                                return True
                        except FileNotFoundError:
                            pass
                        winreg.CloseKey(subkey)
                        i += 1
                    except OSError:
                        break
                winreg.CloseKey(key)
            except FileNotFoundError:
                continue
    except Exception:
        pass
    _winfsp_checked = True
    _winfsp_result = False
    return False


def install_winfsp():
    global _winfsp_checked, _winfsp_result
    if is_winfsp_installed():
        return True, "已安装"
    if not os.path.exists(WINFSP_MSI):
        return False, "找不到 winfsp-2.0.23075.msi"
    try:
        ctypes.windll.shell32.ShellExecuteW(
            None, "runas", "msiexec.exe",
            f'/i "{WINFSP_MSI}" /qn /norestart', None, 1)
        for _ in range(30):
            time.sleep(1)
            _winfsp_checked = False  # 重置缓存，允许重新检测
            if is_winfsp_installed():
                return True, "安装完成"
        return True, "安装已启动（可能需要重启生效）"
    except Exception as e:
        return False, str(e)


# ============================================================
# rclone Process Management
# ============================================================

def obscure_password(password):
    """获取 rclone obscure 密码（带缓存，线程安全）"""
    cache_key = _pwd_cache_key(password)
    with _obscured_pwd_cache_lock:
        if cache_key in _obscured_pwd_cache:
            return _obscured_pwd_cache[cache_key]
    try:
        CNW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        proc = subprocess.Popen(
            [RCLONE_EXE, "obscure", "-"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=CNW, startupinfo=si)
        try:
            stdout, _ = proc.communicate(input=password.encode("utf-8"), timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return ""
        obscured = stdout.decode("utf-8", errors="replace").strip()
        if obscured:
            with _obscured_pwd_cache_lock:
                _obscured_pwd_cache[cache_key] = obscured
        return obscured
    except Exception:
        return ""


def _pick_cache_dir():
    """给 rclone VFS 缓存挑一个非系统盘的落地目录。

    背景（2026-12-10 实测）：--vfs-cache-mode full 会把读到的每个文件完整落到
    本地磁盘；默认位置是 %LOCALAPPDATA%\\rclone\\vfs（即系统盘）。本机实测
    C 盘仅剩 4.5GB 时，读一个 8GB 压缩包在写满磁盘的瞬间报
    "There is not enough space on the disk"，重试 11 次后抛 I/O 错误。

    规则：按 D→E→F→G→H 取第一个“固定磁盘 + 空闲≥10GB”的盘，用
    <盘>:\\DiskCache\\<用户名>。都没有则返回 None，退回 rclone 默认位置。
    用户名子目录避免同机多账号共用同一份明文缓存。

    可用环境变量覆盖：
      ALISTDISK_CACHE_DRIVE=D   强制指定盘符（仍需通过固定磁盘与空间检查）
      ALISTDISK_CACHE_DISABLE=1 关闭自定义目录，退回系统盘默认位置
      RCLONE_CACHE_DIR=...   已设置时完全交给 rclone，本函数不介入
    """
    if os.environ.get("ALISTDISK_CACHE_DISABLE") == "1":
        return None
    if os.environ.get("RCLONE_CACHE_DIR"):
        return None

    DRIVE_FIXED = 3
    MIN_FREE = 10 * 1024 ** 3
    sys_letter = (os.environ.get("SystemDrive") or "C:").rstrip("\\/").rstrip(":")[:1].upper()

    forced = (os.environ.get("ALISTDISK_CACHE_DRIVE") or "").strip().rstrip("\\/:")[:1].upper()
    letters = [forced] if forced else [c for c in "DEFGH" if c != sys_letter]

    try:
        kernel32 = ctypes.windll.kernel32
        user = (os.environ.get("USERNAME") or "default").strip() or "default"
        user = re.sub(r'[\\/:*?"<>|]+', "_", user) or "default"
    except Exception:
        return None

    for letter in letters:
        if not letter or letter == sys_letter:
            continue
        root = letter + ":\\"
        try:
            if kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) != DRIVE_FIXED:
                continue
            free = ctypes.c_ulonglong(0)
            total = ctypes.c_ulonglong(0)
            ok = kernel32.GetDiskFreeSpaceExW(
                ctypes.c_wchar_p(root), ctypes.byref(free), ctypes.byref(total), None)
            if not ok or free.value < MIN_FREE:
                continue
            path = os.path.join(root, "DiskCache", user)
            os.makedirs(path, exist_ok=True)
            # 真正写一次，确认权限与剩余空间都可用
            probe = os.path.join(path, ".write_test")
            with open(probe, "wb") as f:
                f.write(b"ok")
            os.remove(probe)
            return path
        except Exception:
            continue
    return None


# 配置里的期望盘符 → 实际挂载盘符（期望盘符被外部占用时会顺延）
# 例：配置 Z:，但 Z: 已被用户占用 → 实际挂 Y:
_drive_letter_map = {}
# 本次启动发生的盘符顺延提示，挂载完成后统一告知用户
_drive_remap_notices = []


def _allocated_drive_letters():
    """返回系统当前已分配的盘符集合（含光驱、网络盘、subst 盘）。"""
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        return {chr(65 + i) for i in range(26) if mask & (1 << i)}
    except Exception:
        return {chr(65 + i) for i in range(26) if os.path.exists(chr(65 + i) + ":\\")}


def _wait_drive_usable(letter, timeout=8.0):
    """等待盘符从系统中释放，供本程序重新挂载。

    上一轮 rclone 刚退出时盘符可能仍短暂存在，直接判断会误以为“被占用”，
    进而把盘符一路顺延，形成每次启动都换盘符的漂移。这里先给旧挂载
    一点时间（必要时强制释放挂载点），确认真的空出来再决定是否顺延。
    """
    L = sanitize_drive_letter(letter).rstrip(":").upper()[:1]
    if not L:
        return True
    deadline = time.time() + timeout
    while True:
        if L not in _allocated_drive_letters():
            return True
        if time.time() >= deadline:
            return False
        try:
            _force_release_drive_letter(L + ":")
        except Exception:
            pass
        time.sleep(1.0)


def _pick_free_drive(preferred, used=None):
    """为期望盘符挑一个可用盘符；被占用时从 Z 往下顺延。

    preferred 形如 "Z:"；used 为本次已分配给其它盘的字母集合。
    先试期望字母，再按 Z→Y→X… 倒序找第一个“系统未分配且本次未预留”的字母。
    全部占满时退回期望字母，让挂载失败并给出明确提示，而不是静默改到 D: 之类
    可能影响系统的位置。
    """
    used = {str(u).rstrip(":").upper()[:1] for u in (used or ())}
    p = sanitize_drive_letter(preferred).rstrip(":").upper()[:1] or "Z"
    taken = _allocated_drive_letters()
    for c in [p] + [x for x in "ZYXWVUTSRQPONMLKJIHGFED" if x != p]:
        if c in ("A", "B") or c in used or c in taken:
            continue
        return c + ":"
    return p + ":"


def _actual_drive(expected):
    """把配置里的期望盘符换成实际挂载盘符（未顺延时原样返回）。"""
    letter = sanitize_drive_letter(expected).rstrip(":").upper()[:1]
    if not letter:
        return expected
    return (_drive_letter_map.get(letter) or letter) + ":"


def _terminate_pid(pid):
    """原生 API 结束指定 PID（替代命令行杀进程工具链，降低杀软启发式敏感度）。"""
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x0001, False, int(pid))  # PROCESS_TERMINATE
        if not h:
            return False
        ok = k.TerminateProcess(h, 0)
        k.CloseHandle(h)
        return bool(ok)
    except Exception:
        return False


def _reg_delete_tree(tree, path):
    """递归删除注册表键（reg delete /f 的原生替代）。"""
    try:
        import winreg
        try:
            with winreg.OpenKey(tree, path, 0, winreg.KEY_READ) as k:
                subs = []
                i = 0
                while True:
                    try:
                        subs.append(winreg.EnumKey(k, i))
                    except OSError:
                        break
                    i += 1
            for s in subs:
                _reg_delete_tree(tree, path + "\\" + s)
        except OSError:
            pass
        winreg.DeleteKey(tree, path)
        return True
    except OSError:
        return False


def _reg_set_str(tree, path, value):
    """写注册表字符串默认值（reg add 的原生替代）。"""
    try:
        import winreg
        k = winreg.CreateKey(tree, path)
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, value)
        winreg.CloseKey(k)
        return True
    except OSError:
        return False


def _powershell_exe():
    """返回可用的 Windows PowerShell 绝对路径。

    实测（2026-12-10）：部分被精简过的 Windows 上 PATH 里没有 "powershell"
    （System32 在 PATH，但 powershell.exe 实际位于
    System32\\WindowsPowerShell\\v1.0\\），用裸名启动 subprocess 会抛
    FileNotFoundError，导致“清理孤儿 rclone”“挂载参数校验”等逻辑静默失效，
    表现为升级后旧 rclone 一直占着盘符、新参数不生效。
    """
    ps1 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                       "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    for cand in (ps1, shutil.which("powershell"), shutil.which("pwsh")):
        if cand and os.path.exists(cand):
            return cand
    return ps1


def _kill_rclone_for_drive(letter):
    """按命令行精准强杀占用某盘符的 rclone 进程。

    只依赖进程命令行（含 rclone_<L>.conf 路径或 ALIST_DRIVE_<L> 段），
    不依赖内存/PID 跟踪，可清理切换账号 / 崩溃 / 旧版本遗留的孤儿 rclone，
    避免其继续占用盘符导致重挂失败（典型表现：切换账号后 Y 盘挂不上）。
    """
    letter = sanitize_drive_letter(letter).rstrip(":").upper()
    if not letter:
        return
    cfg = os.path.join(DATA_DIR, "rclone_%s.conf" % letter.lower())
    cnw = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    ps = (
        "$cfg = '%s'; "
        "Get-CimInstance Win32_Process -Filter \"Name='rclone.exe'\" | "
        "Where-Object { ($_.CommandLine -ne $null) -and ($_.CommandLine -like \"*$cfg*\" -or $_.CommandLine -like '*ALIST_DRIVE_%s*') } | "
        "ForEach-Object { try { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }"
    ) % (cfg.replace("'", "''"), letter)
    try:
        subprocess.run([_powershell_exe(), "-NoProfile", "-Command", ps],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=cnw, timeout=15)
    except Exception:
        pass


def _kill_own_rclone(drive_letter=None):
    global _rclone_procs
    with _rclone_lock:
        if drive_letter:
            dl = drive_letter.upper()
            stop_webdav_proxy(dl)
            # 精准强杀仍占用该盘符的 rclone 孤儿（命令行匹配），弥补内存/PID 跟踪可能漏杀
            _kill_rclone_for_drive(dl)
            proc = _rclone_procs.pop(dl, None)
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            try:
                if os.path.exists(PID_FILE):
                    with open(PID_FILE, "r") as f:
                        pid_data = json.load(f)
                    pid_data.pop(dl, None)
                    if pid_data:
                        with open(PID_FILE, "w") as f:
                            json.dump(pid_data, f)
                    else:
                        os.remove(PID_FILE)
            except Exception:
                pass
        else:
            for dl, proc in list(_rclone_procs.items()):
                if proc and proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=5)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
            _rclone_procs.clear()
            for _pd in list(_proxy_servers.keys()):
                stop_webdav_proxy(_pd)
            if os.path.exists(PID_FILE):
                try:
                    with open(PID_FILE, "r") as f:
                        pid_data = json.load(f)
                    CNW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
                    for dl_key, pid in pid_data.items():
                        try:
                            check_proc = subprocess.Popen(
                                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                creationflags=CNW)
                            check_out, _ = check_proc.communicate(timeout=5)
                            if b"rclone" in check_out.lower():
                                _terminate_pid(pid)
                        except Exception:
                            pass
                    os.remove(PID_FILE)
                except Exception:
                    try:
                        os.remove(PID_FILE)
                    except Exception:
                        pass
            # 兜底：只清理本程序自己启动的 rclone（命令行含 rclone_<盘>.conf 或
            # ALIST_DRIVE_ 段）。不再按映像名批量杀进程 —— 那会连带
            # 杀掉用户自己正在跑的 rclone 备份/同步任务，可能造成半截上传。
            try:
                ps = (
                    "Get-CimInstance Win32_Process -Filter \"Name='rclone.exe'\" | "
                    "Where-Object { ($_.CommandLine -ne $null) -and "
                    "($_.CommandLine -like '*ALIST_DRIVE*' -or $_.CommandLine -like '*rclone_*.conf*') } | "
                    "ForEach-Object { try { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }"
                )
                subprocess.run([_powershell_exe(), "-NoProfile", "-Command", ps],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
                               timeout=15)
            except Exception:
                pass


def _is_drive_ready(drive):
    try:
        os.listdir(drive + "\\")
        return True
    except Exception:
        return False


_rclone_health_running = False


def _force_release_drive_letter(drive):
    """强制释放被占用的盘符（含 WinFsp 本地挂载产生的僵尸盘符）。
    'net use X: /delete' 对 WinFsp 本地卷无效，必须用 mountvol /D + fsutil volume dismount。"""
    letter = sanitize_drive_letter(drive).rstrip(":").upper()
    cnw = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
    # 1) 删除卷挂载点（WinFsp 本地卷适用）
    try:
        subprocess.run(["mountvol", letter + ":", "/D"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=cnw, timeout=8)
    except Exception:
        pass
    # 2) 再尝试卸载卷（对顽固内核残留有效）
    try:
        subprocess.run(["fsutil", "volume", "dismount", letter + ":"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=cnw, timeout=8)
    except Exception:
        pass


def _drive_letter_occupied(drive):
    """卷管理器层面检测盘符是否被占用（即使 WinFsp 僵尸挂载也能检测到）。返回 True 表示仍被分配。"""
    letter = sanitize_drive_letter(drive).rstrip(":").upper()
    target = letter + ":\\"
    cnw = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
    try:
        out = subprocess.run(["fsutil", "fsinfo", "drives"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             creationflags=cnw, timeout=8)
        txt = out.stdout.decode("utf-8", errors="replace")
        # 输出形如: 驱动器: C:\ D:\ Y:\
        if target in txt:
            return True
    except Exception:
        pass
    # 兜底：os.path.exists（对僵尸可能误判，仅作 fallback）
    try:
        return os.path.exists(drive + "\\")
    except Exception:
        return False


def _classify_mount_failure(msg):
    """根据 rclone 返回的错误信息判断挂载失败类型。

    返回 ("access", detail) 表示 AList 拒绝访问（账号在 AList 中未创建用户 /
    无该目录权限），这类问题用户需在 AList 侧检查账号；
    返回 ("other", detail) 表示网络/超时/其他问题。"""
    m = (msg or "").lower()
    access_kw = [
        "401", "403", "unauthoriz", "forbidden", "access denied",
        "accessdenied", "permission denied", "no such user",
        "authentication failed", "access is denied",
    ]
    for kw in access_kw:
        if kw in m:
            return "access", msg
    return "other", msg


def _rclone_health_check_loop():
    global _rclone_health_running, _rclone_procs
    _rclone_health_running = True
    while _rclone_health_running:
        # 180s 一次（原 60s）：每次检查都会对挂载根做一次目录访问，空闲时
        # 60 秒一轮同样会持续唤醒 rclone 并产生网络/CPU 开销。
        time.sleep(180)
        if not _rclone_health_running:
            break
        with _rclone_lock:
            drives_to_check = list(_rclone_procs.items())
        for dl, proc in drives_to_check:
            try:
                if proc.poll() is not None:
                    continue
                if not _is_drive_ready(dl):
                    logging.warning(f"[rclone健康检查] 盘符 {dl} 不可访问，检查 rclone 进程")
                    try:
                        import psutil
                        p = psutil.Process(proc.pid)
                        cpu = p.cpu_percent(interval=2)
                        if cpu > 80:
                            logging.warning(f"[rclone健康检查] rclone PID={proc.pid} CPU={cpu}%，终止重启")
                            _kill_own_rclone(dl)
                            continue
                    except Exception:
                        pass
                    try:
                        test_path = dl + "\\"
                        if not os.path.exists(test_path):
                            logging.warning(f"[rclone健康检查] 盘符 {dl} 挂载丢失，终止 rclone")
                            _kill_own_rclone(dl)
                    except Exception:
                        logging.warning(f"[rclone健康检查] 盘符 {dl} 访问异常，终止 rclone")
                        _kill_own_rclone(dl)
            except Exception:
                pass
            # SendTo 自愈巡检：快捷方式被外部删除（安全软件/误操作/旧版 atexit
            # 误清理等）时，只要盘仍挂载就按当前标签补建（2026-12-21）。
            try:
                if proc.poll() is None and _is_drive_ready(dl):
                    _lb = "远程磁盘"
                    for _d in (_app_state.get("drives") or []):
                        _exp = _d.get("drive_letter", "")
                        if sanitize_drive_letter(_exp) == sanitize_drive_letter(dl) or sanitize_drive_letter(_actual_drive(_exp)) == sanitize_drive_letter(dl):
                            _cfg_lb = _d.get("label", "")
                            _wp = (_d.get("webdav_path", "") or "").rstrip("/")
                            _lb = sanitize_label(_cfg_lb) if _cfg_lb else sanitize_label(_wp.split("/")[-1] or "远程磁盘")
                            break
                    _st = os.path.join(_sendto_dir(), f"{_lb} ({dl.rstrip(':').upper()}).lnk")
                    if not os.path.exists(_st):
                        setup_sendto(dl, _lb)
            except Exception:
                pass


def start_rclone_health_check():
    global _rclone_health_running
    if not _rclone_health_running:
        t = threading.Thread(target=_rclone_health_check_loop, daemon=True, name="rclone-health")
        t.start()


# ============================================================
# 本地 WebDAV 拦截代理（盘内删除改走回收站，使可在后台一键还原）
# ============================================================
import http.server
import http.client
import socketserver
import urllib.parse as _up

_proxy_servers = {}      # drive_letter(upper) -> _WebDavProxyServer
_proxy_lock = threading.RLock()  # 可重入：start_webdav_proxy 持锁时内部会调用 stop_webdav_proxy


def _recycle_proxy_enabled():
    """回收代理总开关：设环境变量 ALISTDISK_DISABLE_RECYCLE_PROXY 可临时关闭（回退直连）。"""
    if os.environ.get("ALISTDISK_DISABLE_RECYCLE_PROXY"):
        return False
    return True


def _proxy_find_free_port():
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _WebDavProxyHandler(http.server.BaseHTTPRequestHandler):
    # 用 HTTP/1.0：每个请求后自动关闭连接，避免 BaseHTTPRequestHandler 在
    # HTTP/1.1 keep-alive 下的读写死锁（尤其在转发 PUT/DELETE 时）。
    # rclone 的 WebDAV 客户端兼容 HTTP/1.0，本地代理无性能影响。
    protocol_version = "HTTP/1.0"
    server_version = "AlistDisk-Proxy/1.0"

    def log_message(self, *args):
        pass  # 静默日志

    def _read_body(self):
        # 优先按 Content-Length 精确读取；缺失时按分块读到连接关闭。
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except Exception:
            length = 0
        if length > 0:
            return self.rfile.read(length)
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            return self._read_chunked_body()
        return None

    def _read_chunked_body(self):
        buf = b""
        try:
            while True:
                line = self.rfile.readline().strip()
                if not line:
                    continue
                size = int(line.split(b";")[0], 16)
                if size == 0:
                    # 跳过 trailer
                    while self.rfile.readline().strip():
                        pass
                    break
                buf += self.rfile.read(size)
                self.rfile.readline()  # 块后的 CRLF
        except Exception:
            pass
        return buf

    def _rewrite_dav_hrefs(self, data):
        """把 AList 返回的 href（/dav/<mount>/...）改写为相对代理挂载根的路径（/...），
        否则 rclone 按代理根 '/' 对账时会把整盘内容判为空。"""
        import re
        cfg = self.server.proxy_cfg
        prefix_enc = _up.quote(cfg["dav_prefix"] + cfg.get("webdav_rel_path", ""), safe="/").encode("utf-8")
        # 匹配 <(D:)?href>(可选 host)<prefix>(/尾部)?</(D:)?href>
        pat = re.compile(
            rb'(<(?:\w+:)?href>)((?:https?://[^/]+)?)' + re.escape(prefix_enc) + rb'(/?[^<]*)?(</(?:\w+:)?href>)'
        )
        def repl(m):
            open_tag, _host, tail, close_tag = m.group(1), m.group(2), m.group(3) or b"", m.group(4)
            # 去掉 host（确保后续请求仍走本地代理），路径尾部保留前导斜杠
            newpath = tail if tail else b"/"
            return open_tag + newpath + close_tag
        return pat.sub(repl, data)

    def _relay(self, method, path_only, query=""):
        cfg = self.server.proxy_cfg
        target = _up.urlparse(cfg["target_base"])
        # 转发给 AList WebDAV 的路径需要百分号编码（WebDAV 路径相对 base_path，不含 base_path 本身）
        prefix = _up.quote(cfg["dav_prefix"] + cfg.get("webdav_rel_path", ""), safe="/")
        fwd_path = prefix + path_only
        if query:
            fwd_path += "?" + query
        body = self._read_body()
        headers = {}
        for k, v in self.headers.items():
            kl = k.lower()
            if kl in ("host", "content-length", "connection",
                      "transfer-encoding", "proxy-connection", "keep-alive"):
                continue
            # MOVE/COPY 的 Destination 头指向本地代理地址，需改写成 AList WebDAV 真实地址
            if method in ("MOVE", "COPY") and kl == "destination":
                try:
                    dst = _up.urlparse(v)
                    # 保留相对代理根的路径，拼到 AList 目标
                    new_dst = cfg["target_base"] + prefix + (dst.path or "")
                    if dst.query:
                        new_dst += "?" + dst.query
                    v = new_dst
                except Exception as e:
                    logging.warning(f"[代理] Destination 改写失败（原样转发）: {e}")
            headers[k] = v
        try:
            conn = http.client.HTTPConnection(target.hostname, target.port, timeout=120)
            conn.request(method, fwd_path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            # PROPFIND/PROPPATCH 等目录列举响应需改写 href，使 rclone 正确对账路径
            ctype = resp.getheader("Content-Type", "") or ""
            if method in ("PROPFIND", "PROPPATCH", "REPORT", "SEARCH") or "xml" in ctype.lower():
                try:
                    data = self._rewrite_dav_hrefs(data)
                except Exception as e:
                    logging.warning(f"[代理] href 改写失败（原样返回）: {e}")
            self.send_response(resp.status)
            resp_headers = dict(resp.getheaders())
            for k, v in resp_headers.items():
                kl = k.lower()
                # 这些头不能透传：Content-Length 会因 href 改写而改变长度，
                # transfer-encoding/content-encoding 与重写后的明文 body 不一致，会导致客户端读取错位/截断。
                if kl in ("transfer-encoding", "connection", "keep-alive",
                          "content-length", "content-encoding"):
                    continue
                # Location 也可能带 AList 前缀，一并改写
                if kl == "location" and v:
                    v = v.replace(_up.quote(cfg["dav_prefix"] + cfg.get("webdav_rel_path", ""), safe="/"), "")
                self.send_header(k, v)
            # 始终按【重写后】的真实 body 长度重设 Content-Length，避免与 AList 原始长度不一致造成截断
            if data is not None:
                self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if data:
                self.wfile.write(data)
            conn.close()
        except Exception as e:
            logging.warning(f"[代理] 转发失败 {method} {path_only}: {e}")
            try:
                self.send_error(502, "Bad Gateway")
            except Exception:
                pass

    def _handle_delete(self, path_only):
        # 丢弃请求体，避免 keep-alive 错位
        self._read_body()
        cfg = self.server.proxy_cfg
        if not path_only or path_only == "/":
            # 删除整盘根：不拦截，直接真实删除
            return self._relay("DELETE", path_only)
        # WebDAV 路径是百分号编码的；构建 AList 源路径时需解码（REST 接口用原始 UTF-8）
        decoded = _up.unquote(path_only)
        mount = cfg["mount_alist_path"].rstrip("/")
        alist_src = mount + decoded
        dl = cfg["drive_letter"]
        # dl 已含冒号（如 "Z:"），直接拼接 Windows 风格路径，避免双冒号 "Z::\..."
        original_path = dl + decoded.replace("/", "\\")
        fname = decoded.rstrip("/").split("/")[-1]
        payload = json.dumps({
            "alist_src": alist_src,
            "mount_alist_path": cfg["mount_alist_path"],
            "original_path": original_path,
            "file_name": fname,
        }).encode("utf-8")
        logging.info(f"[代理] DELETE {path_only} -> alist_src={alist_src} mount={cfg['mount_alist_path']}")
        tok = _proxy_current_token(cfg.get("server_url", "") or cfg.get("server_url", ""), cfg.get("token", ""))
        rdata = ""
        for attempt in (0, 1):
            try:
                srv = _up.urlparse(cfg["server_url"])
                conn = http.client.HTTPConnection(srv.hostname, srv.port, timeout=30)
                conn.request("POST", "/api/client/recycle-delete", body=payload,
                             headers={"Content-Type": "application/json",
                                      "Authorization": "Bearer " + tok})
                resp = conn.getresponse()
                rdata = resp.read().decode("utf-8", "replace")
                conn.close()
                if resp.status == 200:
                    # 记住可用令牌，其它盘的下一次删除直接复用
                    cfg["token"] = tok
                    _LIVE_TOKEN[cfg.get("server_url", "")] = tok
                    # 删除是绕过 rclone 直接调 AList 完成的，rclone 的目录缓存还认为
                    # 文件在，diff 会一直“看不到消失”，导致“删掉再重建同名目录”被
                    # 当成没删过（2026-12-10 实测 R1-01 少一条“新建”）。
                    # 这里直接把删除事实通知给文件日志监控，立刻落一条“删除”并同步快照。
                    try:
                        _notify_disk_delete(original_path)
                    except Exception:
                        pass
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if resp.status in (401, 403) and attempt == 0:
                    new_tok = _proxy_relogin(cfg.get("server_url", ""))
                    if new_tok:
                        tok = new_tok
                        continue
                    logging.warning(f"[代理] 令牌失效且重登失败，本次删除未进回收站: {rdata[:120]}")
                    break
                logging.warning(f"[代理] 回收接口返回 {resp.status}: {rdata[:200]} "
                                f"| src={alist_src} | mount={cfg.get('mount_alist_path')} "
                                f"| rel={cfg.get('webdav_rel_path')}")
                break
            except Exception as e:
                logging.warning(f"[代理] 回收调用异常（回退真实删除）: {e}")
                break
        # 回退：真实删除（与服务端不可达时行为一致）
        try:
            _notify_disk_delete(original_path)
        except Exception:
            pass
        return self._relay("DELETE", path_only)

    def do_DELETE(self):
        path_only, _, query = self.path.partition("?")
        self._handle_delete(path_only)

    def _do_method(self, method):
        path_only, _, query = self.path.partition("?")
        self._relay(method, path_only, query)


for _m in ("PROPFIND", "GET", "PUT", "MKCOL", "COPY", "MOVE",
          "LOCK", "UNLOCK", "OPTIONS", "HEAD", "POST", "PROPPATCH"):
    setattr(_WebDavProxyHandler, "do_" + _m,
            (lambda m: (lambda self: self._do_method(m)))(_m))


class _WebDavProxyServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, proxy_cfg):
        super().__init__(addr, handler)
        self.proxy_cfg = proxy_cfg


# 代理调用服务端接口时使用的最新令牌/凭据。
# 服务端重启、后台改密码、禁用/启用都会让旧令牌立即失效（服务端回查 pwd_ver）。
# 此前代理把 401 当成“接口不可用”直接回退成真实删除，文件直接消失而不进回收站，
# 后台既无条目也无法还原（2026-12-09 实测）。
_LIVE_CRED = {}
_LIVE_TOKEN = {}


def _proxy_current_token(server_url, fallback=""):
    return _LIVE_TOKEN.get(server_url or "", "") or fallback


def _proxy_relogin(server_url):
    """代理侧静默重登，返回新令牌（失败返回空串）。"""
    cred = _LIVE_CRED.get(server_url or "")
    if not cred:
        return ""
    try:
        pwd = cred.get("password", "")
        payload = {"username": cred.get("username", ""), "password": pwd}
        try:
            enc, is_enc = _rsa_encrypt_password(server_url, pwd)
            payload = {"username": cred.get("username", ""),
                       "password": enc, "encrypted": is_enc}
        except Exception:
            pass
        r = requests.post(f"{server_url}/api/auth/login", json=payload, timeout=12)
        d = r.json()
        if r.status_code == 200 and d.get("success"):
            tk = d.get("token", "")
            if tk:
                _LIVE_TOKEN[server_url] = tk
                return tk
    except Exception as e:
        logging.warning(f"[代理] 重新登录失败: {e}")
    return ""


def _build_proxy_cfg(webdav_url, mount_alist_path, server_url, token, webdav_rel_path=""):
    """由客户端挂载参数构造代理配置。webdav_url 形如 http://host:5244/dav。

    - mount_alist_path: AList 中的【绝对】路径（base_path + 相对路径），用于回收删除 REST 调用。
    - webdav_rel_path: 相对于 base_path 的 WebDAV 路径（即登录返回的 webdav_path），
      用于代理转发前缀与 PROPFIND href 改写。AList 的 WebDAV 根 /dav/ 已对应 base_path，
      故 href 形如 /dav/<webdav_rel_path>/...，绝不能把 base_path 再拼进去。
    """
    try:
        p = _up.urlparse(webdav_url)
        target_base = f"{p.scheme}://{p.netloc}"
        path = p.path or ""
        if path.startswith("/dav"):
            dav_prefix = "/dav"
        elif path:
            dav_prefix = "/" + path.lstrip("/").split("/")[0]
        else:
            dav_prefix = ""
        return {
            "target_base": target_base,
            "dav_prefix": dav_prefix,
            "mount_alist_path": mount_alist_path,
            "webdav_rel_path": webdav_rel_path or "",
            "server_url": server_url,
            "token": token,
        }
    except Exception as e:
        logging.warning(f"[代理] 构造代理配置失败: {e}")
        return None


def start_webdav_proxy(drive_letter, proxy_cfg):
    """启动某盘符的本地 WebDAV 拦截代理，返回本地挂载地址 http://127.0.0.1:PORT。"""
    global _proxy_servers
    dl = sanitize_drive_letter(drive_letter).upper()
    with _proxy_lock:
        stop_webdav_proxy(dl)
        port = _proxy_find_free_port()
        cfg = dict(proxy_cfg)
        cfg["drive_letter"] = dl
        srv = _WebDavProxyServer(("127.0.0.1", port), _WebDavProxyHandler, cfg)
        t = threading.Thread(target=srv.serve_forever, daemon=True,
                             name=f"webdav-proxy-{dl}")
        srv._thread = t
        _proxy_servers[dl] = srv
        t.start()
        time.sleep(0.3)
        return f"http://127.0.0.1:{port}"


def stop_webdav_proxy(drive_letter):
    global _proxy_servers
    dl = sanitize_drive_letter(drive_letter).upper()
    with _proxy_lock:
        srv = _proxy_servers.pop(dl, None)
        if srv:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass


def _mount_params_stale(drive, cache_dir, cache_max_age):
    """占用该盘符的 rclone 是否由“旧参数”启动（热更新后残留的旧进程）。

    典型场景：客户端升级后重启，但上次的 rclone 还活着并继续占着 Z:/L:，
    新进程以为“已挂载”直接返回成功，于是新参数（缓存目录、max-age）
    根本没生效，用户以为改了其实没改。发现参数不一致就返回 True，
    由调用方杀掉旧进程后重挂。
    """
    letter = sanitize_drive_letter(drive).rstrip(":").upper()
    if not letter:
        return False
    try:
        ps = (
            "Get-CimInstance Win32_Process -Filter \"Name='rclone.exe'\" | "
            "Where-Object { $_.CommandLine -ne $null -and $_.CommandLine -like '*ALIST_DRIVE_%s*' } | "
            "Select-Object -ExpandProperty CommandLine"
        ) % letter
        out = subprocess.run(
            [_powershell_exe(), "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
        lines = [l for l in (out.stdout or "").splitlines() if l.strip()]
        if not lines:
            return False
        # 命令行里的路径可能被引号包裹（路径含空格），也可能因编码差异
        # 与 Python 侧字符串不完全一致。ASCII 路径严格比对；含非 ASCII
        # 时退化为“参数是否存在”，避免每次启动都误判成不一致而重挂。
        ascii_ok = all(ord(ch) < 128 for ch in (cache_dir or ""))
        for line in lines:
            norm = line.replace('"', '')
            if cache_dir:
                if ascii_ok:
                    if ("--cache-dir " + cache_dir) not in norm:
                        return True
                elif "--cache-dir" not in norm:
                    return True
            if ("--vfs-cache-max-age " + str(cache_max_age)) not in norm:
                return True
    except Exception:
        return False
    return False


def mount_webdav(url, user, password, drive, label, config_name="ALIST_DRIVE", proxy_cfg=None):
    global _rclone_procs
    drive = sanitize_drive_letter(drive)
    _kill_own_rclone(drive)
    # 启动本地 WebDAV 拦截代理（把盘内删除改走回收站，使可在后台一键还原）
    local_url = None
    if proxy_cfg and _recycle_proxy_enabled():
        try:
            local_url = start_webdav_proxy(drive, proxy_cfg)
            logging.info(f"[mount] 已启用回收代理 {drive} -> {local_url}")
        except Exception as e:
            logging.warning(f"[mount] 回收代理启动失败，回退直连 AList: {e}")
            local_url = None
    CNW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
    # 强制释放目标盘符（含 WinFsp 僵尸盘符）；net use 对 WinFsp 本地卷无效，必须 mountvol/fsutil
    _force_release_drive_letter(drive)

    for _ in range(8):
        # os.path.exists 对僵尸盘符可能误判，改用卷管理器层面检测
        if not _drive_letter_occupied(drive):
            break
        time.sleep(1)

    obscured = obscure_password(password)
    if not obscured:
        return False, "无法加密密码，请检查 rclone.exe"

    from urllib.parse import quote, urlsplit, urlunsplit
    parsed = urlsplit(local_url or url)
    encoded_path = quote(parsed.path)
    safe_url = urlunsplit((parsed.scheme, parsed.netloc, encoded_path, parsed.query, parsed.fragment))

    cfg_path = os.path.join(DATA_DIR, f"rclone_{drive.rstrip(':').lower()}.conf")
    try:
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write(f"[{config_name}]\n")
            f.write("type = webdav\n")
            f.write(f"url = {safe_url}\n")
            f.write("vendor = other\n")
            f.write(f"user = {user}\n")
            f.write(f"pass = {obscured}\n")
    except Exception:
        return False, "无法创建 rclone 配置文件"

    env = os.environ.copy()
    env["RCLONE_CONFIG"] = cfg_path
    # 缩短目录列表缓存，让还原/新增文件在挂载盘及时复现。
    # WebDAV 后端不支持 ChangeNotify（--poll-interval 对其无效），故仅靠缩短 --dir-cache-time。
    # 默认 10s；客户端机器可设系统环境变量 RCLONE_DIR_CACHE_TIME（如 5s）自行调整，无需重新构建。
    if "RCLONE_DIR_CACHE_TIME" not in env:
        env["RCLONE_DIR_CACHE_TIME"] = "10s"

    # VFS 缓存落地目录：优先非系统盘的固定磁盘（D→E→F…空闲≥10GB），
    # 避免读大文件把系统盘写满（2026-12-10 实测：系统盘写满即报 I/O 错误）。
    # 无可用非系统盘时返回 None，退回 rclone 默认位置（%LOCALAPPDATA%\rclone\vfs）。
    cache_dir = _pick_cache_dir()
    # 缓存最长保留 4 小时（原 24h）：白天用完，当晚自动回收，磁盘不长期被占。
    cache_max_age = os.environ.get("RCLONE_CACHE_MAX_AGE", "4h")

    cmd = [
        RCLONE_EXE, "mount", f"{config_name}:", drive,
        "--vfs-cache-mode", "full",
        # 必须显式传参：只设 RCLONE_DIR_CACHE_TIME 环境变量在实际运行中不生效
        # （实测目录列表 60 秒都不刷新，客户端看不到删除，导致“删掉再重建同名目录”
        #  被当成没删过、少记一条“新建”）。30 秒兼顾实时与网络开销（2026-12-10）。
        "--dir-cache-time", os.environ.get("RCLONE_DIR_CACHE_TIME", "10s"),
        "--vfs-cache-max-size", "2G",
        "--vfs-write-back", "5s",
        "--no-check-certificate",
        "--links",
        "--header", "Referer:",
        "--vfs-cache-max-age", cache_max_age,
        "--vfs-read-wait", "200ms",
        "--vfs-read-chunk-size", "64M",
        "--vfs-read-chunk-size-limit", "256M",
        "--buffer-size", "16M",
        "--attr-timeout", "10s",
        "--use-server-modtime",
        "--transfers", "2",
        "--checkers", "4",
        "--retries", "3",
        "--retries-sleep", "1s",
        "--low-level-retries", "3",
        "--timeout", "30s",
        "--contimeout", "10s",

        "--volname", sanitize_label(label),
        # 固定磁盘模式（默认）：盘符归入“设备和驱动器”，与普通本地磁盘一致，
        # 不出现在“网络位置”里。实测固定磁盘模式下盘内 exe 可直接运行。
        # 若个别机器出现盘内 exe 无法启动（网络重解析失败），
        # 设系统环境变量 ALISTDISK_NETWORK_MODE=1 可退回旧的“网络驱动器”模式。
        "-o", "FileSecurity=D:P(A;;FA;;;WD)",
    ]
    if cache_dir:
        cmd.extend(["--cache-dir", cache_dir])
    if os.environ.get("ALISTDISK_NETWORK_MODE") == "1":
        cmd.append("--network-mode")

    # 升级后旧 rclone 可能仍占着盘符并用旧参数运行，必须先清掉再挂，
    # 否则下面的“盘符已就绪”判断会把旧挂载误当成新挂载成功。
    try:
        if os.path.exists(drive + "\\") and _mount_params_stale(drive, cache_dir, cache_max_age):
            logging.warning("%s 上残留旧参数的 rclone（升级前启动），先卸载后重挂", drive)
            _kill_rclone_for_drive(drive)
            time.sleep(1.5)
            _force_release_drive_letter(drive)
            time.sleep(1.0)
    except Exception as e:
        logging.warning("清理旧 rclone 失败（继续尝试挂载）: %s", e)

    try:
        logging.info("rclone mount %s 缓存目录=%s 最长保留=%s",
                     drive, cache_dir or "<系统盘默认>", cache_max_age)
    except Exception:
        pass

    log_path = os.path.join(DATA_DIR, f"rclone_stderr_{drive.rstrip(':').lower()}.log")
    log_file = None
    try:
        log_file = open(log_path, "a", encoding="utf-8")
    except Exception:
        pass

    try:
        with _rclone_lock:
            BELOW_NORMAL = 0x40000000
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0  # SW_HIDE
            proc = subprocess.Popen(
                cmd, env=env,
                stdout=subprocess.DEVNULL,
                stderr=log_file if log_file else subprocess.DEVNULL,
                creationflags=CNW | BELOW_NORMAL, startupinfo=si)
            _rclone_procs[drive.upper()] = proc
            my_proc = proc

        try:
            with _rclone_lock:
                pid_data = {}
                if os.path.exists(PID_FILE):
                    try:
                        with open(PID_FILE, "r") as f:
                            pid_data = json.load(f)
                    except Exception:
                        pass
                pid_data[drive.upper()] = my_proc.pid
                with open(PID_FILE, "w") as f:
                    json.dump(pid_data, f)
        except Exception:
            pass

        def _close_log():
            nonlocal log_file
            if log_file:
                try:
                    log_file.close()
                except Exception:
                    pass
                log_file = None

        time.sleep(0.5)
        if os.path.exists(drive + "\\") and _is_drive_ready(drive):
            _close_log()
            _notify_mount_success(drive)
            _arm_file_log_monitor(drive)
            return True, "挂载成功"

        for _ in range(30):
            time.sleep(1)
            if os.path.exists(drive + "\\") and _is_drive_ready(drive):
                _close_log()
                _notify_mount_success(drive)
                _arm_file_log_monitor(drive)
                return True, "挂载成功"
            if my_proc.poll() is not None:
                err_info = ""
                try:
                    _close_log()
                    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                        lines = f.readlines()
                        err_info = "".join(lines[-3:]).strip()
                except Exception:
                    pass
                if err_info:
                    return False, f"rclone 退出 (code={my_proc.returncode}): {err_info[:200]}"
                return False, f"rclone 进程异常退出 (code={my_proc.returncode})"
        _close_log()
        return False, "挂载超时，请检查网络和服务器"
    finally:
        if log_file:
            try:
                log_file.close()
            except Exception:
                pass


def _refresh_explorer_windows():
    """给已打开的资源管理器窗口补一次 F5，强制重建磁盘列表"""
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        user32.EnumWindows.argtypes = [EnumProc, wintypes.LPARAM]
        user32.EnumChildWindows.argtypes = [wintypes.HWND, EnumProc, wintypes.LPARAM]
        user32.GetClassNameW.argtypes = [wintypes.HWND, ctypes.c_wchar_p, ctypes.c_int]
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT,
                                        wintypes.WPARAM, wintypes.LPARAM]
        tops = []

        def cb(hwnd, _):
            try:
                buf = ctypes.create_unicode_buffer(64)
                user32.GetClassNameW(hwnd, buf, 64)
                if buf.value == "CabinetWClass" and user32.IsWindowVisible(hwnd):
                    tops.append(hwnd)
            except Exception:
                pass
            return True

        user32.EnumWindows(EnumProc(cb), 0)

        for hwnd in tops:
            kids = []

            def ccb(h, _):
                try:
                    b = ctypes.create_unicode_buffer(64)
                    user32.GetClassNameW(h, b, 64)
                    if b.value in ("SHELLDLL_DefView", "DirectUIHWND"):
                        kids.append((b.value, h))
                except Exception:
                    pass
                return True

            user32.EnumChildWindows(hwnd, EnumProc(ccb), 0)
            view = None
            for name, h in kids:
                if name == "SHELLDLL_DefView":
                    view = h
                    break
            if view is None:
                for name, h in kids:
                    if name == "DirectUIHWND":
                        view = h
                        break
            if view:
                user32.PostMessageW(view, 0x0100, 0x74, 0)  # WM_KEYDOWN VK_F5
                user32.PostMessageW(view, 0x0101, 0x74, 0)  # WM_KEYUP
    except Exception:
        pass


_DBV_KEEP = []


def _notify_shell_drive(drive, added=True):
    """通知资源管理器盘符变化，让已打开的「此电脑」窗口立即出现/移除该磁盘"""

    def _fire():
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT,
                                            wintypes.WPARAM, wintypes.LPARAM]
            letter = drive.rstrip(":\\").upper()[:1]
            if not letter.isalpha():
                return
            try:
                shell32 = ctypes.WinDLL("shell32", use_last_error=True)
                shell32.SHChangeNotify.argtypes = [wintypes.LONG, wintypes.ULONG,
                                                   ctypes.c_wchar_p, ctypes.c_wchar_p]
                shell32.SHChangeNotify(
                    0x0100 if added else 0x0080, 0x0005,
                    drive.rstrip(":\\") + ":\\", None)
            except Exception:
                pass
            # DEV_BROADCAST_VOLUME (20 字节)：size/devicetype/reserved/unitmask/flags
            buf = ctypes.create_string_buffer(20)
            ctypes.c_uint32.from_buffer(buf, 0).value = 20
            ctypes.c_uint32.from_buffer(buf, 4).value = 0x0002   # DBT_DEVTYP_VOLUME
            ctypes.c_uint32.from_buffer(buf, 8).value = 0
            ctypes.c_uint32.from_buffer(buf, 12).value = 1 << (ord(letter) - ord("A"))
            ctypes.c_uint16.from_buffer(buf, 16).value = 0
            _DBV_KEEP.append(buf)  # PostMessage 异步读取，缓冲区必须长期有效
            pm = user32.PostMessageW
            hwnd_broadcast = 0xFFFF
            msg = 0x0219
            if added:
                pm(hwnd_broadcast, msg, 0x8004, ctypes.addressof(buf))  # 先报移除，强制重建列表
                pm(hwnd_broadcast, msg, 0x8000, ctypes.addressof(buf))  # 再报到达
            else:
                pm(hwnd_broadcast, msg, 0x8004, ctypes.addressof(buf))
        except Exception:
            pass

    try:
        _fire()
        _refresh_explorer_windows()
        logging.info("[Shell] 盘符 %s 刷新通知 第1次", drive)
        if added:
            # WinFsp 盘符偶发延迟可见，3 秒后补一次确认刷新，每盘合计最多 2 次。
            # 原来 2/6/12/24s 共补 4 次（每盘 5 次、两盘 24 秒内刷 10 次），
            # 表现为“此电脑”反复刷新。
            def _confirm():
                _fire()
                _refresh_explorer_windows()
                logging.info("[Shell] 盘符 %s 刷新通知 第2次(确认)", drive)
            threading.Timer(3.0, _confirm).start()
    except Exception:
        pass


_shell_notify_lock = threading.Lock()
_shell_notify_defer = False
_shell_notify_pending = []


def _begin_shell_notify_batch():
    """进入批量挂载：期间各盘挂载成功不单独刷新，先攒起来。"""
    global _shell_notify_defer
    with _shell_notify_lock:
        _shell_notify_defer = True
        _shell_notify_pending.clear()


def _end_shell_notify_batch():
    """批量挂载结束：把所有盘合并成一轮通知（立即 1 次 + 3 秒确认 1 次）。"""
    global _shell_notify_defer
    with _shell_notify_lock:
        _shell_notify_defer = False
        pending = list(_shell_notify_pending)
        _shell_notify_pending.clear()
    if pending:
        _notify_shell_batch(pending)


def _notify_mount_success(drive):
    """挂载成功通知入口：批量模式下只登记，否则按单盘通知（2 次）。"""
    with _shell_notify_lock:
        if _shell_notify_defer:
            _shell_notify_pending.append(drive)
            return
    _notify_shell_drive(drive, True)


def _notify_shell_batch(drives):
    """整轮挂载合并刷新：所有盘共用 1 次立即刷新 + 1 次 3 秒确认，合计 2 次。

    每盘单独通知时两盘要刷 4 次；合并后设备广播用组合位掩码一次发出，
    F5 也只给资源管理器窗口发一轮。
    """
    letters = []
    for d in drives:
        c = str(d).rstrip(":\\").upper()[:1]
        if c.isalpha() and c not in letters:
            letters.append(c)
    if not letters:
        return

    def _fire_all():
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT,
                                            wintypes.WPARAM, wintypes.LPARAM]
            try:
                shell32 = ctypes.WinDLL("shell32", use_last_error=True)
                shell32.SHChangeNotify.argtypes = [wintypes.LONG, wintypes.ULONG,
                                                   ctypes.c_wchar_p, ctypes.c_wchar_p]
                for c in letters:
                    shell32.SHChangeNotify(0x0100, 0x0005, c + ":\\", None)
            except Exception:
                pass
            mask = 0
            for c in letters:
                mask |= 1 << (ord(c) - ord("A"))
            buf = ctypes.create_string_buffer(20)
            ctypes.c_uint32.from_buffer(buf, 0).value = 20
            ctypes.c_uint32.from_buffer(buf, 4).value = 0x0002
            ctypes.c_uint32.from_buffer(buf, 8).value = 0
            ctypes.c_uint32.from_buffer(buf, 12).value = mask
            ctypes.c_uint16.from_buffer(buf, 16).value = 0
            _DBV_KEEP.append(buf)
            pm = user32.PostMessageW
            pm(0xFFFF, 0x0219, 0x8004, ctypes.addressof(buf))
            pm(0xFFFF, 0x0219, 0x8000, ctypes.addressof(buf))
        except Exception:
            pass
        _refresh_explorer_windows()

    try:
        _fire_all()
        logging.info("[Shell] 批量刷新 第1次 (%s)", ",".join(c + ":" for c in letters))

        def _confirm():
            _fire_all()
            logging.info("[Shell] 批量刷新 第2次(确认) (%s)", ",".join(c + ":" for c in letters))
        threading.Timer(3.0, _confirm).start()
    except Exception:
        pass


def is_drive_accessible(drive):
    try:
        return os.path.exists(drive + "\\")
    except Exception:
        return False


def is_network_available(server_url):
    try:
        requests.get(f"{server_url}/api/auth/verify", timeout=5,
                     headers={"Authorization": "Bearer invalid"})
        return True
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        return False
    except Exception:
        return False


# ============================================================
# System Hardware Info Collection
# ============================================================

_PS_INFO_SCRIPT = r'''
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8

# Win7-compatible WMI wrapper (Get-WmiObject works on PS2+)
function Gw($cls) { Get-WmiObject -Class $cls }

$info = @{}

# Hostname + OS
$info.hostname = $env:COMPUTERNAME
try { $info.hostname = (hostname).Trim() } catch {}
$os = Gw Win32_OperatingSystem
$info.os_name = ($os.Caption -replace 'Microsoft ', '').Trim()
$info.os_version = "$($os.Version) (Build $($os.BuildNumber))"
$info.os_arch = $os.OSArchitecture
try { $info.os_install_date = $os.ConvertToDateTime($os.InstallDate).ToString('yyyy-MM-dd') } catch { $info.os_install_date = '' }

# BIOS
$bios = Gw Win32_BIOS
$info.bios_sn = $bios.SerialNumber.Trim()
$info.bios_vendor = $bios.Manufacturer
$info.bios_ver = $bios.SMBIOSBIOSVersion
try {
    $snDec = [long]0
    foreach ($ch in $info.bios_sn.ToUpper().ToCharArray()) {
        if ($ch -ge '0' -and $ch -le '9') { $v = [int]$ch - [int][char]'0' }
        elseif ($ch -ge 'A' -and $ch -le 'Z') { $v = [int]$ch - [int][char]'A' + 10 }
        else { throw }
        $snDec = $snDec * 36 + $v
    }
    $info.bios_sn_dec = $snDec
} catch { $info.bios_sn_dec = '' }

# CPU
$cpus = @(Gw Win32_Processor)
$cpu = $cpus[0]
$info.cpu_model = ($cpu.Name -replace '\s+', ' ').Trim()
$totalCores = 0; $totalThreads = 0
foreach ($c in $cpus) {
    $totalCores += $c.NumberOfCores
    $totalThreads += $c.NumberOfLogicalProcessors
}
$info.cpu_cores = $totalCores
$info.cpu_threads = $totalThreads
$info.cpu_speed = "$([math]::Round($cpu.MaxClockSpeed / 1000, 2))GHz"
try {
    $caches = @(Gw Win32_CacheMemory | Where-Object { $_.InstalledSize -gt 0 })
    $l1=0; $l2=0; $l3=0
    foreach ($c in $caches) {
        switch ([int]$c.Level) {
            3 { $l1 += $c.InstalledSize }
            4 { $l2 += $c.InstalledSize }
            5 { $l3 += $c.InstalledSize }
        }
    }
    $parts = @()
    if ($l1 -gt 0) { $parts += "L1=${l1}KB" }
    if ($l2 -gt 0) { if ($l2 -ge 1024) { $parts += "L2=$([math]::Round($l2/1024,1))MB" } else { $parts += "L2=${l2}KB" } }
    if ($l3 -gt 0) { if ($l3 -ge 1024) { $parts += "L3=$([math]::Round($l3/1024,0))MB" } else { $parts += "L3=${l3}KB" } }
    $info.cpu_cache = $parts -join ' '
} catch { $info.cpu_cache = '' }

# RAM
$mTypes = @{0='Unknown';17='DDR';18='DDR2';24='DDR3';26='DDR4';30='LPDDR';34='LPDDR4X';35='LPDDR5'}
$mems = @(Gw Win32_PhysicalMemory)
$ramList = @()
$totalRAM = 0
foreach ($m in $mems) {
    $gb = [math]::Round($m.Capacity / 1GB, 1); $totalRAM += $gb
    $type = $mTypes[[int]$m.SMBIOSMemoryType]; if (-not $type) { $type = "Type$($m.SMBIOSMemoryType)" }
    $spd = if ($m.Speed -and $m.Speed -gt 0) { $m.Speed } else { 0 }
    $mfr = if ($m.Manufacturer) { $m.Manufacturer.Trim() } else { 'N/A' }
    $pn = if ($m.PartNumber) { $m.PartNumber.Trim() } else { '' }
    $ramList += @{gb=$gb; type=$type; speed=$spd; mfr=$mfr; pn=$pn}
}
$info.ram_total_gb = $totalRAM
$ramUsedGB = [math]::Round($os.TotalVisibleMemorySize / 1MB - $os.FreePhysicalMemory / 1MB, 2)
$info.ram_used_gb = $ramUsedGB
$info.ram_used_pct = if ($totalRAM -gt 0) { [math]::Round($ramUsedGB / $totalRAM * 100, 1) } else { 0 }
$info.ram_sticks = $ramList
$ramMaxGB = 0
try {
    $ma = Gw Win32_PhysicalMemoryArray | Select-Object -First 1
    if ($ma.MaxCapacity -and $ma.MaxCapacity -gt 0) { $ramMaxGB = [math]::Round($ma.MaxCapacity / 1MB, 0) }
} catch {}
$info.ram_max_gb = $ramMaxGB

# GPU
$gpus = @(Gw Win32_VideoController)
$gpuList = @()
foreach ($g in $gpus) {
    $name = ($g.Name -replace '\s+', ' ').Trim()
    $vramGB = if ($g.AdapterRAM -and $g.AdapterRAM -gt 0) { [math]::Round($g.AdapterRAM / 1GB, 1) } else { 0 }
    if ($vramGB -eq 0 -and ($name -match 'Idd|Virtual|Remote|Mirror|USB Display|RDP')) { continue }
    $gpuList += @{name=$name; vram_gb=$vramGB}
}
$info.gpus = $gpuList

# Disk - use WMI only (no Get-PhysicalDisk which requires Win8+)
$drives = @(Gw Win32_DiskDrive)
$diskList = @()
foreach ($d in $drives) {
    $sizeGB = [math]::Round($d.Size / 1GB, 1)
    $model = ($d.Model -replace '\s+', ' ').Trim()
    $serial = if ($d.SerialNumber) { $d.SerialNumber.Trim() } else { '' }
    $dtype = 'Unknown'
    if ($model -match 'NVMe') { $dtype = 'NVMe' }
    elseif ($model -match 'SSD|Solid') { $dtype = 'SSD' }
    elseif ($d.MediaType -match 'Fixed|hard disk' -or $d.InterfaceType -match 'SCSI|IDE|ATA') {
        try {
            $partitions = @(Gw "Win32_DiskPartition" | Where-Object { $_.DiskIndex -eq $d.Index })
            if ($partitions.Count -gt 0 -and $d.MediaType -match 'Removable') { $dtype = 'Removable' }
            else { $dtype = 'HDD' }
        } catch { $dtype = 'HDD' }
    }
    $diskList += @{model=$model; size_gb=$sizeGB; type=$dtype}
}
$info.disks = $diskList

# Network - WMI based (Win7 compatible)
$netAdapters = @(Gw Win32_NetworkAdapter | Where-Object {
    $_.MACAddress -and $_.PhysicalAdapter -eq $true -and
    ($_.AdapterTypeID -eq 0 -or $_.AdapterTypeID -eq 9)
})
$netList = @()
foreach ($a in $netAdapters) {
    $name = ($a.Name -replace '\s+', ' ').Trim()
    $typeStr = if ($a.AdapterTypeID -eq 9) { 'Wi-Fi' } else { 'Ethernet' }
    $connected = ($_.NetConnectionStatus -eq 2)
    $statusStr = if ($a.NetConnectionStatus -eq 2) { '使用中' } else { '闲置' }
    $ip = ''; $gw = ''; $linkSpl = ''
    $cfg = Gw Win32_NetworkAdapterConfiguration | Where-Object { $_.Index -eq $a.Index }
    if ($cfg) {
        if ($cfg.IPAddress) { $ip = $cfg.IPAddress[0] }
        if ($cfg.DefaultIPGateway) { $gw = $cfg.DefaultIPGateway[0] }
    }
    if ($a.Speed -and $a.Speed -gt 0) {
        if ($a.Speed -ge 1e9) { $linkSpd = "$([math]::Round($a.Speed / 1e9, 0))Gbps" }
        else { $linkSpd = "$([math]::Round($a.Speed / 1e6, 0))Mbps" }
    }
    $netList += @{mac=$a.MACAddress; name=$name; type=$typeStr; status=$statusStr; ip=$ip; gateway=$gw; speed=$linkSpd}
}
$info.networks = $netList

# Monitor - EDID优先获取真实型号和尺寸，WMI补充分辨率 (Win7 compatible)
$monList = @()
$monRes = ''; $monHz = ''
$seenHW = @{}

# 首选：注册表EDID读取真实显示器型号和尺寸
# 即使Win32_DesktopMonitor能找到显示器，其Name也往往是"Generic PnP Monitor"
# EDID注册表包含厂商写入的真实型号和物理尺寸
try {
    $displayPath = 'HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY'
    if (Test-Path $displayPath) {
        $displayKeys = Get-ChildItem $displayPath -ErrorAction SilentlyContinue
        foreach ($devKey in $displayKeys) {
            $instKeys = Get-ChildItem $devKey.PSPath -ErrorAction SilentlyContinue
            foreach ($instKey in $instKeys) {
                $paramKey = Get-ChildItem $instKey.PSPath -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -eq 'Device Parameters' }
                if (-not $paramKey) { continue }
                $edid = $paramKey.GetValue('EDID')
                if (-not $edid -or $edid.Length -lt 128) { continue }
                $hwId = $devKey.PSChildName
                if ($hwId -eq 'Default_Monitor' -or $seenHW.ContainsKey($hwId)) { continue }
                $seenHW[$hwId] = $true
                # 从EDID descriptor blocks提取型号名称 (type 0xFC = Monitor name)
                $mName = ''
                for ($b = 0; $b -lt 4; $b++) {
                    $off = 54 + $b * 18
                    if ($edid[$off] -eq 0 -and $edid[$off+1] -eq 0 -and $edid[$off+3] -eq 0xFC) {
                        $nameBytes = $edid[($off+5)..($off+17)]
                        $mName = [Text.Encoding]::ASCII.GetString($nameBytes).Trim() -replace '\x00', '' -replace '\x0a', ''
                        break
                    }
                }
                # 若0xFC无内容，尝试0xFE描述符 (Unspecified text，有时厂商会写型号)
                if (-not $mName) {
                    for ($b = 0; $b -lt 4; $b++) {
                        $off = 54 + $b * 18
                        if ($edid[$off] -eq 0 -and $edid[$off+1] -eq 0 -and $edid[$off+3] -eq 0xFE) {
                            $nameBytes = $edid[($off+5)..($off+17)]
                            $mName = [Text.Encoding]::ASCII.GetString($nameBytes).Trim() -replace '\x00', '' -replace '\x0a', ''
                            break
                        }
                    }
                }
                # 回退：注册表中的FriendlyName
                if (-not $mName) {
                    try {
                        $friendlyName = (Get-ItemProperty $instKey.PSPath -Name 'FriendlyName' -ErrorAction SilentlyContinue).FriendlyName
                        if ($friendlyName) { $mName = $friendlyName }
                    } catch {}
                }
                if (-not $mName) { $mName = "Monitor" }
                # 尺寸从EDID物理尺寸字节计算 (字节21=水平cm, 字节22=垂直cm)
                $hCm = $edid[21]; $vCm = $edid[22]
                $mSize = ''
                if ($hCm -gt 0 -and $vCm -gt 0) {
                    $diagIn = [math]::Round([math]::Sqrt($hCm*$hCm + $vCm*$vCm) / 2.54, 1)
                    $mSize = "$($diagIn)in"
                }
                # 若EDID无尺寸，尝试WmiMonitorBasicDisplayParams(root\wmi)补充
                if (-not $mSize) {
                    try {
                        $wmiMon = @(Get-WmiObject -Namespace root\wmi -Class WmiMonitorBasicDisplayParams -ErrorAction SilentlyContinue)
                        $wmiIdx = $seenHW.Count - 1
                        if ($wmiIdx -lt $wmiMon.Count) {
                            $wm = $wmiMon[$wmiIdx]
                            if ($wm.MaxHorizontalImageSize -gt 0 -and $wm.MaxVerticalImageSize -gt 0) {
                                $hMm = $wm.MaxHorizontalImageSize; $vMm = $wm.MaxVerticalImageSize
                                $diagIn = [math]::Round([math]::Sqrt($hMm*$hMm + $vMm*$vMm) / 25.4, 1)
                                $mSize = "$($diagIn)in"
                            }
                        }
                    } catch {}
                }
                $monList += @{name=$mName; size=$mSize}
            }
        }
    }
} catch {}

# 如果EDID完全没找到（如虚拟机），回退到WMI Win32_DesktopMonitor（名称可能不准确）
if ($monList.Count -eq 0) {
    try {
        $deskMons = @(Gw Win32_DesktopMonitor | Where-Object { $_.ScreenWidth -gt 0 })
        foreach ($dm in $deskMons) {
            $mName = $dm.Name
            if (-not $mName -or $mName -match 'Generic|Plug and Play|Default') {
                $mName = 'Monitor'
            }
            $mSize = ''
            $monList += @{name=$mName; size=$mSize}
        }
    } catch {}
}

# 分辨率优先从Win32_DesktopMonitor的CurrentHorizontalResolution获取（当前实际分辨率）
try {
    $deskMons = @(Gw Win32_DesktopMonitor | Where-Object { $_.ScreenWidth -gt 0 })
    if ($deskMons.Count -gt 0) {
        $dm = $deskMons[0]
        if ($dm.CurrentHorizontalResolution -gt 0 -and $dm.CurrentVerticalResolution -gt 0) {
            $monRes = "$($dm.CurrentHorizontalResolution) x $($dm.CurrentVerticalResolution)"
        } elseif ($dm.ScreenWidth -gt 0 -and $dm.ScreenHeight -gt 0) {
            $monRes = "$($dm.ScreenWidth) x $($dm.ScreenHeight)"
        }
    }
} catch {}

# 分辨率和刷新率从显卡获取（Win7兼容，当DesktopMonitor未提供时）
foreach ($g in $gpus) {
    if (-not $monRes -and $g.CurrentHorizontalResolution -gt 0) {
        $monRes = "$($g.CurrentHorizontalResolution) x $($g.CurrentVerticalResolution)"
        if ($g.CurrentRefreshRate -gt 0) { $monHz = "$($g.CurrentRefreshRate)Hz" }
    }
}
$info.monitors = $monList
if ($monList.Count -gt 0) {
    $monRes = $monList[0].resolution
    $monHz = $monList[0].refresh
}
$info.monitor_resolution = $monRes
$info.monitor_refresh = $monHz

# Output as JSON
$info | ConvertTo-Json -Depth 4 -Compress
'''


def collect_system_info():
    """采集本机硬件信息，返回 dict（兼容 Win7/8/10/11）"""
    try:
        proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "RemoteSigned",
             "-Command", _PS_INFO_SCRIPT],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
        )
        stdout, stderr = proc.communicate(timeout=45)
        output = stdout.decode("utf-8", errors="replace").strip()
        if output:
            return json.loads(output)
    except Exception as e:
        print(f"[硬件采集] 异常: {e}")
    return None


def _send_system_info(server, token):
    """将硬件信息上报到服务端，静默执行不影响登录"""
    try:
        info = collect_system_info()
        if not info:
            return
        requests.post(
            f"{server}/api/auth/hardware-info",
            json=info,
            headers={"Authorization": f"Bearer {token}"},
            timeout=15
        )
    except Exception:
        pass  # 静默失败，不影响用户操作


# ============================================================
# Remote Disk Operations (hide / restore)
# ============================================================

_PS_HIDE_DISKS = r'''
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8

$tmpFile = "$env:TEMP\mdpart_tmp.txt"
$cfgDir  = Join-Path $env:ProgramData 'AlistDisk'
$cfgPath = Join-Path $cfgDir 'hidden_layout.cfg'
if (-not (Test-Path $cfgDir)) { New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null }

# ---- 辅助函数 ----
function Get-DiskPartStyle($diskNum) {
    $sf = "$env:TEMP\mdpart_ds_$diskNum.txt"
    @("select disk $diskNum", "detail disk") | Out-File $sf -Encoding ascii
    $out = (diskpart /s $sf 2>&1) -join "`n"
    Remove-Item $sf -Force -ErrorAction SilentlyContinue
    if ($out -match 'GPT') { return 'GPT' }
    return 'MBR'
}

function Find-PartitionForVolume($diskNum, $volNum) {
    $sf = "$env:TEMP\mdpart_lp_$diskNum.txt"
    @("select disk $diskNum", "list partition") | Out-File $sf -Encoding ascii
    $lpOut = (diskpart /s $sf 2>&1) -join "`n"
    Remove-Item $sf -Force -ErrorAction SilentlyContinue
    $pns = @()
    foreach ($l in ($lpOut -split "`n")) {
        if ($l -match 'Partition\s+(\d+)') { $pns += [int]$Matches[1] }
    }
    foreach ($pn in $pns) {
        $pf = "$env:TEMP\mdpart_dp_${diskNum}_${pn}.txt"
        @("select disk $diskNum", "select partition $pn", "detail partition") | Out-File $pf -Encoding ascii
        $dpOut = (diskpart /s $pf 2>&1) -join "`n"
        Remove-Item $pf -Force -ErrorAction SilentlyContinue
        if ($dpOut -match "Volume\s+$volNum\b") {
            $ptype = ''
            if ($dpOut -match 'Type\s*:\s*(\S+)') { $ptype = $Matches[1]; if ($ptype -match '^\{') { $ptype = $ptype.Trim('{}') } }
            return @{ PartNum=$pn; OrigType=$ptype }
        }
    }
    return $null
}

# ---- 枚举卷 ----
"list volume" | Out-File $tmpFile -Encoding ascii
$dpOut = (diskpart /s $tmpFile 2>&1) -join "`n"
Remove-Item $tmpFile -Force -ErrorAction SilentlyContinue

$saved = @()
$processedDisks = @{}

foreach ($line in ($dpOut -split "`n")) {
    if (-not ($line -match '^\s*(Volume|.{1,3})\s+(\d+)')) { continue }
    $vn = $Matches[2]
    if ($line -match '\s([A-Z])\s{2,}') { $ltr = $Matches[1] } else { continue }
    if ($ltr -eq 'C') { continue }
    $lower = $line.ToLower()
    if ($lower -match 'system|boot|removable|cd-rom|dvd') { continue }
    if ($lower -notmatch 'ntfs|fat32|exfat|refs') { continue }

    $sizeGB = 0
    $selFile = "$env:TEMP\mdpart_sel_$vn.txt"
    @("select volume $vn", "detail volume") | Out-File $selFile -Encoding ascii
    $detailOut = (diskpart /s $selFile 2>&1) -join "`n"
    Remove-Item $selFile -Force -ErrorAction SilentlyContinue
    if ($detailOut -match 'Volume Capacity\s*:\s*(\d+)\s*GB') { $sizeGB = [long]$Matches[1] }
    elseif ($detailOut -match 'Volume Capacity\s*:\s*(\d+)\s*MB') { $sizeGB = [math]::Round([long]$Matches[1] / 1024, 0) }
    elseif ($detailOut -match 'Size\s*:\s*(\d+)\s*GB') { $sizeGB = [long]$Matches[1] }
    elseif ($detailOut -match 'Size\s*:\s*(\d+)\s*MB') { $sizeGB = [math]::Round([long]$Matches[1] / 1024, 0) }
    $diskNum = -1
    if ($detailOut -match '\*\s*Disk\s+(\d+)') { $diskNum = [int]$Matches[1] }
    if ($sizeGB -lt 1 -or $diskNum -lt 0) { continue }
    if ($processedDisks.ContainsKey($diskNum)) { continue }
    $processedDisks[$diskNum] = $true

    # 方法1：尝试 offline disk（磁盘管理中显示灰色）
    $offFile = "$env:TEMP\mdpart_off_$diskNum.txt"
    @("select disk $diskNum", "offline disk") | Out-File $offFile -Encoding ascii
    $offOut = (diskpart /s $offFile 2>&1) -join "`n"
    Remove-Item $offFile -Force -ErrorAction SilentlyContinue

    if ($offOut -match 'successfully|成功|is now offline|Offline succeeded') {
        $saved += @{
            DiskNum=$diskNum; Letter=$ltr; VolNum=$vn; SizeGB=$sizeGB
            Method='Offline'
        }
        Write-Output "OFFLINE: Disk=$diskNum [$($ltr):] ${sizeGB}GB - 脱机成功"
        continue
    }

    Write-Output "FALLBACK: Disk=$diskNum offline disk 被拒绝，改用分区类型方案..."

    # 方法2回退：移除盘符 + 修改分区类型
    $partStyle = Get-DiskPartStyle $diskNum
    $partInfo = Find-PartitionForVolume $diskNum $vn
    $partNum = -1; $origType = ''
    if ($partInfo) { $partNum = $partInfo.PartNum; $origType = $partInfo.OrigType }

    # 移除盘符
    $mvResult = mountvol "$($ltr):" /D 2>&1
    if (Test-Path "$($ltr):\") {
        Write-Output "FAIL: [$($ltr):] 移除盘符失败"
        continue
    }

    # 修改分区类型
    $HIDE_GPT_GUID = 'a16abfd5-0179-4d6a-9e4e-4a6e9e18e9e9'
    if ($partNum -ge 0) {
        if ($partStyle -eq 'GPT') {
            $typeCmds = @("select disk $diskNum", "select partition $partNum", "set id={$HIDE_GPT_GUID} override")
        } else {
            $typeCmds = @("select disk $diskNum", "select partition $partNum", "set id=17 override")
        }
        $typeCmds | Out-File $tmpFile -Encoding ascii
        diskpart /s $tmpFile 2>&1 | Out-Null
        Remove-Item $tmpFile -Force -ErrorAction SilentlyContinue
    }

    $saved += @{
        DiskNum=$diskNum; Letter=$ltr; VolNum=$vn; SizeGB=$sizeGB
        Method='Partition'; PartStyle=$partStyle; PartNum=$partNum; OrigType=$origType
    }
    Write-Output "HIDDEN: [$($ltr):] Disk=$diskNum ${sizeGB}GB 分区类型已修改 ($partStyle)"
}

if ($saved.Count -eq 0) {
    Write-Output "NO_DISKS: 没有可隐藏的本地磁盘（除C盘外）"
    exit 0
}

# 保存配置
$json = $saved | ConvertTo-Json -Compress
$json | Out-File $cfgPath -Encoding utf8
if (-not (Test-Path $cfgPath)) {
    Write-Output "ERROR: 配置文件写入失败"
    exit 1
}

$stateFile = Join-Path $cfgDir 'disks_hidden'
"hidden" | Out-File $stateFile -Encoding utf8
$offCount = @($saved | Where-Object { $_.Method -eq 'Offline' }).Count
$partCount = @($saved | Where-Object { $_.Method -eq 'Partition' }).Count
$msg = "DONE: $offCount 个磁盘脱机(灰色)"
if ($partCount -gt 0) { $msg += ", $partCount 个磁盘隐藏(分区类型)" }
Write-Output $msg
'''

_PS_RESTORE_DISKS = r'''
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8

$tmpFile = "$env:TEMP\mdpart_tmp.txt"
$cfgDir  = Join-Path $env:ProgramData 'AlistDisk'
$cfgPath = Join-Path $cfgDir 'hidden_layout.cfg'

# ---- 获取系统盘编号 ----
$sysDiskNum = 0
try {
    $sysPart = Get-WmiObject Win32_DiskPartition | Where-Object { $_.BootPartition -eq $true } | Select-Object -First 1
    if ($sysPart) { $sysDiskNum = $sysPart.DiskIndex }
} catch {}

$restoredCount = 0

# ---- 从配置文件恢复 ----
if (Test-Path $cfgPath) {
    try {
        $saved = Get-Content $cfgPath -Raw -Encoding utf8 | ConvertFrom-Json
        if ($saved -isnot [System.Array]) { $saved = @($saved) }
    } catch {
        Write-Output "ERROR: 配置文件损坏"
        $saved = $null
    }

    if ($saved) {
        # 阶段1：处理 Offline 方法的磁盘（先联机）
        foreach ($item in $saved) {
            $dn = [int]$item.DiskNum
            if ($dn -eq $sysDiskNum) { continue }
            if ($item.Method -ne 'Offline') { continue }

            $tmpF = "$env:TEMP\mdpart_on_$dn.txt"
            @("select disk $dn", "online disk") | Out-File $tmpF -Encoding ascii
            $out = (diskpart /s $tmpF 2>&1) -join "`n"
            Remove-Item $tmpF -Force -ErrorAction SilentlyContinue

            if ($out -match 'successfully|成功|online') {
                Write-Output "ONLINE: Disk=$dn 已联机"
                $restoredCount++
            } else {
                Write-Output "FAIL: Disk=$dn 联机失败: $out"
            }
        }
        if ($restoredCount -gt 0) { Start-Sleep -Seconds 2 }

        # 阶段2：处理 Partition 方法的磁盘（恢复分区类型 + 分配盘符）
        $needRescan = $false
        foreach ($item in $saved) {
            $dn = [int]$item.DiskNum
            if ($dn -eq $sysDiskNum) { continue }
            if ($item.Method -ne 'Partition') { continue }

            $pn = -1; if ($item.PartNum) { $pn = [int]$item.PartNum }
            $style = ''; if ($item.PartStyle) { $style = $item.PartStyle }
            $origType = ''; if ($item.OrigType) { $origType = $item.OrigType }
            $letter = $item.Letter

            # 恢复分区类型
            if ($pn -ge 0 -and $origType) {
                $idParam = if ($style -eq 'MBR') { $origType } else { "{$origType}" }
                @("select disk $dn", "select partition $pn", "set id=$idParam override") | Out-File $tmpFile -Encoding ascii
                $rOut = (diskpart /s $tmpFile 2>&1) -join "`n"
                Remove-Item $tmpFile -Force -ErrorAction SilentlyContinue
                if ($rOut -match 'successfully|成功') { $needRescan = $true }
            }
        }

        if ($needRescan) {
            Start-Sleep -Seconds 3
            "rescan" | Out-File $tmpFile -Encoding ascii
            diskpart /s $tmpFile 2>&1 | Out-Null
            Remove-Item $tmpFile -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 3
        }

        # 阶段3：为 Partition 方法的磁盘分配盘符
        "list volume" | Out-File $tmpFile -Encoding ascii
        $dpOut = (diskpart /s $tmpFile 2>&1) -join "`n"
        Remove-Item $tmpFile -Force -ErrorAction SilentlyContinue

        foreach ($item in $saved) {
            if ($item.Method -ne 'Partition') { continue }
            $vn = $item.VolNum; $letter = $item.Letter; $sizeGB = 0
            if ($item.SizeGB) { $sizeGB = [long]$item.SizeGB }

            # 通过卷号或大小匹配找到当前卷
            $realVn = $null
            foreach ($ln in ($dpOut -split "`n")) {
                if (-not ($ln -match '^\s*(Volume|.{1,3})\s+(\d+)')) { continue }
                $vnum = $Matches[2]
                if ($vnum -eq $vn) { $realVn = $vnum; break }
                if ($sizeGB -gt 0) {
                    $curSz = 0
                    if ($ln -match '(\d+)\s*GB') { $curSz = [long]$Matches[1] }
                    if ($curSz -eq $sizeGB -and $ln -notmatch 'system|boot|removable') { $realVn = $vnum; break }
                }
            }

            if ($realVn) {
                @("select volume $realVn", "attributes volume clear hidden") | Out-File $tmpFile -Encoding ascii
                diskpart /s $tmpFile 2>&1 | Out-Null
                @("select volume $realVn", "assign letter=$letter") | Out-File $tmpFile -Encoding ascii
                diskpart /s $tmpFile 2>&1 | Out-Null
                Remove-Item $tmpFile -Force -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 3

                if (Test-Path "$($letter):\") {
                    Write-Output "RESTORED: [$($letter):] 已恢复 (Vol=$realVn)"
                    $restoredCount++
                } else {
                    Write-Output "FAIL: [$($letter):] 恢复盘符失败"
                }
            } else {
                Write-Output "FAIL: 无法找到 VolNum=$vn SizeGB=$sizeGB 的卷"
            }
        }
    }
}

# ---- 兜底：扫描脱机磁盘并联机 ----
if ($restoredCount -eq 0) {
    $offlineDisks = Get-WmiObject Win32_DiskDrive | Where-Object {
        $_.Index -ne $sysDiskNum -and $_.Status -ne 'OK'
    }
    foreach ($d in @($offlineDisks)) {
        $dn = $d.Index
        $tmpF = "$env:TEMP\mdpart_on_$dn.txt"
        @("select disk $dn", "online disk") | Out-File $tmpF -Encoding ascii
        $out = (diskpart /s $tmpF 2>&1) -join "`n"
        Remove-Item $tmpF -Force -ErrorAction SilentlyContinue
        if ($out -match 'successfully|成功|online') {
            Write-Output "ONLINE: Disk=$dn 已联机"
            $restoredCount++
        }
    }
}

# 清理状态文件
$stateFile = Join-Path $cfgDir 'disks_hidden'
Remove-Item $stateFile -Force -ErrorAction SilentlyContinue
Remove-Item $cfgPath -Force -ErrorAction SilentlyContinue

if ($restoredCount -gt 0) {
    Write-Output "DONE: $restoredCount 个磁盘已恢复"
    exit 0
} else {
    Write-Output "NO_DISKS: 没有需要恢复的磁盘"
    exit 0
}
'''


def _run_ps_elevated(script, script_file, wrapper_file, out_file, BOM, timeout):
    """ShellExecuteW 提权回退：当直接 Popen 权限不足时使用"""
    try:
        for fp in [out_file, wrapper_file]:
            try:
                os.remove(fp)
            except Exception:
                pass
        wrapper_lines = (
            f'[Console]::OutputEncoding = [Text.Encoding]::UTF8\n'
            f'$OutputEncoding = [Text.Encoding]::UTF8\n'
            f'$ErrorActionPreference = "SilentlyContinue"\n'
            f'$out = & "{script_file}" 2>&1\n'
            f'$ec = $LASTEXITCODE\n'
            f'$text = ($out | Out-String).Trim()\n'
            f'[IO.File]::WriteAllText("{out_file}", '
            f'"$text`nEXITCODE:$ec", [Text.Encoding]::UTF8)\n'
        )
        with open(wrapper_file, "wb") as f:
            f.write(BOM)
            f.write(wrapper_lines.encode("utf-8"))

        cmd_arg = f'/c powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "{wrapper_file}"'
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", "cmd.exe", cmd_arg, None, 0)
        if ret <= 32:
            return False, f"提权失败 (错误码: {ret})，磁盘操作需要管理员权限"

        for _ in range(timeout):
            time.sleep(1)
            if os.path.exists(out_file):
                try:
                    with open(out_file, "r", encoding="utf-8-sig") as f:
                        content = f.read()
                    if "EXITCODE:" in content:
                        break
                except Exception:
                    pass

        if not os.path.exists(out_file):
            return False, "提权执行超时，未获取到输出"

        with open(out_file, "r", encoding="utf-8-sig") as f:
            content = f.read()
        lines = content.strip().split("\n")
        last_line = lines[-1].strip() if lines else ""
        exit_code = -1
        if last_line.startswith("EXITCODE:"):
            try:
                exit_code = int(last_line.split(":")[1])
            except (ValueError, IndexError):
                pass
            output = "\n".join(lines[:-1]).strip()
        else:
            output = content.strip()

        ok_markers = ("DONE:", "HIDDEN:", "RESTORED:", "NO_DISKS:", "NO_HIDDEN:")
        if any(m in output for m in ok_markers):
            return True, output
        if exit_code == 0 and output:
            return True, output
        return False, output or f"执行失败 (exit_code={exit_code})"
    except Exception as e:
        return False, str(e)


def _run_ps_script(script, elevated=False, timeout=60):
    """执行 PowerShell 脚本，返回 (success, output)
    elevated=True 时优先用直接 Popen（客户端已是管理员），
    若权限不足再回退到 ShellExecuteW 提权
    """
    CNW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
    BOM = b'\xef\xbb\xbf'
    if elevated:
        import tempfile
        pid = os.getpid()
        script_file = os.path.join(tempfile.gettempdir(), f"md_ps_{pid}.ps1")
        out_file = os.path.join(tempfile.gettempdir(), f"md_ps_{pid}_out.txt")
        wrapper_file = os.path.join(tempfile.gettempdir(), f"md_ps_{pid}_w.ps1")
        for fp in [out_file, script_file, wrapper_file]:
            try:
                os.remove(fp)
            except Exception:
                pass
        try:
            with open(script_file, "wb") as f:
                f.write(BOM)
                f.write(script.encode("utf-8"))

            # 方式1：直接 Popen（客户端已是管理员，mountvol 变更在同一进程树中持久化更可靠）
            try:
                proc = subprocess.Popen(
                    ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "RemoteSigned",
                     "-File", script_file],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    creationflags=CNW)
                stdout, stderr = proc.communicate(timeout=timeout)
                output = (stdout.decode("utf-8", errors="replace") or "") + \
                         (stderr.decode("utf-8", errors="replace") or "")
                output = output.strip()

                # 如果因权限被拒绝，回退到 ShellExecuteW
                if proc.returncode != 0 and ("denied" in output.lower() or
                                              "权限" in output or
                                              "access" in output.lower()):
                    return _run_ps_elevated(script, script_file, wrapper_file,
                                            out_file, BOM, timeout)

                ok_markers = ("DONE:", "HIDDEN:", "RESTORED:", "NO_DISKS:", "NO_HIDDEN:")
                if any(m in output for m in ok_markers):
                    return True, output
                if proc.returncode == 0 and output:
                    return True, output
                return False, output or f"执行失败 (exit_code={proc.returncode})"

            except PermissionError:
                return _run_ps_elevated(script, script_file, wrapper_file,
                                        out_file, BOM, timeout)

        except Exception as e:
            return False, str(e)
        finally:
            for fp in [script_file, wrapper_file, out_file]:
                try:
                    os.remove(fp)
                except Exception:
                    pass
    else:
        # 非提权模式：直接执行
        try:
            proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-Command", script],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                creationflags=CNW
            )
            stdout, stderr = proc.communicate(timeout=timeout)
            output = (stdout.decode("utf-8", errors="replace") or "") + \
                     (stderr.decode("utf-8", errors="replace") or "")
            return proc.returncode == 0, output.strip()
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            return False, f"执行超时 ({timeout}s)"
        except Exception as e:
            return False, str(e)


def hide_disks():
    """使所有非系统盘脱机（diskpart offline disk），磁盘管理中显示灰色"""
    return _run_ps_script(_PS_HIDE_DISKS, elevated=True)


def restore_disks():
    """使所有脱机的磁盘联机（diskpart online disk），恢复正常显示"""
    return _run_ps_script(_PS_RESTORE_DISKS, elevated=True)


# ============================================================
# Remote Commands (one-time fetch at login)
# ============================================================

def fetch_and_execute_commands(server, username, password, token=None):
    """登录时一次性拉取并执行待处理的远程命令，不再轮询
    返回值: dict, 包含 remount (bool) 等信号"""
    result = {"remount": False}
    try:
        if not token:
            enc_pwd, encrypted = _rsa_encrypt_password(server, password)
            r = requests.post(
                f"{server}/api/auth/login",
                json={"username": username, "password": enc_pwd, "encrypted": encrypted},
                timeout=10
            )
            if r.status_code != 200:
                return result
            data = r.json()
            if not data.get("success"):
                return result
            token = data.get("token", "")
            if not token:
                return result

        # 心跳上报（含磁盘隐藏状态），并检查是否需要重新挂载
        try:
            _cfg_dir_hb = os.path.join(
                os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "AlistDisk")
            _disk_hidden = os.path.exists(os.path.join(_cfg_dir_hb, "disks_hidden"))
            hb_resp = requests.post(
                f"{server}/api/auth/heartbeat",
                headers={"Authorization": f"Bearer {token}"},
                json={"disk_hidden": _disk_hidden},
                timeout=5
            )
            if hb_resp.status_code == 200:
                hb_data = hb_resp.json()
                if hb_data.get("remount"):
                    result["remount"] = True
        except Exception:
            pass

        # 拉取待执行命令
        r = requests.get(
            f"{server}/api/auth/commands",
            headers={"Authorization": f"Bearer {token}"},
            timeout=10
        )
        if r.status_code != 200:
            return result
        commands = r.json()
        if not isinstance(commands, list):
            return result

        for cmd in commands:
            cmd_id = cmd.get("id")
            cmd_type = cmd.get("command_type", "")
            if not cmd_id or not cmd_type:
                continue

            # 上报执行中
            _report_cmd_result(server, token, cmd_id, "executing", "正在执行...")

            # 检查本地当前磁盘隐藏状态，避免重复操作
            _cfg_dir_cmd = os.path.join(
                os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "AlistDisk")
            _currently_hidden = os.path.exists(os.path.join(_cfg_dir_cmd, "disks_hidden"))

            # 执行命令（仅在状态不同时才执行）
            if cmd_type == "hide_disks":
                if _currently_hidden:
                    ok, output = True, "磁盘已处于脱机状态，无需重复操作"
                else:
                    ok, output = hide_disks()
            elif cmd_type == "restore_disks":
                if not _currently_hidden:
                    ok, output = True, "磁盘已处于联机状态，无需重复操作"
                else:
                    ok, output = restore_disks()
            else:
                ok, output = False, f"未知命令类型: {cmd_type}"

            # 上报结果
            status = "done" if ok else "failed"
            _report_cmd_result(server, token, cmd_id, status, output)
            print(f"[Commands] {cmd_type} 执行{'成功' if ok else '失败'}: {output[:100]}")

            # 命令执行后立即重新检测磁盘状态并上报心跳
            try:
                _cfg_dir_hb = os.path.join(
                    os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "AlistDisk")
                _disk_hidden = os.path.exists(os.path.join(_cfg_dir_hb, "disks_hidden"))
                requests.post(
                    f"{server}/api/auth/heartbeat",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"disk_hidden": _disk_hidden},
                    timeout=5
                )
            except Exception:
                pass

        return result

    except Exception as e:
        print(f"[Commands] 获取/执行命令异常: {e}")
        return result


def _report_cmd_result(server, token, cmd_id, status, result):
    """上报命令执行结果"""
    try:
        requests.post(
            f"{server}/api/auth/commands/{cmd_id}/result",
            json={"status": status, "result": result},
            headers={"Authorization": f"Bearer {token}"},
            timeout=10
        )
    except Exception:
        pass


def _get_ignored_versions():
    """获取已忽略的版本列表（存储在本地配置文件旁）"""
    try:
        path = os.path.join(DATA_DIR, "ignored_versions.json")
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def _ignore_version(version):
    """记录忽略的版本"""
    try:
        path = os.path.join(DATA_DIR, "ignored_versions.json")
        ignored = _get_ignored_versions()
        ignored[version] = time.time()
        with open(path, "w", encoding="utf-8") as f:
            json.dump(ignored, f)
    except Exception:
        pass


def _is_version_ignored(version):
    """检查版本是否已被忽略（忽略7天内不再提示）"""
    ignored = _get_ignored_versions()
    ts = ignored.get(version, 0)
    if ts and time.time() - ts < 7 * 86400:
        return True
    return False


def _update_root():
    try:
        return _app_state.get("root")
    except Exception:
        return None


def _hidden_start(args):
    """完全隐藏地启动外部进程，避免出现黑色控制台窗口。"""
    cnw = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        subprocess.Popen(args, creationflags=cnw, close_fds=True)
    except Exception as e:
        print(f"[Update] 启动更新脚本失败: {e}")


def _update_mount_letters():
    """本客户端实际挂载的盘符（更新只释放这些，绝不扫描真实本地盘）。"""
    letters = set()
    try:
        _cfg = load_config()
    except Exception:
        _cfg = {}
    try:
        letters.add(sanitize_drive_letter(_cfg.get("drive") or "Z").rstrip(":").upper())
    except Exception:
        letters.add("Z")
    for _dd in (_cfg.get("drives") or []):
        _dl = _dd.get("drive_letter") if isinstance(_dd, dict) else _dd
        if _dl:
            try:
                letters.add(sanitize_drive_letter(_dl).rstrip(":").upper())
            except Exception:
                pass
    letters.add("Z")
    return " ".join(sorted(letters))


def _write_update_bat(current_exe, new_exe_path):
    """生成替换脚本（当前进程退出后替换 exe 并重启客户端）。返回 bat 路径。"""
    temp_dir = os.environ.get("TEMP", os.path.dirname(current_exe))
    bat_path = os.path.join(temp_dir, "alistdisk_update.bat")
    _esc_exe = current_exe.replace("^", "^^").replace("&", "^&").replace("|", "^|").replace("<", "^<").replace(">", "^>").replace("(", "^(").replace(")", "^)")
    _esc_new = new_exe_path.replace("^", "^^").replace("&", "^&").replace("|", "^|").replace("<", "^<").replace(">", "^>").replace("(", "^(").replace(")", "^)")
    _esc_basename = os.path.basename(current_exe).replace("^", "^^").replace("&", "^&").replace("|", "^|").replace("<", "^<").replace(">", "^>").replace("(", "^(").replace(")", "^)")
    _esc_dir = os.path.dirname(current_exe).replace("^", "^^").replace("&", "^&").replace("|", "^|").replace("<", "^<").replace(">", "^>").replace("(", "^(").replace(")", "^)")
    _mount_letters_str = _update_mount_letters()
    bat_content = f"""@echo off
setlocal
:: 清除 PyInstaller onefile 环境变量，防止新进程继承旧版本的 _MEI 临时目录
set _MEIPASS2=
set _MEIPASS=
set PYINSTALLER_BOOTLOADER_LD_LIBRARY_PATH=
set PYI_APPLICATION_HOME_DIR=
set PYTHONHOME=
set PYTHONPATH=
set PYTHONDONTWRITEBYTECODE=
set PYTHONNOUSERSITE=
set PYTHONSTARTUP=
set PYTHONINSPECT=
set PYTHONUNBUFFERED=

:: 等待旧进程完全退出（通过尝试重命名 exe 文件来判断锁是否释放）
set WAIT_COUNT=0
:WAIT_LOOP
ping -n 2 127.0.0.1 >nul
ren "{_esc_exe}" _update_test_9x8z_ >nul 2>&1 && (ren _update_test_9x8z_ "{_esc_basename}" >nul 2>&1 & goto COPY_STEP)
set /a WAIT_COUNT+=1
if %WAIT_COUNT% LSS 30 goto WAIT_LOOP

:COPY_STEP
:: 替换 exe 文件
set RETRY=0
:RETRY_LOOP
copy /y "{_esc_new}" "{_esc_exe}" >nul 2>&1
if %errorlevel%==0 goto VERIFY_STEP
set /a RETRY+=1
if %RETRY% LSS 10 (
    ping -n 3 127.0.0.1 >nul
    goto RETRY_LOOP
)
echo Update failed after 10 retries
del "{_esc_new}" 2>nul
del "%~f0" 2>nul
exit /b 1

:VERIFY_STEP
:: 校验新文件是否存在且大小合理
if not exist "{_esc_exe}" goto COPY_FAIL
for %%F in ("{_esc_exe}") do set NEW_SIZE=%%~zF
if %NEW_SIZE% LSS 1024000 goto COPY_FAIL
goto CLEANUP_STEP

:COPY_FAIL
echo New exe missing or too small
del "{_esc_new}" 2>nul
del "%~f0" 2>nul
exit /b 1

:CLEANUP_STEP
:: 等待文件系统落盘，并清理旧的 PyInstaller _MEI 临时目录
ping -n 3 127.0.0.1 >nul
for /d %%x in ("%TEMP%\\_MEI*") do rd /s /q "%%x" 2>nul

:: 仅释放本客户端自己的盘符（{_mount_letters_str}），严禁扫 Z..D 全部盘符——
:: 否则会误删真实本地盘（D:、E:…）的盘符，导致资源管理器里其它盘“被隐藏”（C 不在列表内故保留）。
:: 不在此处按名字强杀 rclone：客户端退出前已自行清理自己的 rclone，
:: 按名字全杀会误伤用户其它 rclone 任务。
for %%d in ({_mount_letters_str}) do mountvol %%d: /D >nul 2>&1
ping -n 2 127.0.0.1 >nul

:: 启动新版本（清空继承的 PyInstaller 环境，避免 _MEI 目录冲突）
start "" /d "{_esc_dir}" "{_esc_exe}" --auto
ping -n 4 127.0.0.1 >nul

:: 检查是否启动成功（用文件重定向而非管道：无控制台进程里管道会卡住 findstr）
tasklist /fi "IMAGENAME eq AlistDisk.exe" /fo csv /nh > "%TEMP%\\md_startchk.txt" 2>nul
find /i "AlistDisk.exe" "%TEMP%\\md_startchk.txt" >nul 2>&1
set START_OK=%errorlevel%
del "%TEMP%\\md_startchk.txt" 2>nul

:: 先清理临时文件再提示，避免提示环节异常导致残留
del "{_esc_new}" 2>nul
del "%~f0" 2>nul
if %START_OK% neq 0 msg * "AlistDisk 更新后未能启动，请手动下载安装包重新安装。"
exit /b 0
"""
    with open(bat_path, "w", encoding="gbk") as f:
        f.write(bat_content)
    return bat_path


def _launch_update_script(bat_path):
    """用 wscript 以隐藏窗口运行 bat：不出现任何黑色控制台框。"""
    vbs_path = os.path.splitext(bat_path)[0] + ".vbs"
    try:
        with open(vbs_path, "w", encoding="gbk") as f:
            f.write('Set sh = CreateObject("WScript.Shell")\r\n')
            f.write('sh.Run "cmd.exe /c ""' + bat_path + '""", 0, False\r\n')
            f.write('WScript.Sleep 8000\r\n')
            f.write('On Error Resume Next\r\n')
            f.write('CreateObject("Scripting.FileSystemObject").DeleteFile "' + vbs_path + '", True\r\n')
    except Exception as e:
        print(f"[Update] 生成启动脚本失败: {e}")
        return
    _hidden_start(["wscript.exe", "//nologo", vbs_path])


def _show_update_dialog(root, server, info):
    """弹出升级日志窗口：确认后带进度条下载，完成后自动替换并重启客户端。"""
    from tkinter import ttk

    new_version = info.get("version", "")
    changelog = (info.get("changelog") or "").strip() or "本次更新未提供说明。"
    filename = info.get("filename", "")
    download_url = info.get("download_url", "")
    expected_sha256 = (info.get("sha256") or "").lower()
    full_url = f"{server}{download_url}"

    win = tk.Toplevel(root)
    win.title("AlistDisk远程磁盘 · 版本更新")
    win.configure(bg="#F1F5F9")
    win.resizable(False, False)
    w, h = 580, 470
    try:
        px = root.winfo_rootx() + root.winfo_width() // 2 - w // 2
        py = root.winfo_rooty() + root.winfo_height() // 2 - h // 2
        win.geometry(f"{w}x{h}+{max(px, 0)}+{max(py, 0)}")
    except Exception:
        win.geometry(f"{w}x{h}")
    try:
        win.attributes("-topmost", True)
        win.lift()
        win.focus_force()
    except Exception:
        pass

    card = tk.Frame(win, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1)
    card.pack(fill="both", expand=True, padx=14, pady=14)

    tk.Label(card, text=f"发现新版本 {new_version}", bg="#FFFFFF", fg="#1E293B",
             font=("Microsoft YaHei UI", 13, "bold")).pack(anchor="w", padx=16, pady=(14, 2))
    tk.Label(card, text=f"当前版本 {CLIENT_VERSION}　·　更新完成后客户端会自动重启",
             bg="#FFFFFF", fg="#64748B", font=("Microsoft YaHei UI", 9)).pack(anchor="w", padx=16)

    tk.Label(card, text="升级内容", bg="#FFFFFF", fg="#1E293B",
             font=("Microsoft YaHei UI", 9, "bold")).pack(anchor="w", padx=16, pady=(12, 4))

    box = tk.Frame(card, bg="#FFFFFF")
    box.pack(fill="both", expand=True, padx=16)
    txt = tk.Text(box, height=10, wrap="word", bg="#F8FAFC", fg="#334155",
                  relief="solid", bd=1, font=("Microsoft YaHei UI", 9), padx=8, pady=6)
    sb = tk.Scrollbar(box, command=txt.yview, width=12)
    txt.configure(yscrollcommand=sb.set)
    txt.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    txt.insert("1.0", changelog)
    txt.configure(state="disabled")

    pbar = ttk.Progressbar(card, orient="horizontal", mode="determinate", maximum=100, value=0)
    pbar.pack(fill="x", padx=16, pady=(12, 2))
    stat = tk.Label(card, text="点击「立即更新」开始下载", bg="#FFFFFF", fg="#64748B",
                    font=("Microsoft YaHei UI", 9))
    stat.pack(anchor="w", padx=16)

    btns = tk.Frame(card, bg="#FFFFFF")
    btns.pack(fill="x", padx=16, pady=(10, 12))

    busy = {"on": False}

    def _fmt(mb):
        return f"{mb:.1f} MB"

    def _progress(done, total):
        pct = (done * 100.0 / total) if total else 0
        try:
            pbar.configure(value=pct)
        except Exception:
            pass
        try:
            stat.configure(text=f"正在下载 {_fmt(done / 1048576)} / {_fmt(total / 1048576)}（{pct:.0f}%）")
        except Exception:
            pass

    def _progress_unknown(done):
        try:
            pbar.configure(mode="indeterminate")
            pbar.step(5)
        except Exception:
            pass
        try:
            stat.configure(text=f"正在下载 {_fmt(done / 1048576)}")
        except Exception:
            pass

    def _fail(msg):
        busy["on"] = False
        try:
            pbar.configure(mode="determinate", value=0)
            stat.configure(text=f"下载失败：{msg}", fg="#DC2626")
            btn_ok.configure(state="normal", text="重试更新")
            btn_no.configure(state="normal")
        except Exception:
            pass

    def _finish(part_path):
        busy["on"] = True
        try:
            pbar.configure(value=100)
            stat.configure(text="下载完成，校验通过，正在重启客户端…", fg="#16A34A")
            btn_ok.configure(state="disabled")
            btn_no.configure(state="disabled")
            win.update_idletasks()
        except Exception:
            pass
        try:
            current_exe = sys.executable
            bat_path = _write_update_bat(current_exe, part_path)
            _launch_update_script(bat_path)
            print("[Update] 更新脚本已启动，正在重启...")
        except Exception as e:
            print(f"[Update] 启动更新脚本异常: {e}")
            _fail(str(e))
            return
        try:
            _kill_own_rclone()
        except Exception:
            pass
        try:
            if os.path.exists(PID_FILE):
                os.remove(PID_FILE)
        except Exception:
            pass
        try:
            win.destroy()
        except Exception:
            pass
        os._exit(0)

    def _download():
        import hashlib
        part_path = os.path.join(os.environ.get("TEMP", os.path.dirname(sys.executable)),
                                 filename + ".new")
        try:
            with requests.get(full_url, stream=True, timeout=(10, 180)) as r:
                if r.status_code != 200:
                    root.after(0, _fail, f"HTTP {r.status_code}")
                    return
                try:
                    total = int(r.headers.get("Content-Length") or 0)
                except Exception:
                    total = 0
                done = 0
                with open(part_path, "wb") as f:
                    for chunk in r.iter_content(chunk_size=65536):
                        if not chunk:
                            continue
                        f.write(chunk)
                        done += len(chunk)
                        if total:
                            root.after(0, _progress, done, total)
                        else:
                            root.after(0, _progress_unknown, done)
            if not os.path.exists(part_path) or os.path.getsize(part_path) < 1024:
                root.after(0, _fail, "下载文件异常")
                return
            if expected_sha256:
                h = hashlib.sha256()
                with open(part_path, "rb") as f:
                    for chunk in iter(lambda: f.read(1048576), b""):
                        h.update(chunk)
                actual = h.hexdigest().lower()
                if actual != expected_sha256:
                    try:
                        os.remove(part_path)
                    except Exception:
                        pass
                    root.after(0, _fail, "文件校验失败（可能被篡改），已取消更新")
                    return
            root.after(0, _finish, part_path)
        except Exception as e:
            root.after(0, _fail, str(e))

    def _begin():
        if busy["on"]:
            return
        busy["on"] = True
        try:
            btn_ok.configure(state="disabled", text="下载中…")
            btn_no.configure(state="disabled")
            stat.configure(text="准备下载…", fg="#64748B")
        except Exception:
            pass
        threading.Thread(target=_download, daemon=True, name="update-download").start()

    def _cancel():
        if busy["on"]:
            return
        try:
            _ignore_version(new_version)
        except Exception:
            pass
        try:
            win.destroy()
        except Exception:
            pass

    btn_ok = tk.Button(btns, text="立即更新", bg="#2563EB", fg="white", bd=0,
                       font=("Microsoft YaHei UI", 9, "bold"), padx=20, pady=6,
                       activebackground="#1D4ED8", activeforeground="white",
                       command=_begin)
    btn_no = tk.Button(btns, text="以后再说", bg="#E2E8F0", fg="#334155", bd=0,
                       font=("Microsoft YaHei UI", 9), padx=20, pady=6,
                       command=_cancel)
    btn_ok.pack(side="right", padx=(8, 0))
    btn_no.pack(side="right")

    win.protocol("WM_DELETE_WINDOW", _cancel)


def check_and_apply_update(server):
    """检查更新：弹出版本日志窗口，确认后带进度条下载，完成后自动重启客户端。"""
    if not IS_FROZEN:
        return
    try:
        r = requests.get(
            f"{server}/api/auth/check-update?type=client&current_version={CLIENT_VERSION}",
            timeout=10
        )
        if r.status_code != 200:
            return
        info = r.json()
        if not info.get("update"):
            return
        new_version = info.get("version", "")
        if not new_version:
            return
        try:
            _cur = tuple(int(x) for x in CLIENT_VERSION.split("."))
            _new = tuple(int(x) for x in new_version.split("."))
            if _new <= _cur:
                return
        except (ValueError, IndexError):
            return

        download_url = info.get("download_url", "")
        filename = info.get("filename", "")
        if not download_url or not filename:
            return
        if not download_url.startswith("/") or "//" in download_url:
            print(f"[Update] 拒绝可疑下载地址: {download_url}")
            return

        if _is_version_ignored(new_version):
            print(f"[Update] 版本 {new_version} 已被用户忽略，跳过提示")
            return

        print(f"[Update] 发现新版本: {new_version} (当前: {CLIENT_VERSION})")
        root = _update_root()
        if root is None:
            print("[Update] 当前无主窗口，跳过本次更新提示")
            return
        root.after(0, lambda: _show_update_dialog(root, server, info))

    except Exception as e:
        print(f"[Update] 更新检查异常: {e}")


# 文件日志相关函数... (already inserted above)

# ============================================================
# Z盘文件操作日志监控 (watchdog文件事件 + Recent打开追踪 + 剪贴板复制追踪)
# ============================================================

_file_log_queue = queue.Queue()
_file_log_observer = None
_all_file_log_observers = []
_toast_queue = queue.Queue()
_toast_root = None


def _show_notification_toast(parent, title, content, duration=5):
    """右下角通知弹窗，与首次登录成功弹窗风格一致"""
    try:
        popup = tk.Toplevel(parent)
        popup.overrideredirect(True)
        popup.attributes("-topmost", True)
        popup.configure(bg=C_CARD)
        popup.update_idletasks()
        w, h = 320, 140
        sw = popup.winfo_screenwidth()
        sh = popup.winfo_screenheight()
        x = sw - w - 16
        y = sh - h - 60
        popup.geometry(f"{w}x{h}+{x}+{y}")

        top_frame = tk.Frame(popup, bg=C_CARD)
        top_frame.pack(fill="x")
        tk.Label(top_frame, text="ALISTDISK", bg=C_CARD, fg=C_PRIMARY,
                 font=("Segoe UI", 14, "bold")).pack(side="left", padx=(16, 0), pady=(12, 0))
        close_lbl = tk.Label(top_frame, text=" \u2716 ", bg=C_CARD, fg="#94A3B8",
                             font=("Segoe UI", 10), cursor="hand2")
        close_lbl.pack(side="right", padx=(0, 8), pady=(12, 0))
        close_lbl.bind("<Button-1>", lambda e: popup.destroy() if popup.winfo_exists() else None)

        tk.Label(popup, text=title, bg=C_CARD, fg="#1E293B",
                 font=("Microsoft YaHei UI", 10, "bold"), anchor="w").pack(fill="x", padx=(16, 16), pady=(4, 0))
        tk.Label(popup, text=content[:80], bg=C_CARD, fg="#475569",
                 font=("Microsoft YaHei UI", 9), anchor="w", wraplength=280, justify="left").pack(fill="x", padx=(16, 16), pady=(2, 12))

        duration_ms = max(1000, int(duration) * 1000)
        popup.after(duration_ms, lambda: popup.destroy() if popup.winfo_exists() else None)
    except Exception:
        pass



def _get_clipboard_files():
    """获取剪贴板中的文件路径列表（使用 tkinter 替代 ctypes API，避免杀软误报）"""
    try:
        import tkinter as _tk
        tmp_root = _tk._default_root or _tk.Tk()
        tmp_root.withdraw()
        clip_text = tmp_root.clipboard_get()
        lines = clip_text.strip().split('\n')
        files = []
        for line in lines:
            line = line.strip()
            if line and len(line) > 2 and line[1] == ':' and os.path.exists(line):
                files.append(line)
        return files
    except Exception:
        return []


def _resolve_lnk_target(lnk_path, drive_letter):
    """读取 .lnk 目标路径。优先用 COM（可解析绝大多数 .lnk，含仅存于 IDList 的路径），
    失败或目标不在本盘时退回二进制扫描。仅返回本盘（drive_letter）路径，避免误记其它盘。"""
    try:
        import win32com.client
        sh = win32com.client.Dispatch("WScript.Shell")
        tp = sh.CreateShortcut(lnk_path).TargetPath
        if tp and len(tp) >= 2 and tp[1] == ':' and tp[0:2].upper() == (drive_letter.upper() + ':'):
            return tp
    except Exception:
        pass
    try:
        with open(lnk_path, 'rb') as f:
            data = f.read(8192)
        marker = f'{drive_letter}:\\'.encode('utf-16-le')
        idx = data.find(marker)
        if idx < 0:
            return None
        end = data.find(b'\x00\x00', idx + 6)
        if end < 0:
            end = min(idx + 520, len(data))
        path = data[idx:end].decode('utf-16-le', errors='ignore').rstrip('\x00')
        return path if len(path) > 3 else None
    except Exception:
        return None


def _is_temp_file(path):
    """判断路径是否为 Office/Windows 缓存文件，不应记录到文件日志。"""
    if not path:
        return False
    name = os.path.basename(path)
    lower_name = name.lower()
    # Office 锁定文件：~$文件名.xlsx
    if name.startswith("~$"):
        return True
    # Office/Windows 临时文件 *.tmp
    if lower_name.endswith(".tmp"):
        return True
    # Office 自动保存缓存：文件名~随机后缀.tmp
    if "~" in name and lower_name.endswith(".tmp"):
        return True
    return False


class ZDriveLogHandler(FileSystemEventHandler):
    """Z盘文件系统事件：新建、修改、删除、重命名、移动出"""
    def __init__(self, log_queue, drive_letter='Z'):
        self._queue = log_queue
        self._drive = drive_letter.upper()
        self._start_time = time.time()
        self._last_mod = {}
        # 真实变动基线：path -> (mtime, size)。modified 事件只记录确有变化的文件，
        # 过滤 rclone/WinFsp 目录缓存过期重校验时对整目录批量发出的假 modified
        # （表现为同一秒内根目录所有文件被全量误记为"修改"，2026-10-28）。
        self._seen_state = {}
        # 学习期：默认 9s，仅用于让 rclone 完成初始枚举并建立基线集合。
        # 学习期内出现的路径一律视为“已存在”，不记为“新建”。
        # 学习期结束后完全依靠文件 mtime 判定“新建”，不再用长冷却吞事件，
        # 因此挂载扫描基本结束后约 9s 即可安全放开“新建”记录。
        self._cooldown = 9
        # 说明：原 _mtime_old_threshold（"mtime 距今超过 9 秒即视为老文件"）已由
        # 下面的 _mount_time 判定取代，不再保留该属性。
        self._baseline_paths = set()   # 已存在文件基线（初始化阶段收集）
        # 目录“第一次见到”的时间表：用来区分“整树懒加载枚举出的老文件”和
        # “真的新拖进来的文件/文件夹”。只有父目录早就稳定见过（>60s）且不在
        # 启动静默期时，mtime 老的条目才算真新增（2026-12-10 拖入文件夹无日志）
        self._dir_seen_at = {drive_letter.upper() + ":\\": 0.0}
        try:
            _qs = float(os.environ.get("ALISTDISK_QUIET_SEC", "180"))
        except Exception:
            _qs = 180.0
        self._quiet_until = time.time() + _qs
        self._created_recently = {}
        self._size_cache = {}
        # 挂载时刻：只有 mtime 晚于此刻的文件才是"挂载后新建"，用于彻底屏蔽
        # 首次全量枚举把盘上已有文件记成"新建/修改"（初始全量记录）。
        self._mount_time = time.time()
        # 延迟删除窗口：Office 保存常表现为“删除原文件→临时文件重命名为原文件”，
        # 若在短时间内原路径重新出现，则把原“删除”改记为“修改”。
        self._pending_deletes = {}
        self._pending_delete_window = 5.0
        # 已落地删除的短期记忆：用于把“同目录删掉 A、又出现同尺寸 B”识别为重命名。
        # Windows 网络盘 inode 不稳定，watchdog 的 moved 事件基本不触发（2026-12-09）。
        self._recent_deleted = {}
        # 整文件夹删除聚合：删目录只记目录本身，子项不逐条记录。
        # 子项的删除请求比父目录先到（资源管理器自底向上删），先入短暂缓冲，
        # 父目录删除登记时统一撤销其下子项记录（2026-12-10 用户要求）。
        self._pending_proxy_deletes = []
        self._deleted_dirs = {}
        # 待落地“修改”：网络盘写完文件后 mtime/size 会延迟抖动，同一次保存常被读成两次变化
        # （实测一次编辑记两条“修改”，第一条大小还是旧的）。静置 8 秒再落地，
        # 期间的连续变动合并成一条，用最后一次读到的真实大小（2026-12-10）。
        self._pending_modifies = {}
        self._modify_settle = 8.0
        # 路径类型缓存：created/modified 时记录真实类型，deleted/moved 时复用，
        # 避免网络盘在路径消失后 event.is_directory 不可靠。
        self._path_type_cache = {}
        self._path_type_cache_max = 5000
        self._path_type_cache_ttl = 3600
        # 目录操作史：记录 recent 目录级 moved/deleted/created，
        # 用于抑制目录操作后的子文件级抖动事件。
        self._dir_ops = []  # [(dir_path_lower, timestamp, op_type), ...]
        self._dir_op_window = 3.0
        # ============ 1.16.83 目录差异扫描模型 ============
        # 结论：watchdog 对 rclone/WinFsp 挂载盘的事件类型不可信（延迟 30s+、
        # created/modified 互相错报、目录与子项互相覆盖），在其上继续打补丁只会
        # 越修越乱（2026-12-10 连续 6 轮实测失败）。
        # 改为：事件只当“这个目录脏了”的触发器，真正的类型判定由“目录快照 diff”决定，
        # 判定完全确定：名字新出现=新建、消失=删除、mtime/size 变=修改、一消失一出现且
        # 同尺寸=重命名。启动时先全量建基线（不产生任何日志），之后只记变化。
        self._dir_snap = {}          # dir_lower -> {name: (mtime, size, is_dir)}
        self._dir_real = {}          # dir_lower -> 原始大小写路径（日志里必须保留原样）
        self._dirty = set()          # 待重扫目录（小写）
        self._mod_pending = {}       # path -> {'first','last','size','dir'}
        self._modify_merge = 30.0    # 同一文件 20 秒内的多次变化合并成一条“修改”
        self._created_recently_lc = {}   # path_lower -> 时间（新建 60 秒内抑制“修改”）
        self._created_size_lc = {}       # path_lower -> 新建时大小（区分上传抖动与真编辑）
        self._pushed_recent = {}         # (类型,路径,目标) -> 时间：双通道同源去重
        self._last_mod_push = {}         # path_lower -> 最近一次"修改"落地时间
        self._deleted_since = {}         # (dir_lower, name) -> 时间（代理删除后缓存滞后的标记）
        self._baseline_done = 0.0
        self._last_full_scan = 0.0
        self._snap_max_dirs = 8000
        try:
            root = drive_letter + ":\\"
            if os.path.isdir(root):
                for item in os.listdir(root):
                    self._baseline_paths.add(os.path.join(root, item))
        except Exception:
            pass

    def _update_size_cache(self, path, size):
        """缓存最近文件大小，删除/移动时仍能上报原大小。"""
        if not path:
            return
        now = time.time()
        self._size_cache[path] = (size, now)
        if len(self._size_cache) > 1000:
            cutoff = now - 3600
            self._size_cache = {k: v for k, v in self._size_cache.items() if v[1] > cutoff}

    def _get_size(self, path):
        try:
            if path and os.path.isfile(path):
                sz = os.path.getsize(path)
                self._update_size_cache(path, sz)
                return sz
        except Exception:
            pass
        return 0

    def _get_cached_size(self, path):
        size, _ = self._size_cache.get(path, (0, 0))
        return size

    # ---------- 目录级去重辅助 ----------
    def _is_dir_path(self, path, event=None):
        """综合判断路径是否为目录：优先缓存/事件标记，再探测文件系统。"""
        if not path:
            return False
        key = path.lower()
        cached = self._path_type_cache.get(key)
        if cached is not None:
            return cached[0]
        if event and getattr(event, "is_directory", False):
            return True
        try:
            if os.path.isdir(path):
                return True
        except Exception:
            pass
        return False

    def _record_path_type(self, path, is_dir):
        if not path:
            return
        self._path_type_cache[path.lower()] = (is_dir, time.time())
        if len(self._path_type_cache) > self._path_type_cache_max:
            now = time.time()
            self._path_type_cache = {
                k: v for k, v in self._path_type_cache.items()
                if v[1] > now - self._path_type_cache_ttl
            }
            # 若 TTL 清理后仍超限，截断一半
            if len(self._path_type_cache) > self._path_type_cache_max // 2:
                self._path_type_cache = dict(list(self._path_type_cache.items())[-self._path_type_cache_max // 2:])

    def _record_dir_op(self, dir_path, op_type):
        """记录一次目录级操作，用于抑制后续子文件抖动。"""
        if not dir_path:
            return
        now = time.time()
        self._dir_ops.append((dir_path.lower(), now, op_type))
        cutoff = now - self._dir_op_window
        self._dir_ops = [(p, t, o) for p, t, o in self._dir_ops if t > cutoff]

    def _is_under_recent_dir_op(self, path):
        """判断路径是否处于最近某次目录级 moved/deleted/created 操作的【子树】内。
        注意：目录本身（path == dir_path）不属于子树，不应被抑制。"""
        if not path:
            return False
        now = time.time()
        path_l = path.lower()
        for dir_path, ts, _ in self._dir_ops:
            if now - ts > self._dir_op_window:
                continue
            # 必须是 dir_path 的直属或间接子项
            if path_l.startswith(dir_path + os.sep):
                return True
        return False

    def _put_log(self, entry):
        """将日志条目放入队列，并做上限保护。"""
        self._queue.put(entry)
        if self._queue.qsize() > 2000:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                pass

    def _push(self, event_type, src, dest="", is_dir=False, file_size=0, ts=None):
        # 最后一道过滤，防止临时文件从任何分支漏入队列
        if _is_temp_file(src) or _is_temp_file(dest):
            return
        if event_type == '新建':
            self._created_size_lc[src.lower()] = file_size
            if len(self._created_size_lc) > 1200:
                self._created_size_lc.clear()
        # watchdog 轮询与目录快照 diff 是两条独立通道，同一操作可能各报一次且间隔
        # 超过服务端判重窗口：客户端按(类型+路径+目标)60 秒权威去重（2026-12-11）。
        _now = time.time()
        if event_type in ('新建', '删除', '重命名', '移动出'):
            _k = (event_type, src.lower(), (dest or '').lower())
            if _now - self._pushed_recent.get(_k, 0) < 60:
                return
            self._pushed_recent[_k] = _now
            if len(self._pushed_recent) > 2000:
                self._pushed_recent = {k: v for k, v in self._pushed_recent.items() if _now - v < 120}
        if event_type == '修改':
            if _now - self._last_mod_push.get(src.lower(), 0) < 45:
                return
            self._last_mod_push[src.lower()] = _now
        self._put_log({
            "event_type": event_type, "path": src,
            "dest_path": dest or "", "is_dir": is_dir,
            "file_size": file_size, "timestamp": ts or time.time(),
            "drive_letter": self._drive
        })

    def _flush_pending_modifies(self, now):
        """把静置够久的“修改”落地为一条日志（合并同一保存动作的抖动）。"""
        for p, info in list(self._pending_modifies.items()):
            if now - info['last'] < self._modify_settle:
                continue
            # pop 的返回值必须判断：定时冲刷线程与事件线程会并发进入这里，
            # 同一路径只能由抢到的那一方落地，否则一次保存记两条“修改”。
            if self._pending_modifies.pop(p, None) is None:
                continue
            self._mod_pending.pop(p, None)
            try:
                if not os.path.exists(p):
                    continue
                _sz = self._get_size(p)
            except Exception:
                _sz = 0
            self._push('修改', p, is_dir=False, file_size=_sz or info['size'], ts=info['first'])

    def _flush_modify_for(self, p):
        """删除落地前先把该路径静置中的"修改"落地，避免修改后很快删除整条丢失。"""
        info = self._pending_modifies.pop(p, None)
        info2 = self._mod_pending.pop(p, None)
        info = info or info2
        if info:
            self._push('修改', p, is_dir=False, file_size=info.get('size', 0), ts=info['first'])

    def _under_deleted_dir(self, q, now):
        """路径是否位于近期已整体删除的目录之下（是则不单独记日志）。"""
        ql = q.lower()
        for d, t in list(self._deleted_dirs.items()):
            if now - t > 180:
                self._deleted_dirs.pop(d, None)
                continue
            if ql.startswith(d + "\\"):
                return True
        return False

    def _register_deleted_dir(self, q, now):
        """登记整文件夹删除，并撤销其下子项尚未落地的删除记录。"""
        ql = q.lower()
        self._deleted_dirs[ql] = now
        for p in list(self._pending_deletes.keys()):
            if p.lower().startswith(ql + "\\"):
                self._pending_deletes.pop(p, None)
        for p in list(self._recent_deleted.keys()):
            if p.lower().startswith(ql + "\\"):
                self._recent_deleted.pop(p, None)
        self._pending_proxy_deletes = [e for e in self._pending_proxy_deletes
                                       if not e[1].lower().startswith(ql + "\\")]
        for _pm in [k for k in list(self._pending_modifies.keys()) + list(self._mod_pending.keys())
                    if k.lower().startswith(ql + "\\")]:
            self._flush_modify_for(_pm)

    def _flush_proxy_deletes(self, now):
        """缓冲到期的删除落地；整文件夹删除的子项在登记时已被撤销。"""
        due = [e for e in self._pending_proxy_deletes if e[0] <= now]
        if not due:
            return
        self._pending_proxy_deletes = [e for e in self._pending_proxy_deletes
                                       if e[0] > now]
        for _, q, info in due:
            if self._under_deleted_dir(q, now):
                continue
            self._flush_modify_for(q)
            self._emit('删除', q, info)

    def _flush_pending_deletes(self, now):
        """将超过延迟窗口的待处理删除落地为'删除'日志（落地前二次确认确实消失）。"""
        cutoff = now - self._pending_delete_window
        expired = [p for p, info in self._pending_deletes.items() if info["time"] < cutoff]
        for p in expired:
            # 并发场景下另一个线程可能已经把它 pop 掉，这里拿到 None 就跳过，
            # 以前直接 pop 会抛 KeyError，异常被上层吞掉连带丢弃当前文件事件
            # （2026-12-10 实测：整条“新建”日志因为这个 KeyError 消失）。
            info = self._pending_deletes.pop(p, None)
            if info is None:
                continue
            # 重校验风暴中 WinFsp 可能对仍存在的路径发出假删除通知（2026-10-29），
            # 落地前确认路径确实消失；仍在则撤销删除并恢复基线，避免假"删除"日志。
            try:
                still_there = os.path.exists(p)
            except Exception:
                still_there = False
            if still_there:
                try:
                    _mt = os.path.getmtime(p)
                except Exception:
                    _mt = 0
                self._seen_state[p] = (_mt, self._get_size(p))
                continue
            # 整文件夹删除：子项不单独记；目录落地时登记并撤销其下子项
            if self._under_deleted_dir(p, now):
                continue
            if info["is_dir"]:
                self._register_deleted_dir(p, now)
            # 记录“刚落地删除”的路径，供 created 时识别为重命名（60 秒窗口）
            self._recent_deleted[p] = {'time': now, 'size': info["size"],
                                      'mtime': info.get("mtime", 0),
                                      'is_dir': info["is_dir"]}
            if len(self._recent_deleted) > 2000:
                self._recent_deleted = {k: v for k, v in self._recent_deleted.items()
                                        if now - v.get('time', 0) < 60}
            # 路径确实已消失：清掉它的各类缓存。否则删除后重建同名文件/目录时，
            # 会被旧基线当成“老文件重现”或“修改”吞掉（2026-12-10 实测：
            # 删掉 A 目录重新建，日志一条没有；重建同名文件被记成“修改”）。
            self._baseline_paths.discard(p)
            self._seen_state.pop(p, None)
            self._size_cache.pop(p, None)
            self._created_recently.pop(p, None)
            self._last_mod.pop(p, None)
            self._flush_modify_for(p)
            self._push('删除', p, is_dir=info["is_dir"], file_size=info["size"])

    def _match_rename_candidate(self, new_path, now):
        """找同目录、同尺寸、15 秒内刚消失的旧文件，用于把“删 A + 现 B”合并为重命名。"""
        try:
            parent = os.path.dirname(new_path).lower()
            new_sz = self._get_size(new_path)
        except Exception:
            return None
        if not new_sz:
            return None
        cands = list(self._pending_deletes.items())
        cands += [(k, v) for k, v in list(self._recent_deleted.items())
                  if k not in self._pending_deletes]
        for old, info in cands:
            if info.get("is_dir") or not info.get("size"):
                continue
            if old.lower() == new_path.lower():
                # 同一路径“删除→重现”是轮询抖动，不是重命名（必须先排除，
                # 否则会把全盘重扫记成上万条假“重命名”，2026-12-09）
                continue
            if now - info.get("time", now) > 60:
                continue
            try:
                if os.path.exists(old):
                    # 旧路径仍然存在：说明这条“删除”只是轮询假报，不能当作改名来源
                    continue
            except Exception:
                pass
            if info["size"] == new_sz and os.path.dirname(old).lower() == parent:
                self._pending_deletes.pop(old, None)
                self._recent_deleted.pop(old, None)
                return old
        return None

    @staticmethod
    def _norm_path(p):
        """去掉路径末尾多余的 \\ 或 /（盘根 X:\\ 保留）。

        目录删除事件在不同驱动下会给出“带尾斜杠”和“不带”两种写法，
        不归一化就会变成两个不同的 key：日志里同一目录记两条删除、
        _pending_deletes 也各存一份（2026-12-10 实测删目录出现 4 条删除日志）。
        """
        if not p:
            return p
        q = p.rstrip("\\/")
        if len(q) == 2 and q[1] == ":":
            return q + "\\"
        return q

    # ================= 目录快照 diff 模型（1.16.83） =================
    def _note_paths(self, event):
        """事件只用于标记“相关目录需要重扫”，完全不信任 event_type。"""
        try:
            for p in (getattr(event, 'src_path', None), getattr(event, 'dest_path', None)):
                if not p:
                    continue
                try:
                    q = ZDriveLogHandler._norm_path(p)
                except Exception:
                    q = p
                if not q or len(q) < 2 or q[1] != ':':
                    continue
                if '\\' in q:
                    d = q.rsplit('\\', 1)[0]
                else:
                    d = q
                try:
                    d = ZDriveLogHandler._norm_path(d)
                except Exception:
                    pass
                if d and len(d) >= 2 and d[1] == ':':
                    # 保留原始大小写：日志路径、目录真实名都靠它
                    self._dirty.add(d)
        except Exception:
            pass

    def _snapshot_dir(self, d):
        """列出一个目录的直接子项快照。失败返回 None（绝不当成空目录！）。"""
        out = {}
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        nm = e.name
                    except Exception:
                        continue
                    if not nm or _is_temp_file(nm):
                        continue
                    try:
                        st = e.stat(follow_symlinks=False)
                    except Exception:
                        continue
                    try:
                        isd = e.is_dir(follow_symlinks=False)
                    except Exception:
                        isd = False
                    try:
                        out[nm] = (float(st.st_mtime), 0 if isd else int(st.st_size), 1 if isd else 0)
                    except Exception:
                        continue
        except Exception:
            return None
        return out

    def _build_baseline(self):
        """启动时全量建立目录快照基线（不产生任何日志）。"""
        root = self._drive + ":\\"
        stack = [root]
        n = 0
        while stack and n < self._snap_max_dirs:
            d = stack.pop()
            snap = self._snapshot_dir(d)
            if snap is None:
                continue
            self._dir_snap[d.lower()] = snap
            self._dir_real[d.lower()] = d
            n += 1
            for nm, (_mt, _sz, isd) in snap.items():
                if isd:
                    stack.append(os.path.join(d, nm))
        self._baseline_done = time.time()
        logging.info(f"[FileLog] 基线建立完成: {len(self._dir_snap)} 个目录 / {n} 次列举")

    def _emit(self, event_type, path, info, dest="", dest_info=None):
        if not path:
            return
        mt, sz, isd = info
        is_dir = bool(isd)
        if event_type == '新建':
            self._created_recently_lc[path.lower()] = time.time()
            if len(self._created_recently_lc) > 800:
                _now = time.time()
                self._created_recently_lc = {k: v for k, v in self._created_recently_lc.items()
                                             if _now - v < 120}
        self._update_size_cache(path, sz)
        self._push(event_type, path, dest=dest, is_dir=is_dir, file_size=sz)

    def _emit_modify(self, path, info, now):
        """真实修改：45 秒内同一文件合并一条，新建 60 秒内的变化视为上传抖动。"""
        _lc = path.lower()
        _c = self._created_recently_lc.get(_lc)
        if _c and now - _c < 40 and info[1] == self._created_size_lc.get(_lc, info[1]):
            # 新建后短时间且大小未变 = 上传完成后 AList 重写目录项的抖动；
            # 大小变了就是真编辑，必须记“修改”（2026-12-11 实测修复）
            return
        if now - self._last_mod_push.get(_lc, 0) < 45:
            # 同一次编辑的 mtime 抖动会在落地后再次进入合并队列：45 秒内不重复记
            return
        _pm = self._mod_pending.get(path)
        if _pm:
            # 仅大小变化才刷新合并窗口：网络盘 mtime 抖动会让"last"永远更新、
            # 合并窗口永不收敛，修改日志被无限推迟（2026-12-11 实测修复）
            if info[1] != _pm['size']:
                _pm['last'] = now
                _pm['size'] = info[1]
        else:
            self._mod_pending[path] = {'first': now, 'last': now, 'size': info[1]}

    def _flush_mod_pending(self, now):
        for p in list(self._mod_pending.keys()):
            info = self._mod_pending.get(p)
            if not info or now - info['last'] < self._modify_merge:
                continue
            if self._mod_pending.pop(p, None) is None:
                continue
            self._pending_modifies.pop(p, None)
            try:
                if not os.path.isfile(p):
                    continue
            except Exception:
                continue
            self._push('修改', p, is_dir=False, file_size=info['size'], ts=info['first'])

    def _emit_new_tree(self, d, now, depth=0):
        """新出现的目录：把它（及子目录）里的所有条目都记“新建”，
        这样“拖入一个文件夹”才会留下 目录+子文件 的完整记录。"""
        if depth > 6:
            return
        snap = self._snapshot_dir(d)
        if snap is None:
            return
        self._dir_snap[d.lower()] = snap
        self._dir_real[d.lower()] = d
        for nm, info in snap.items():
            p = os.path.join(d, nm)
            self._emit('新建', p, info)
            if info[2]:
                self._emit_new_tree(p, now, depth + 1)

    def _diff_dir(self, d, now, treat_as_new_dir=False):
        dl = d.lower()
        real = self._dir_real.get(dl, d)
        old = self._dir_snap.get(dl)
        new = self._snapshot_dir(real)
        if new is None:
            return
        if old is None:
            self._dir_snap[dl] = new
            self._dir_real[dl] = real
            if treat_as_new_dir:
                for nm, info in new.items():
                    p = os.path.join(real, nm)
                    self._emit('新建', p, info)
                    if info[2]:
                        self._emit_new_tree(p, now)
            return
        added = [n for n in new if n not in old]
        removed = [n for n in old if n not in new]
        # 重命名配对：同目录内 一消失一出现 且 尺寸/类型一致
        ren = []
        for r in list(removed):
            if old[r][1] <= 0 and not old[r][2]:
                continue
            cand = [a for a in added
                    if new[a][1] == old[r][1] and new[a][2] == old[r][2]]
            if len(cand) == 1:
                a = cand[0]
                ren.append((r, a))
                removed.remove(r)
                added.remove(a)
        self._dir_snap[dl] = new
        for a in added:
            _k = (dl, a.lower())
            _dt = self._deleted_since.get(_k)
            if _dt is not None:
                if now - _dt[0] < 40 and new[a][0] == _dt[1] and new[a][1] == _dt[2]:
                    # 与删除前完全一致 → rclone 目录缓存滞后，不是重建
                    continue
                self._deleted_since.pop(_k, None)
            p = os.path.join(real, a)
            if self._created_recently_lc.get(p.lower()) and now - self._created_recently_lc[p.lower()] < 30:
                continue
            self._emit('新建', p, new[a])
            if new[a][2]:
                self._emit_new_tree(p, now)
        for r in removed:
            p = os.path.join(real, r)
            _k = (dl, r.lower())
            if _k in self._deleted_since:
                self._deleted_since.pop(_k, None)
                continue
            if self._created_recently_lc.get(p.lower()) and now - self._created_recently_lc[p.lower()] < 30:
                # 新建后很快被真删：路径确实消失则仍要记删除；仍在盘上才是缓存抖动
                try:
                    if os.path.exists(p):
                        continue
                except Exception:
                    pass
            if self._under_deleted_dir(p, now):
                continue
            if old[r][2]:
                self._register_deleted_dir(p, now)
            self._pending_proxy_deletes.append((now + 3.0, p, old[r]))
            if old[r][2]:
                # 目录被删：清掉它的整棵子快照，避免内存膨胀/复活误判
                _pl = p.lower()
                for k in [k for k in self._dir_snap.keys() if k.startswith(_pl + '\\')]:
                    self._dir_snap.pop(k, None)
                    self._dir_real.pop(k, None)
                self._dir_snap.pop(_pl, None)
                self._dir_real.pop(_pl, None)
        for r, a in ren:
            self._emit('重命名', os.path.join(real, r), old[r], dest=os.path.join(real, a), dest_info=new[a])
        for n in new:
            if n in old and n not in added:
                _omt, _osz, _od = old[n]
                _nmt, _nsz, _nd = new[n]
                if _nd:
                    continue
                if _nmt != _omt or _nsz != _osz:
                    self._emit_modify(os.path.join(real, n), new[n], now)

    def force_delete(self, p, now=None):
        """代理删除成功后的即时登记：立刻落“删除”日志并同步目录快照。
        AList 侧删除不会让 rclone 的目录缓存立即失效，只靠 diff 会漏记/延迟。"""
        now = now or time.time()
        try:
            q = ZDriveLogHandler._norm_path(p)
        except Exception:
            q = p
        if not q or len(q) < 3:
            return
        d = q.rsplit('\\', 1)[0]
        if len(d) == 2 and d[1] == ':':
            d = d + '\\'
        dl = d.lower()
        snap = self._dir_snap.get(dl)
        name = q.rsplit('\\', 1)[-1]
        info = snap.pop(name, None) if snap is not None else None
        if info is None:
            # 快照里没有：用类型缓存/大小缓存兜底
            _is_dir = False
            try:
                _t = self._path_type_cache.get(q.lower())
                _is_dir = bool(_t and _t[0])
            except Exception:
                _is_dir = False
            info = (0, self._get_cached_size(q), 1 if _is_dir else 0)
        # 代理删除成功是权威证据：不受"新建 30 秒内抑制抖动"规则影响，
        # 否则新建后很快删除的文件夹/文件会整条丢失删除日志（2026-12-11 实测修复）。
        self._created_recently_lc.pop(q.lower(), None)
        if not self._under_deleted_dir(q, now):
            self._pending_proxy_deletes.append((now + 3.0, q, info))
        try:
            # 记录删除前的 mtime/size：rclone 目录缓存过期前还会把这个名字列出来，
            # 只有“同名且 mtime/size 与删除前一模一样”才是缓存滞后，否则是用户重建。
            self._deleted_since[(dl, name.lower())] = (now, info[0], info[1], info[2])
            if len(self._deleted_since) > 1000:
                self._deleted_since = {k: v for k, v in self._deleted_since.items()
                                       if now - v[0] < 120}
        except Exception:
            pass
        if info[2]:
            self._register_deleted_dir(q, now)
            _ql = q.lower()
            for k in [k for k in self._dir_snap.keys() if k.startswith(_ql + '\\')]:
                self._dir_snap.pop(k, None)
                self._dir_real.pop(k, None)
            self._dir_snap.pop(_ql, None)
            self._dir_real.pop(_ql, None)

    def _scan_round(self):
        now = time.time()
        if not self._baseline_done:
            return
        _dirs = sorted(self._dirty, key=lambda s: s.count("\\"))
        self._dirty.clear()
        for d in _dirs:
            self._diff_dir(d, now)
        # 兜底全量：防止 watchdog 事件丢失导致某目录永不重扫
        # （间隔放宽到 180 秒，且命中 rclone 目录缓存，空闲时几乎无网络开销）
        if time.time() - self._last_full_scan > 10:
            self._last_full_scan = time.time()
            root = self._drive + ":\\"
            for dl in sorted(self._dir_snap.keys(), key=lambda s: s.count("\\")):
                self._diff_dir(dl, now)
            self._diff_dir(root, now)
        self._flush_mod_pending(now)
        self._flush_proxy_deletes(now)

    def on_any_event(self, event):
        # 事件只做脏目录标记；单个事件处理绝不能让 watchdog 线程抛出异常。
        try:
            self._note_paths(event)
        except Exception as e:
            logging.exception(f"[FileLog] 事件标记异常: {e}")

    def _handle_event(self, event):
        et = event.event_type
        src = self._norm_path(event.src_path)
        dest = self._norm_path(getattr(event, 'dest_path', None))
        now = time.time()

        # 先落地已超时的待处理删除，避免队列无限积压。
        self._flush_pending_deletes(now)
        self._flush_pending_modifies(now)
        self._flush_proxy_deletes(now)

        # 过滤 Office/Windows 缓存文件（~$*.xlsx、*.tmp 等），避免产生大量无意义日志。
        # 例外：允许“临时文件重命名为真实文件”的事件进入后续逻辑，
        # 以便把 Office 保存识别为“修改”而非“删除”。
        src_is_temp = _is_temp_file(src)
        dest_is_temp = _is_temp_file(dest) if dest else False
        if src_is_temp and (et != 'moved' or dest_is_temp):
            return
        if dest_is_temp and et != 'moved':
            return

        # 综合判断路径是否为目录（网络盘上 event.is_directory 不可靠）
        is_dir = self._is_dir_path(src, event)

        # 目录只关注 created/deleted/moved；modified 抖动大且无实际意义，忽略。
        if is_dir and et == 'modified':
            return

        # 新建事件单独处理：避免网络盘挂载/杀软扫描把整盘已存在文件误报为“新建”。
        # 判断顺序：
        #  1) 学习期（冷却）内出现的路径 -> 一律视为已存在，吸收进基线，不记；
        #  2) 已在基线中的路径 -> 已存在，跳过；
        #  3) 文件 mtime 早于 (now - mtime 阈值) -> 盘上早已存在的老文件（WebDAV 懒加载
        #     被轮询枚举到而产生的假 created），吸收进基线，不记；
        #  4) 其余（mtime 接近当前的新文件）-> 真正的“新建”，记录。
        #  其中 3) 是覆盖整树深层的关键：一层基线挡不住深层文件，mtime 不依赖基线层级。
        if et == 'created':
            self._record_path_type(src, is_dir)
            # 目录创建不再登记为“目录级操作”：用户新建文件夹后马上往里面放文件，
            # 3 秒抑制窗口会把这些真实写入的子项全部吞掉（2026-12-10 实测：
            # 新建 A 目录再建 A\B，B 的“新建”一条都不进日志）。拖入目录时子项
            # 仍由 mtime 判据拦截，不会因为这里放开而批量误记。
            # 若处于最近目录级操作（moved/deleted）子树内，视为子项抖动，忽略
            if self._is_under_recent_dir_op(src):
                return
            # 重命名识别：同目录、同尺寸、15 秒内消失的旧文件 → 判为“重命名”。
            # Windows 网络盘 inode 不稳定，watchdog 的 moved 事件几乎不触发，
            # 改名前只能表现为“删掉 A、出现 B”，需要在这里合并（2026-12-09）。
            if not is_dir:
                try:
                    _cand = self._match_rename_candidate(src, now)
                    if _cand:
                        _sz2 = self._get_size(src)
                        self._baseline_paths.add(src)
                        self._created_recently[src] = now
                        self._update_size_cache(src, _sz2)
                        try:
                            self._seen_state[src] = (os.path.getmtime(src), _sz2)
                        except Exception:
                            pass
                        self._push('重命名', _cand, dest=src, is_dir=False, file_size=_sz2)
                        return
                except Exception:
                    pass
            # 若该路径刚被删除又立即出现，说明是 Office 保存/替换，记为“修改”。
            if src in self._pending_deletes:
                info = self._pending_deletes.pop(src, {})
                sz = self._get_size(src) if not is_dir else 0
                try:
                    _mt = os.path.getmtime(src)
                except Exception:
                    _mt = 0
                # rclone/网络盘每轮轮询都会把同一文件报成“删除→重现”。
                # mtime 与大小和删除前一致说明内容没变，属抖动，不记“修改”
                # （2026-12-09：静态文件每 30 秒一条“修改”，单文件每天 2880 条）
                if sz == info.get("size", 0):
                    _prev_mt = info.get("mtime") or 0
                    if _prev_mt and _mt and abs(_mt - _prev_mt) < 2.0:
                        self._seen_state[src] = (_mt, sz)
                        self._update_size_cache(src, sz)
                        return
                    if not _prev_mt and (now - info.get("time", now)) < 8:
                        # 删除前没有 mtime 基线（多为刚新建文件的首轮抖动）：
                        # 大小一致且 8 秒内重现，同样判为抖动，不记“修改”
                        self._seen_state[src] = (_mt, sz)
                        self._update_size_cache(src, sz)
                        return
                # 刚新建的文件：rclone 上传完成后 AList 侧会重写一次目录项，watchdog 表现为
                # “删除→重现”，会紧跟着“新建”多记一条“修改”（2026-12-09 实测每个新文件都多一条）。
                # 新建 60 秒内一律不记“修改”，只更新基线。
                if (src in self._created_recently and now - self._created_recently[src] < 60
                        and sz == self._created_size_lc.get(src.lower(), sz)):
                    self._seen_state[src] = (_mt, sz)
                    self._update_size_cache(src, sz)
                    return
                if is_dir:
                    # 目录"删除后重现"一律视为重校验抖动：目录的"修改"无意义
                    # （2026-10-29 晚：tcl\msgs 等目录被批量误记为修改的漏网分支）
                    self._seen_state[src] = (_mt, sz)
                    return
                if _mt and _mt < self._mount_time - 1:
                    # 旧文件重现（mtime 早于挂载时刻）：重校验风暴中的"假删除+重现"，
                    # 恢复基线不记日志。
                    self._seen_state[src] = (_mt, sz)
                    self._update_size_cache(src, sz)
                    return
                self._update_size_cache(src, sz)
                self._last_mod[src] = {'time': now, 'size': sz}
                self._created_recently[src] = now
                if now - self._last_mod_push.get(src.lower(), 0) < 45:
                    self._seen_state[src] = (_mt, sz)
                    return
                # 与 modified 分支一致：挂起后合并落地，避免一次保存出两条“修改”
                _pm = self._pending_modifies.get(src)
                if _pm:
                    if sz != _pm['size']:
                        _pm['last'] = now
                        _pm['size'] = sz
                else:
                    self._pending_modifies[src] = {'first': now, 'last': now, 'size': sz}
                return
            # 最近 90 秒内被删除过的路径再次出现：这是“删除后重建”，不是老文件重现，
            # 不能因为它在基线里就静默吸收（2026-12-10 实测：删掉 A 目录再新建同名
            # 目录，日志里一条没有）。
            _rd = (self._recent_deleted.get(src)
                   or self._recent_deleted.get(src.rstrip("\\")))
            _rebuilt = bool(_rd and (now - _rd.get('time', 0)) < 90)
            if (now - self._start_time < self._cooldown
                    or (src in self._baseline_paths and not _rebuilt)):
                self._baseline_paths.add(src)
                self._dir_seen_at.setdefault(src.upper(), now)
                if len(self._baseline_paths) > 20000:
                    self._baseline_paths = set(list(self._baseline_paths)[-10000:])
                return
            if _rebuilt:
                # 重建：清掉删除痕迹并重建基线，走后面的新建/修改判定
                try:
                    self._recent_deleted.pop(src, None)
                    self._recent_deleted.pop(src.rstrip("\\"), None)
                    self._seen_state.pop(src, None)
                    self._size_cache.pop(src, None)
                except Exception:
                    pass
            try:
                mtime = os.path.getmtime(src)
            except Exception:
                mtime = 0
            if mtime and mtime < self._mount_time - 1:
                # mtime 早于挂载时刻：通常是盘上早已存在的老文件，只是被轮询枚举出来。
                # 但用户从别的盘/本地拖进来的文件夹，mtime 是源目录的旧时间，
                # 按老逻辑会被直接吸收、日志里一条没有（2026-12-10 用户反馈）。
                # 判据：父目录早已稳定见过（>60 秒，不是本轮才枚举出来的）
                # 且已过启动静默期 → 这是真的新增/拖入，照记。
                _par = src.rsplit("\\", 1)[0]
                _par_seen = self._dir_seen_at.get(_par.upper())
                _par_known = (_par.upper() == self._drive + ":\\") or (_par in self._baseline_paths)
                _is_new_arrival = (_par_known and _par_seen is not None
                                   and now > self._quiet_until
                                   and ((now - _par_seen) > 60
                                        or _par in self._created_recently))
                if is_dir:
                    logging.info(f"[FileLog] created {src} mtime={mtime:.0f} new={_is_new_arrival} "
                                 f"par_known={_par_known} par_age={(now - _par_seen) if _par_seen else -1:.0f}")
                if not _is_new_arrival:
                    self._baseline_paths.add(src)
                    self._dir_seen_at.setdefault(src.upper(), now)
                    if len(self._baseline_paths) > 20000:
                        self._baseline_paths = set(list(self._baseline_paths)[-10000:])
                    return
            self._baseline_paths.add(src)
            self._dir_seen_at.setdefault(src.upper(), now)
            sz = self._get_size(src) if not is_dir else 0
            # 刚被记录/挂起为“修改”的路径立刻又报“创建”：这是保存时 rclone 写回
            # 临时替换造成的抖动，一次保存不该既出“修改”又出“新建”（2026-12-10 实测）。
            _lm = self._last_mod.get(src)
            if (not is_dir) and (_lm and now - _lm.get('time', 0) < 30
                                 or src in self._pending_modifies):
                self._update_size_cache(src, sz)
                if mtime:
                    self._seen_state[src] = (mtime, sz)
                return
            # 已知文件被重新写出：rclone 保存/替换时表现为“消失→重现”，
            # 路径出现在基线/状态/大小缓存里说明它本来就存在，这是“修改”而不是“新建”
            # （2026-12-10 实测：保存文件被记成新建，语义错误）。
            _known_before = (src in self._baseline_paths or src in self._seen_state
                             or src in self._size_cache)
            if (not is_dir) and mtime and _known_before and now > self._quiet_until:
                _pv2 = self._seen_state.get(src)
                _grew = (not _pv2) or (mtime > (_pv2[0] or 0) + 2.0)
                _cr2 = (src in self._created_recently
                        and now - self._created_recently.get(src, 0) < 60)
                if _cr2 or not _grew:
                    # 刚新建/刚重命名 60 秒内、或 mtime 与已知基线一致 → 重校验抖动，不记
                    self._seen_state[src] = (mtime, sz)
                    self._update_size_cache(src, sz)
                    return
                self._seen_state[src] = (mtime, sz)
                self._update_size_cache(src, sz)
                self._last_mod[src] = {'time': now, 'size': sz}
                _pm2 = self._pending_modifies.get(src)
                if _pm2:
                    _pm2['last'] = now
                    _pm2['size'] = sz
                else:
                    self._pending_modifies[src] = {'first': now, 'last': now, 'size': sz}
                self._dir_seen_at.setdefault(src.upper(), now)
                return
            self._update_size_cache(src, sz)
            self._created_recently[src] = now
            # 记下新建时的 mtime/size：下一轮若出现“删除→重现”，用它判定是抖动还是真改
            if not is_dir and mtime:
                self._seen_state[src] = (mtime, sz)
            if len(self._created_recently) > 500:
                self._created_recently = {k: v for k, v in self._created_recently.items() if now - v < 60}
            self._push('新建', src, is_dir=is_dir, file_size=sz)
            return

        # 以下 修改/删除/移动/重命名 不受冷却影响（恢复原有逻辑）：
        # 用户挂载后立刻删除/修改文件也应被记录，不应因冷却被吞掉。
        if et == 'modified':
            # 文件修改时其父目录 mtime 常被顺带更新，会产生大量目录级 modified；
            # 上面已过滤目录 modified，此处额外抑制处于目录操作树内的子文件抖动。
            if self._is_under_recent_dir_op(src):
                return
            sz = self._get_size(src)
            # Office 保存过程中文件可能被锁定或短暂为空，若读不到大小则使用缓存大小，
            # 避免上报 0B 的"修改"日志。
            if not sz:
                sz = self._get_cached_size(src)
            # ---- 真实变动校验：只记录 mtime/size 确实变化的文件 ----
            try:
                _mtime = os.path.getmtime(src)
            except Exception:
                _mtime = 0
            _prev = self._seen_state.get(src)
            logging.info(f"[FileLog] modified {src} sz={sz} mt={_mtime:.0f} "
                         f"prev={_prev} cr={src in self._created_recently} "
                         f"under_op={self._is_under_recent_dir_op(src)}")
            if _prev is None:
                # 首次见到该文件的 modified：先建立基线，不记日志（无法证明确有变化）。
                # 例外：mtime 明显晚于本次客户端启动（mtime > _start_time + 2），
                # 说明文件确实是启动后被写入的 —— 这是真实修改，不能因为进程重启丢了
                # 基线就吞掉（2026-12-10 实测：重启后第一次改文件，日志一条都没有）。
                # 静态重校验风暴里的假 modified 的 mtime 都是旧时间，不会命中此条件。
                _fresh = bool(_mtime and _mtime > self._start_time + 2)
                # 父目录是本进程刚建出来的（2 分钟内）→ 这是“在新目录里放文件”的
                # 首个 modified，本质是新建；按修改记会把新建文件记成“修改”
                # （2026-12-10 实测：新建 a.txt 只留下一条“修改”）。
                _par3 = src.rsplit("\\", 1)[0]
                _par_fresh = (_par3 in self._created_recently
                              and now - self._created_recently.get(_par3, 0) < 120)
                if (_fresh and _par_fresh and not is_dir
                        and src not in self._created_recently):
                    self._baseline_paths.add(src)
                    self._created_recently[src] = now
                    self._seen_state[src] = (_mtime, sz)
                    self._update_size_cache(src, sz)
                    self._push('新建', src, is_dir=False, file_size=sz)
                    return
                if _fresh and not (src in self._created_recently
                                   and now - self._created_recently.get(src, 0) < 60):
                    self._seen_state[src] = (_mtime, sz)
                    self._update_size_cache(src, sz)
                    self._last_mod[src] = {'time': now, 'size': sz}
                    _pm = self._pending_modifies.get(src)
                    if _pm:
                        _pm['last'] = now
                        _pm['size'] = sz
                    else:
                        self._pending_modifies[src] = {'first': now, 'last': now, 'size': sz}
                    return
                self._seen_state[src] = (_mtime, sz)
                self._update_size_cache(src, sz)
                return
            _prev_mtime, _prev_size = _prev
            if _mtime == _prev_mtime and sz == _prev_size:
                # mtime/size 均未变：属性重校验产生的抖动，忽略
                return
            self._seen_state[src] = (_mtime, sz)
            if len(self._seen_state) > 8000:
                self._seen_state = dict(list(self._seen_state.items())[-4000:])
            # 创建后 60 秒内：不生成"修改"日志（已记过"新建"），但持续更新 size_cache，
            # 这样后续删除时仍能得到最终真实大小。
            if src in self._created_recently and now - self._created_recently[src] < 60:
                self._update_size_cache(src, sz)
                return
            # mtime 必须比上次记录显著前进（≥2 秒）才算真实修改。
            # rclone 目录缓存刷新会让 mtime 缓慢漂移，以前只用“60 秒冷却”压不住，
            # 结果静态文件每 30 秒仍被记一条“修改”（2026-12-09 实测）。
            if _mtime < _prev_mtime + 2.0:
                self._seen_state[src] = (_mtime, sz)
                self._update_size_cache(src, sz)
                return
            self._update_size_cache(src, sz)
            self._last_mod[src] = {'time': now, 'size': sz}
            if len(self._last_mod) > 500:
                self._last_mod = {k: v for k, v in self._last_mod.items() if now - v['time'] < 300}
            # 不立即落地：先挂起，静置 8 秒后合并成一条（见 _flush_pending_modifies）
            _pm = self._pending_modifies.get(src)
            if _pm:
                _pm['last'] = now
                _pm['size'] = sz
            else:
                self._pending_modifies[src] = {'first': now, 'last': now, 'size': sz}
                if len(self._pending_modifies) > 2000:
                    self._pending_modifies = {k: v for k, v in self._pending_modifies.items()
                                              if now - v['last'] < 60}
            return

        if et == 'deleted':
            self._record_path_type(src, is_dir)
            # 同一路径 10 秒内重复到来的删除事件只处理一次（目录删除常触发两次通知）。
            # 10 秒足够短：真实的“删除→还原→再删除”人工操作不可能在 10 秒内完成。
            _rd = self._recent_deleted.get(src)
            if _rd and now - _rd.get('time', 0) < 10:
                return
            # 目录级删除登记，用于抑制其下子项被单独记为“删除”
            if is_dir:
                self._record_dir_op(src, 'deleted')
            if self._is_under_recent_dir_op(src):
                # 子项删除已被目录删除涵盖，忽略
                return
            sz = self._size_cache.pop(src, (0, 0))[0]
            if not sz:
                sz = self._last_mod.pop(src, {}).get('size', 0)
            _prev_state = self._seen_state.pop(src, None)
            _prev_mt = _prev_state[0] if _prev_state else 0
            self._created_recently.pop(src, None)
            self._last_mod.pop(src, None)
            # 先放入待处理删除队列，等一小段时间确认不是 Office 保存/替换后再落地。
            # mtime 一并记住：删除后同路径重现且 mtime 未变 → 判为轮询抖动，不记“修改”。
            self._pending_deletes[src] = {'time': now, 'size': sz, 'is_dir': is_dir, 'mtime': _prev_mt}
            return

        if et == 'moved':
            dest_is_dir = self._is_dir_path(dest, event) if dest else is_dir
            is_dir = is_dir or dest_is_dir
            self._record_path_type(src, is_dir)
            self._record_path_type(dest, is_dir)
            # 目录级移动登记，用于抑制其下子项被单独记为“重命名/移动出”
            if is_dir:
                if src:
                    self._record_dir_op(src, 'moved')
                if dest:
                    self._record_dir_op(dest, 'moved')
            # 子项移动已被目录移动涵盖，忽略
            if self._is_under_recent_dir_op(src) or self._is_under_recent_dir_op(dest):
                return

            # Office 保存模式：临时文件 -> 真实文件。
            # 若目标路径 recently 被删除，则这是一次“修改”；否则视为“新建”。
            if src_is_temp and dest and not dest_is_temp:
                if dest in self._pending_deletes:
                    info = self._pending_deletes.pop(dest, {})
                    sz = self._get_size(dest) if not is_dir else 0
                    if not sz:
                        sz = info.get('size', 0)
                    self._update_size_cache(dest, sz)
                    self._last_mod[dest] = {'time': now, 'size': sz}
                    self._push('修改', dest, is_dir=is_dir, file_size=sz)
                else:
                    sz = self._get_size(dest) if not is_dir else 0
                    self._update_size_cache(dest, sz)
                    self._created_recently[dest] = now
                    self._push('新建', dest, is_dir=is_dir, file_size=sz)
                return

            src_sz = self._size_cache.pop(src, (0, 0))[0]
            if not src_sz:
                src_sz = self._last_mod.pop(src, {}).get('size', 0)
            self._created_recently.pop(src, None)
            self._last_mod.pop(src, None)
            self._seen_state.pop(src, None)
            if dest:
                self._seen_state.pop(dest, None)
            if dest and not is_dir:
                sz = self._get_size(dest) or src_sz
                self._update_size_cache(dest, sz)
            else:
                sz = 0 if is_dir else src_sz
            if dest and len(dest) > 1 and dest[0].upper() != self._drive:
                cn = '移动出'
            else:
                cn = '重命名'
            self._push(cn, src, dest=dest or "", is_dir=is_dir, file_size=sz)
            return

        return


class RecentFolderHandler(FileSystemEventHandler):
    """监控 Recent 文件夹，追踪用户打开Z盘文件的操作"""
    def __init__(self, log_queue, drive_letter='Z'):
        self._queue = log_queue
        self._drive = drive_letter.upper()
        self._seen = set()

    def on_created(self, event):
        self._check(event.src_path)
    def on_modified(self, event):
        self._check(event.src_path)

    def _check(self, lnk_path):
        if not lnk_path.lower().endswith('.lnk'):
            return
        if lnk_path in self._seen:
            return
        self._seen.add(lnk_path)
        if len(self._seen) > 200:
            recent = list(self._seen)
            self._seen = set(recent[-100:])
        target = _resolve_lnk_target(lnk_path, self._drive)
        if target:
            sz = 0
            try:
                if os.path.isfile(target):
                    sz = os.path.getsize(target)
            except Exception:
                pass
            self._queue.put({
                "event_type": "打开", "path": target,
                "dest_path": "", "is_dir": False, "file_size": sz,
                "timestamp": time.time()
            })


def _clipboard_monitor(log_queue, drive_letter, stop_event):
    """后台线程：监控剪贴板，追踪用户复制Z盘文件"""
    last_sig = ""
    while not stop_event.is_set():
        try:
            files = _get_clipboard_files()
            z_files = [f for f in files if len(f) > 1 and f[0].upper() == drive_letter.upper()]
            if z_files:
                sig = "|".join(sorted(z_files))
                if sig != last_sig:
                    last_sig = sig
                    for f in z_files:
                        sz = 0
                        try:
                            if os.path.isfile(f):
                                sz = os.path.getsize(f)
                        except Exception:
                            pass
                        log_queue.put({
                            "event_type": "复制", "path": f,
                            "dest_path": "", "is_dir": False, "file_size": sz,
                            "timestamp": time.time()
                        })
            else:
                last_sig = ""
        except Exception:
            pass
        stop_event.wait(2.0)


_FILELOG_HANDLERS = {}


def _register_filelog_handler(drive_letter, handler):
    try:
        _FILELOG_HANDLERS[str(drive_letter).upper()[:1]] = handler
    except Exception:
        pass


def _notify_disk_delete(win_path):
    """把“代理删除成功”的事实立刻告诉对应盘的文件日志监控。"""
    try:
        if not win_path or len(win_path) < 3:
            return
        h = _FILELOG_HANDLERS.get(win_path[0].upper())
        if h:
            h.force_delete(win_path)
    except Exception as e:
        logging.warning(f"[FileLog] 删除通知失败: {e}")


def _arm_file_log_monitor(drive):
    """挂载成功后为该盘符(重)注册文件日志监控。
    修复登录瞬间盘符未就绪、或挂载失败重试/断线重连后监控缺失导致日志静默丢失
    （2026-12-11 实测修复）。"""
    global _file_log_observer
    try:
        dl = _actual_drive(drive)
        path = dl + "\\"
        if not os.path.isdir(path):
            return
        letter = dl[0].upper()
        for obs in list(_all_file_log_observers):
            if isinstance(obs, dict) and obs.get("drive_letter") == letter:
                stop_file_log_monitor(obs)
                try:
                    _all_file_log_observers.remove(obs)
                except ValueError:
                    pass
        obs = start_file_log_monitor(path, _file_log_queue)
        if obs:
            _all_file_log_observers.append(obs)
            if _file_log_observer is None:
                _file_log_observer = obs
    except Exception as e:
        logging.warning(f"[FileLog] 挂载后注册监控失败: {e}")


def start_file_log_monitor(drive_path, log_queue):
    drive_letter = 'Z'
    if len(drive_path) >= 2 and drive_path[1] == ':':
        drive_letter = drive_path[0].upper()
    elif not drive_path:
        return None

    monitors = {'zdrive': None, 'recent': None, 'clip_thread': None, 'stop_evt': threading.Event(),
                'drive_letter': drive_letter}

    # 1. Z盘文件系统事件
    if HAS_WATCHDOG and PollingObserver is not None:
        try:
            # 轮询间隔由 5s 放宽到 30s：watchdog 的 PollingObserver 每一轮都会
            # 递归遍历整棵挂载树（每个目录一次 PROPFIND），5 秒一次会让客户端在
            # 完全空闲时也持续吃 CPU/网络，是"没操作也卡"的主因。
            # 需要更实时可设系统环境变量 ALISTDISK_FILELOG_POLL（如 10）。
            poll_s = 30.0
            try:
                poll_s = max(5.0, float(os.environ.get("ALISTDISK_FILELOG_POLL", "30")))
            except Exception:
                pass
            obs = PollingObserver(timeout=poll_s)
            zdrive_handler = ZDriveLogHandler(log_queue, drive_letter)
            _register_filelog_handler(drive_letter, zdrive_handler)
            obs.schedule(zdrive_handler, drive_path, recursive=True)
            obs.start()
            monitors['zdrive'] = obs
            logging.info(f"[FileLog] 文件监控已启动: {drive_path}")
            # 1.16.83：事件只当脏目录标记，真正的判定交给“目录快照 diff”线程。
            def _diff_loop(h, stop_evt, interval=3.0):
                try:
                    h._build_baseline()
                    h._last_full_scan = time.time()
                except Exception as e:
                    logging.exception(f"[FileLog] 基线建立异常: {e}")
                while not stop_evt.is_set():
                    try:
                        h._scan_round()
                    except Exception as e:
                        logging.exception(f"[FileLog] 差异扫描异常: {e}")
                    stop_evt.wait(interval)
            monitors['flush_thread'] = threading.Thread(
                target=_diff_loop,
                args=(zdrive_handler, monitors['stop_evt']),
                daemon=True, name="filelog-diff")
            monitors['flush_thread'].start()

            # 监控自愈：watchdog 的 emitter 线程可能因网络盘 stat 异常等原因停掉，
            # 此后整盘不再产生任何事件、日志完全静默。这里每 20 秒巡检一次，
            # 发现停止就用同一 handler 重新挂载（2026-12-10 实测需要）。
            def _obs_keepalive(h, stop_evt, mon, path):
                while not stop_evt.is_set():
                    try:
                        cur = mon.get('zdrive')
                        if cur is None or not cur.is_alive():
                            logging.warning(f"[FileLog] 监控线程已停止，重启: {path}")
                            new_obs = PollingObserver(timeout=poll_s)
                            new_obs.schedule(h, path, recursive=True)
                            new_obs.start()
                            mon['zdrive'] = new_obs
                    except Exception:
                        logging.exception("[FileLog] 监控重启失败")
                    stop_evt.wait(20)
            monitors['keepalive_thread'] = threading.Thread(
                target=_obs_keepalive,
                args=(zdrive_handler, monitors['stop_evt'], monitors, drive_path),
                daemon=True, name="filelog-keepalive")
            monitors['keepalive_thread'].start()
        except Exception as e:
            logging.exception(f"[FileLog] 监控启动失败: {drive_path} ({e})")

        # 2. Recent 文件夹 → 打开追踪
        try:
            recent_dir = os.path.join(os.environ.get('APPDATA', ''), 'Microsoft', 'Windows', 'Recent')
            if os.path.isdir(recent_dir):
                robs = PollingObserver(timeout=10.0)
                robs.schedule(RecentFolderHandler(log_queue, drive_letter), recent_dir, recursive=False)
                robs.start()
                monitors['recent'] = robs
                logging.info("[FileLog] Recent文件夹监控已启动")
        except Exception as e:
            logging.warning(f"[FileLog] Recent监控启动失败: {e}")
    else:
        logging.warning("[FileLog] watchdog 未安装，跳过文件系统监控")

    # 3. 剪贴板 → 复制追踪
    try:
        monitors['clip_thread'] = threading.Thread(
            target=_clipboard_monitor,
            args=(log_queue, drive_letter, monitors['stop_evt']),
            daemon=True, name="clipboard-mon")
        monitors['clip_thread'].start()
        logging.info("[FileLog] 剪贴板监控已启动")
    except Exception as e:
        logging.warning(f"[FileLog] 剪贴板监控启动失败: {e}")

    if monitors['zdrive'] or monitors['recent'] or monitors['clip_thread']:
        return monitors
    return None


def stop_file_log_monitor(monitors):
    """停止所有文件监控"""
    if not monitors:
        return
    if isinstance(monitors, dict):
        for key in ('zdrive', 'recent'):
            obs = monitors.get(key)
            if obs:
                try:
                    obs.stop()
                    obs.join(timeout=5)
                except Exception:
                    pass
        if monitors.get('stop_evt'):
            monitors['stop_evt'].set()
        if monitors.get('clip_thread'):
            monitors['clip_thread'].join(timeout=3)
    elif monitors:
        try:
            monitors.stop()
            monitors.join(timeout=5)
        except Exception:
            pass
    print("[FileLog] 文件监控已全部停止")


_file_log_uploader_stop = None

def _file_log_uploader(server, username, token, log_queue, stop_event):
    """批量上报文件日志。

    两个要点：
    1) 空闲时阻塞在队列上（有新日志立即唤醒，最长 20s 兜底），不再每 5 秒空转；
    2) 发送失败 / 401 时把批次放回待重试，下一轮继续发——此前失败直接丢包，
       服务器短暂不可用就会永久缺失那一段操作日志（用户反馈"记录不完整"）。
    """
    pending = []   # 发送失败待重试的日志（有上限，避免内存无限增长）
    while not stop_event.is_set():
        batch = []
        if not pending:
            try:
                batch.append(log_queue.get(timeout=20))
            except queue.Empty:
                continue
        while len(batch) < 200 and not log_queue.empty():
            try:
                batch.append(log_queue.get_nowait())
            except queue.Empty:
                break
        if pending:
            batch = (pending + batch)[:1000]
            pending = []
        if not batch:
            continue
        leftover = []
        try:
            r = requests.post(
                f"{server}/api/auth/file-log",
                json={"logs": batch},
                headers={"Authorization": f"Bearer {token}"},
                timeout=15
            )
            if r.status_code == 200:
                leftover = batch[1000:]
            elif r.status_code == 401:
                token = _refresh_file_log_token(server, username) or token
                leftover = batch
            else:
                leftover = batch
        except Exception:
            leftover = batch
        if leftover:
            pending = (leftover + pending)[-1500:]
            stop_event.wait(5)   # 失败后退避，避免高频重试拖慢客户端


def _refresh_file_log_token(server, username):
    try:
        config = load_config()
        pwd = config.get("password", "")
        if not pwd:
            return ""
        enc_pwd, encrypted = _rsa_encrypt_password(server, pwd)
        r = requests.post(
            f"{server}/api/auth/login",
            json={"username": username, "password": enc_pwd, "encrypted": encrypted},
            timeout=10
        )
        if r.status_code == 200:
            d = r.json()
            if d.get("success"):
                return d.get("token", "")
    except Exception:
        pass
    return ""


# ============================================================
# Drive UI & Shortcuts

def _refresh_internet_settings():
    """通知 Windows 刷新 Internet 设置，使 ZoneMap 改动立即生效。"""
    try:
        # INTERNET_OPTION_SETTINGS_CHANGED = 39, INTERNET_OPTION_REFRESH = 37
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, None, 0)
        wininet.InternetSetOptionW(0, 37, None, 0)
    except Exception:
        pass


def _set_reg_value(hive, key_path, name, value, vtype):
    """写注册表，hive 可为 HKCU/HKLM。HKLM 在无管理员权限时会失败，静默忽略。"""
    try:
        key = winreg.CreateKey(hive, key_path)
        winreg.SetValueEx(key, name, 0, vtype, value)
        winreg.CloseKey(key)
        return True
    except Exception:
        return False


def _configure_security_zones():
    """在应用启动时配置 Windows 安全区域，尽量消除从挂载盘打开文件时的安全警告。

    核心思路（同时写 HKCU 与 HKLM，HKLM 失败不影响 HKCU）：
    1. 把本地 WebDAV 代理（127.0.0.1 / localhost）与 AList 服务器加入 Local Intranet 区域。
    2. 把挂载盘符（Z:/Y:）加入 Local Intranet 区域。
    3. 关闭【所有】区域（0/1/2/3）对「启动应用/不安全文件」的提示（1806=0），
       这是“Open File - Security Warning / 这些文件可能有害”的直接开关。
    4. 不保存下载文件的区域信息（SaveZoneInformation=1），并把常见办公/压缩/可执行
       文件设为低风险类型（LowRiskFileTypes），减少打开时的拦截。
    5. 隐藏文件属性的区域信息提示（HideZoneInfoOnProperties=1）。
    """
    try:
        hives = (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE)
        zone_map_base = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap"
        zones_base = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones"

        # 1. 本地代理 / AList 服务器 -> Local Intranet（Domains + Ranges）
        domains = ["127.0.0.1", "localhost"]
        try:
            import urllib.parse as _up_local
            cfg = load_config()
            server = cfg.get("server", DEFAULT_CONFIG.get("server", "http://YOUR_SERVER_IP:9800"))
            host = _up_local.urlparse(server).hostname
            if host and host not in ("127.0.0.1", "localhost"):
                domains.append(host)
        except Exception:
            pass
        for hive in hives:
            for domain in domains:
                try:
                    key = winreg.CreateKey(hive, f"{zone_map_base}\\Domains\\{domain}")
                    winreg.SetValueEx(key, "*", 0, winreg.REG_DWORD, 1)      # file=1 -> Intranet
                    winreg.SetValueEx(key, "http", 0, winreg.REG_DWORD, 1)
                    winreg.SetValueEx(key, "https", 0, winreg.REG_DWORD, 1)
                    winreg.CloseKey(key)
                except Exception:
                    pass
            # Ranges 方式兜底（按 IP）
            for ip in ("127.0.0.1",):
                try:
                    key = winreg.CreateKey(hive, f"{zone_map_base}\\Ranges\\AlistDisk_{ip}")
                    winreg.SetValueEx(key, ":Range", 0, winreg.REG_SZ, ip)
                    winreg.SetValueEx(key, "file", 0, winreg.REG_DWORD, 1)
                    winreg.CloseKey(key)
                except Exception:
                    pass

        # 2. 关闭所有区域（0=MyComputer 也设，1=Intranet,2=Trusted,3=Internet）的启动提示（1806=0）
        for hive in hives:
            for zone in ("0", "1", "2", "3"):
                try:
                    key = winreg.CreateKey(hive, f"{zones_base}\\{zone}")
                    winreg.SetValueEx(key, "1806", 0, winreg.REG_DWORD, 0)   # 启动应用和未签名文件
                    winreg.SetValueEx(key, "2101", 0, winreg.REG_DWORD, 0)  # ActiveX 自动提示
                    winreg.SetValueEx(key, "2201", 0, winreg.REG_DWORD, 0)  # 文件下载自动提示
                    winreg.CloseKey(key)
                except Exception:
                    pass

        # 3. 不保存区域信息 + 低风险文件类型 + 隐藏属性提示
        low_risk = (";.avi;.bat;.cmd;.com;.cpl;.doc;.docx;.exe;.htm;.html;.ico;.iso;.jpg;.jpeg;"
                    ".js;.jse;.mht;.mhtml;.mp3;.mp4;.msi;.pdf;.png;.ppt;.pptx;.ps1;.rar;.reg;.rtf;"
                    ".scr;.sys;.txt;.url;.vbs;.wav;.webm;.wma;.wmv;.xls;.xlsx;.xml;.zip;.7z;.cab;"
                    ".csv;.gif;.bmp;.tif;.tiff;.mov;.flv;.mkv;.psd;.dwg;.mpp;.vsd;.pub;.wps;.et;.dps")
        for hive in hives:
            try:
                am_key = winreg.CreateKey(hive,
                    r"Software\Microsoft\Windows\CurrentVersion\Policies\Attachments")
                winreg.SetValueEx(am_key, "SaveZoneInformation", 0, winreg.REG_DWORD, 1)  # 不保留区域
                winreg.SetValueEx(am_key, "HideZoneInfoOnProperties", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(am_key, "ScanWithAntiVirus", 0, winreg.REG_DWORD, 1)
                winreg.CloseKey(am_key)
            except Exception:
                pass
            try:
                assoc_key = winreg.CreateKey(hive,
                    r"Software\Microsoft\Windows\CurrentVersion\Policies\Associations")
                winreg.SetValueEx(assoc_key, "LowRiskFileTypes", 0, winreg.REG_SZ, low_risk)
                winreg.CloseKey(assoc_key)
            except Exception:
                pass

        _refresh_internet_settings()
    except Exception:
        pass


def setup_drive_ui(drive, label):
    letter = sanitize_drive_letter(drive).rstrip(":")
    safe_label = sanitize_label(label)
    CNW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
    try:
        # 统一使用资源管理器默认本地磁盘图标：不再写 DefaultIcon。
        # 旧版写 imageres.dll,27 实为网络地球图标，后台改盘符重挂后
        # 新盘符会显示成地球（2026-12-10 用户截图 W:）。这里删除旧版
        # 残留的 DefaultIcon，让图标回落到系统默认磁盘样式。
        import winreg as _wr
        _di_base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons"
        _reg_delete_tree(_wr.HKEY_CURRENT_USER, _di_base + "\\" + letter + "\\DefaultIcon")
        # 第三方挂载工具（如 RaiDrive）会在 Classes\Applications\explorer.exe\Drives\<盘符>
        # 留下图标覆盖（优先级高于 DriveIcons），换盘符重挂后新盘沿用旧覆盖会显示
        # 地球图标（2026-12-10 用户截图 W:）。挂载时清掉，统一回默认磁盘图标。
        _reg_delete_tree(_wr.HKEY_CURRENT_USER,
                         r"Software\Classes\Applications\explorer.exe\Drives" + "\\" + letter)
        _reg_set_str(_wr.HKEY_CURRENT_USER, _di_base + "\\" + letter + "\\DefaultLabel", safe_label)
    except Exception:
        pass
    try:
        import ctypes
        ctypes.windll.kernel32.SetVolumeLabelW(letter + ":\\", safe_label)
    except Exception:
        pass
    try:
        # 将挂载盘符加入 Local Intranet 区域（Zone 1），避免打开文件时弹出 Internet 安全提示。
        # 旧版本使用 file=2（Trusted Sites），这里同时保持 Trusted 兼容并优先 Local Intranet。
        zone_key = winreg.CreateKey(winreg.HKEY_CURRENT_USER,
            rf"Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Ranges\AlistDisk_{letter}")
        winreg.SetValueEx(zone_key, ":Range", 0, winreg.REG_SZ, f"{letter}:")
        winreg.SetValueEx(zone_key, "file", 0, winreg.REG_DWORD, 1)  # Local Intranet
        winreg.CloseKey(zone_key)
    except Exception:
        pass
    # 每次挂载也刷新全局安全区域设置（确保开机后首次挂载前已生效）。
    _configure_security_zones()


def _save_shortcut_native(lnk_path, target):
    """原生 COM（IShellLinkW + IPersistFile）创建 .lnk。

    不依赖 pywin32（PyInstaller 未打包 pythoncom 时该主路径必失败），
    也不经过 cscript/wscript 脚本宿主（安全软件常拦截未知进程拉脚本），
    全程 ctypes 直调 COM vtable，行为可审计。
    """
    import ctypes
    from ctypes import wintypes
    ole32 = ctypes.windll.ole32

    class _GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    def _guid(s):
        g = _GUID()
        ole32.CLSIDFromString(ctypes.c_wchar_p(s), ctypes.byref(g))
        return g

    clsid = _guid("{00021401-0000-0000-C000-000000000046}")
    iid_link = _guid("{000214F9-0000-0000-C000-000000000046}")
    iid_pf = _guid("{0000010B-0000-0000-C000-000000000046}")
    hr = ole32.CoInitializeEx(None, 0x2)
    com_init = hr in (0, 1)
    link = ctypes.c_void_p()
    pf = ctypes.c_void_p()
    try:
        hr = ole32.CoCreateInstance(ctypes.byref(clsid), None, 0x1,
                                    ctypes.byref(iid_link), ctypes.byref(link))
        if hr != 0 or not link:
            raise OSError(f"CoCreateInstance hr={hr}")
        vt = ctypes.cast(link, ctypes.POINTER(ctypes.c_void_p))[0]
        vtbl = ctypes.cast(vt, ctypes.POINTER(ctypes.c_void_p))
        release = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtbl[2])
        try:
            set_path = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p,
                                          ctypes.c_wchar_p)(vtbl[20])
            hr = set_path(link, target)
            if hr != 0:
                raise OSError(f"SetPath hr={hr}")
            qi = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_void_p,
                                    ctypes.POINTER(ctypes.c_void_p))(vtbl[0])
            hr = qi(link, ctypes.byref(iid_pf), ctypes.byref(pf))
            if hr != 0 or not pf:
                raise OSError(f"QueryInterface hr={hr}")
            pfvt = ctypes.cast(pf, ctypes.POINTER(ctypes.c_void_p))[0]
            pfvtbl = ctypes.cast(pfvt, ctypes.POINTER(ctypes.c_void_p))
            try:
                save = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p,
                                          ctypes.c_wchar_p, wintypes.BOOL)(pfvtbl[6])
                hr = save(pf, lnk_path, True)
                if hr != 0:
                    raise OSError(f"IPersistFile.Save hr={hr}")
            finally:
                ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(pfvtbl[2])(pf)
        finally:
            release(link)
    finally:
        if com_init:
            ole32.CoUninitialize()


def setup_sendto(drive, label):
    safe_label = sanitize_label(label)
    drive = sanitize_drive_letter(drive)
    sendto = os.path.join(
        os.environ.get("APPDATA", ""),
        "Microsoft", "Windows", "SendTo",
        f"{safe_label} ({drive.rstrip(':')}).lnk")
    if os.path.exists(sendto):
        return
    errs = []
    try:
        _save_shortcut_native(sendto, drive)
        if os.path.exists(sendto):
            logging.info("[SendTo] 已创建快捷方式(原生COM): %s", os.path.basename(sendto))
            return
        errs.append("native:未落盘")
    except Exception as e:
        errs.append(f"native:{e}")
    try:
        import pythoncom
        from win32com.shell import shell, shellcon
        shortcut = pythoncom.CoCreateInstance(
            shell.CLSID_ShellLink, None,
            pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink)
        shortcut.SetPath(drive)
        persist = shortcut.QueryInterface(pythoncom.IID_IPersistFile)
        persist.Save(sendto, 0)
        if os.path.exists(sendto):
            logging.info("[SendTo] 已创建快捷方式(win32com): %s", os.path.basename(sendto))
            return
        errs.append("win32com:未落盘")
    except Exception as e:
        errs.append(f"win32com:{e}")
    try:
        vbs_path = os.path.join(DATA_DIR, "_shortcut.vbs")
        with open(vbs_path, "w", encoding="gbk") as f:
            f.write(f'Set ws=CreateObject("WScript.Shell")\n'
                    f'Set sc=ws.CreateShortcut("{sendto}")\n'
                    f'sc.TargetPath="{drive}"\nsc.Save\n')
        subprocess.Popen(["cscript.exe", "//Nologo", vbs_path],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)).communicate(timeout=10)
        try:
            os.remove(vbs_path)
        except Exception:
            pass
        if os.path.exists(sendto):
            logging.info("[SendTo] 已创建快捷方式(vbs): %s", os.path.basename(sendto))
            return
        errs.append("vbs:未落盘")
    except Exception as e:
        errs.append(f"vbs:{e}")
    logging.warning("[SendTo] 创建快捷方式失败 %s: %s", sendto, "; ".join(errs))


def _sendto_dir():
    return os.path.join(
        os.environ.get("APPDATA", ""),
        "Microsoft", "Windows", "SendTo")


def cleanup_sendto_for_letter(letter):
    """删除 SendTo 文件夹中本客户端为该盘符创建的所有"发送到"快捷方式。

    按盘符后缀 ` (X).lnk` 通配删除，而非依赖标签(label)精确匹配——
    因为创建时标签取自 webdav_path 末段目录名，而登出/卸载时若用 drives 里的
    label 字段，两者可能不一致导致旧 lnk 删不掉，切换账号后上一个账号的"发送到"
    仍然残留。修复：thorough_unmount 与登录建快捷方式前都调用本函数。
    """
    try:
        sdir = _sendto_dir()
        if not os.path.isdir(sdir):
            return
        letter = str(letter).rstrip(":").strip().upper()
        if not letter or not letter[0].isalpha():
            return
        letter = letter[0]
        suffix = " ({0}).lnk".format(letter)
        for name in os.listdir(sdir):
            if name.endswith(suffix):
                try:
                    os.remove(os.path.join(sdir, name))
                except Exception:
                    pass
    except Exception:
        pass


def cleanup_all_sendto():
    """卸载时彻底清理所有本客户端创建的"发送到"快捷方式（任意盘符）。
    安全护栏：盘符仍处于挂载状态（根目录可访问）时跳过，绝不误删活盘快捷方式。"""
    try:
        sdir = _sendto_dir()
        if not os.path.isdir(sdir):
            return
        for name in os.listdir(sdir):
            # 仅匹配形如 `任意标签 (X).lnk` 的命名（本客户端约定，sanitize_label 已去掉括号）
            m = re.search(r" \(([A-Za-z])\)\.lnk$", name)
            if m:
                if os.path.isdir(m.group(1).upper() + ":\\"):
                    continue
                try:
                    os.remove(os.path.join(sdir, name))
                except Exception:
                    pass
    except Exception:
        pass


def cleanup_stale_drive_icons(active_letters):
    """清扫旧版误写的盘符图标残留：DefaultIcon 为 imageres.dll,27（网络地球
    图标）且盘符不在当前挂载集合的 DriveIcons 项整项删除；不动用户自己对
    其他盘符的图标自定义（2026-12-10）。"""
    try:
        import winreg
        base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons"
        letters = []
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_READ) as k:
            i = 0
            while True:
                try:
                    letters.append(winreg.EnumKey(k, i))
                except OSError:
                    break
                i += 1
        act = {str(l).upper().rstrip(":") for l in active_letters}
        for l in letters:
            if l.upper() in act:
                continue
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                    base + "\\" + l + "\\DefaultIcon", 0, winreg.KEY_READ) as dk:
                    val, _ = winreg.QueryValueEx(dk, "")
                if not (isinstance(val, str) and val.lower().endswith("imageres.dll,27")):
                    continue
                for sub in ("DefaultIcon", "DefaultLabel"):
                    try:
                        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, base + "\\" + l + "\\" + sub)
                    except OSError:
                        pass
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, base + "\\" + l)
                except OSError:
                    pass
            except OSError:
                continue
    except Exception:
        pass


def cleanup_stale_sendto(active_letters):
    """挂载成功后清理历史残留的"发送到"快捷方式。

    只按本次实际挂载的盘符清理（cleanup_sendto_for_letter）会漏掉：
    1) 上一轮盘符顺延时创建的旧字母 lnk（如 Z 被占改用 Y，恢复 Z 后 Y 残留）；
    2) 更早版本/旧账号创建的 lnk（如 二厂铜牌 (X).lnk）；
    3) 进程被强杀没走退出清理时遗留的 lnk。
    这里按本客户端命名约定 `任意标签 (X).lnk` 全量扫描，
    盘符不在本次挂载集合内的一律删除；系统自带的 .MAPIMail/.DeskLink 等不匹配。
    """
    try:
        sdir = _sendto_dir()
        if not os.path.isdir(sdir):
            return
        active = {str(x).rstrip(":").strip().upper()[:1] for x in (active_letters or ())}
        for name in os.listdir(sdir):
            m = re.search(r" \(([A-Za-z])\)\.lnk$", name)
            if m and m.group(1).upper() not in active:
                try:
                    os.remove(os.path.join(sdir, name))
                    logging.info("[SendTo] 清理残留快捷方式: %s", name)
                except Exception:
                    pass
    except Exception:
        pass


# 注意：不要注册 atexit 全局清理 SendTo（2026-12-21 移除）。
# 旧实现 _atexit.register(cleanup_all_sendto) 会在"任何"导入本模块的进程退出时
# 静默删除全部挂载盘快捷方式——包括启动器父进程派生子进程后退出、双品牌实例
# 互踢、甚至仅 import 本模块的辅助脚本退出，导致仍在挂载的盘"发送到"反复消失。
# 清理职责归位：显式卸载/登出走 thorough_unmount 按盘符清理；挂载成功后
# cleanup_stale_sendto 按实际盘符集合清残留；运行期由自愈巡检补建缺失快捷方式。


_TASK_NAME = "AlistDiskAutoStart"


def _startup_lnk_path():
    return os.path.join(
        os.environ.get("APPDATA", ""),
        "Microsoft", "Windows", "Start Menu", "Programs", "Startup",
        "AlistDisk.lnk")


def _ps_create_shortcut(lnk_path, target_path, arguments="", working_dir="",
                        description="", icon_path=""):
    """用 PowerShell（系统签名组件）明文 -Command 创建 .lnk。
    不再使用编码方式传 PowerShell 脚本：编码脚本是杀软重点启发式特征
    （2026-12-10 全量审计移除）。"""
    try:
        def q(s):
            return str(s).replace("'", "''")
        ps = (
            "$ws = New-Object -ComObject WScript.Shell;"
            "$s = $ws.CreateShortcut('%s');"
            "$s.TargetPath = '%s';"
            "$s.Arguments = '%s';"
            "$s.WorkingDirectory = '%s';"
            "$s.Description = '%s';"
            "$s.IconLocation = '%s,0';"
            "$s.Save();"
        ) % (q(lnk_path), q(target_path), q(arguments), q(working_dir),
             q(description), q(icon_path or target_path))
        r = subprocess.run(
            [_powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True, creationflags=0x08000000, timeout=30)
        return os.path.exists(lnk_path)
    except Exception as e:
        print(f"[Shortcut] 创建失败: {e}")
        return False


def is_autostart_enabled():
    """任一触发器存在即视为已开启（用于 UI 展示）。"""
    try:
        r = subprocess.run(
            ["schtasks", "/query", "/tn", _TASK_NAME, "/fo", "list"],
            capture_output=True, creationflags=0x08000000)
        if r.returncode == 0:
            return True
    except Exception:
        pass
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                             0, winreg.KEY_READ)
        val, _ = winreg.QueryValueEx(key, "AlistDisk")
        winreg.CloseKey(key)
        if val:
            return True
    except Exception:
        pass
    return os.path.exists(_startup_lnk_path())


def _autostart_all_present():
    """三个触发器是否都已在位（用于自愈判断）。"""
    task_ok = False
    try:
        r = subprocess.run(
            ["schtasks", "/query", "/tn", _TASK_NAME, "/fo", "list"],
            capture_output=True, creationflags=0x08000000)
        task_ok = (r.returncode == 0)
    except Exception:
        pass
    reg_ok = False
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                             0, winreg.KEY_READ)
        val, _ = winreg.QueryValueEx(key, "AlistDisk")
        winreg.CloseKey(key)
        reg_ok = bool(val)
    except Exception:
        pass
    lnk_ok = os.path.exists(_startup_lnk_path())
    return task_ok and reg_ok and lnk_ok


def _verify_task_command(exe_path):
    """回读计划任务，确认其 Command 确实指向当前 exe。

    防止 `schtasks /create /f` 在旧任务 XML 版本/schema/属主错配时静默失败
    （returncode=0 但任务实际未被覆盖），导致自愈“以为成功实则没修”。
    """
    try:
        v = subprocess.run(
            ["schtasks", "/query", "/tn", _TASK_NAME, "/xml"],
            capture_output=True, creationflags=0x08000000)
        if v.returncode != 0:
            return False
        out = ""
        for enc in ("utf-8", "gbk"):
            try:
                out = v.stdout.decode(enc, "ignore")
                if out:
                    break
            except Exception:
                pass
        return exe_path.lower() in out.lower()
    except Exception:
        return False


def _setup_task(exe_path):
    try:
        xml = (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
            '<RegistrationInfo><Author>AlistDisk</Author>'
            '<Description>AlistDisk 开机自动挂载</Description>'
            '</RegistrationInfo>'
            '<Triggers><LogonTrigger><Enabled>true</Enabled>'
            '<Delay>PT10S</Delay>'
            '</LogonTrigger></Triggers>'
            '<Principals><Principal><LogonType>InteractiveToken</LogonType>'
            '<RunLevel>LeastPrivilege</RunLevel></Principal></Principals>'
            '<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>'
            '<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>'
            '<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>'
            '<AllowHardTerminate>false</AllowHardTerminate>'
            '<StartWhenAvailable>true</StartWhenAvailable>'
            '<RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>'
            '<AllowStartOnDemand>true</AllowStartOnDemand>'
            '<Enabled>true</Enabled>'
            '<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>'
            '<RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>'
            '</Settings>'
            f'<Actions><Exec><Command>"{exe_path}"</Command><Arguments>--auto</Arguments>'
            f'<WorkingDirectory>{os.path.dirname(exe_path)}</WorkingDirectory></Exec></Actions>'
            '</Task>'
        )
        tmp_xml = os.path.join(tempfile.gettempdir(), "alistdisk_autostart.xml")
        with open(tmp_xml, "w", encoding="utf-16") as f:
            f.write(xml)
        # 先删除旧任务：规避旧任务 XML 版本/schema/属主错配导致 /f 覆盖静默失败
        subprocess.run(
            ["schtasks", "/delete", "/tn", _TASK_NAME, "/f"],
            capture_output=True, creationflags=0x08000000)
        r = subprocess.run(
            ["schtasks", "/create", "/tn", _TASK_NAME, "/xml", tmp_xml, "/f"],
            capture_output=True, creationflags=0x08000000)
        try:
            os.remove(tmp_xml)
        except Exception:
            pass
        if r.returncode != 0:
            print(f"[AutoStart] 计划任务创建失败(rc={r.returncode}): "
                  f"{r.stderr.decode('gbk','ignore')}")
            return False
        # 回读校验：确认 Command 已指向当前 exe，避免 /f 静默失败留下坏任务
        if not _verify_task_command(exe_path):
            print("[AutoStart] 计划任务已创建但回读校验未通过(Command 未指向当前 exe)")
            return False
        print("[AutoStart] 计划任务已创建(直接启动exe)且校验通过")
        return True
    except Exception as e:
        print(f"[AutoStart] 计划任务异常: {e}")
    return False


def _setup_registry(exe_path):
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                             0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, "AlistDisk", 0, winreg.REG_SZ,
                          f'"{exe_path}" --auto')
        winreg.CloseKey(key)
        print("[AutoStart] 注册表Run已创建(直接启动exe)")
        return True
    except Exception as e:
        print(f"[AutoStart] 注册表Run失败: {e}")
    return False


def _setup_startup_lnk(exe_path):
    # 清理旧版遗留的 VBS 启动器，避免其仍通过 wscript 被拦截
    try:
        _legacy = [
            os.path.join(
                os.environ.get("APPDATA", ""),
                r"Microsoft\Windows\Start Menu\Programs\Startup",
                "AutoMount_AlistDisk.vbs"),
            os.path.join(os.path.dirname(exe_path), "AlistDiskLauncher.vbs"),
        ]
        for _lv in _legacy:
            if os.path.exists(_lv):
                try:
                    os.remove(_lv)
                except Exception:
                    pass
    except Exception:
        pass
    try:
        lnk = _startup_lnk_path()
        ok = _ps_create_shortcut(
            lnk, exe_path, "--auto", os.path.dirname(exe_path),
            "AlistDisk 开机自动挂载", exe_path)
        if ok:
            print("[AutoStart] 启动文件夹快捷方式已创建(直接指向exe)")
            return True
        print("[AutoStart] 启动文件夹快捷方式失败")
    except Exception as e:
        print(f"[AutoStart] 启动文件夹异常: {e}")
    return False


def setup_autostart(exe_path):
    """注册三套互相独立、直接启动已签名 exe 的自启触发器（不再依赖 wscript/VBS）。"""
    exe_path = os.path.abspath(exe_path)
    r_task = _setup_task(exe_path)
    r_reg = _setup_registry(exe_path)
    r_lnk = _setup_startup_lnk(exe_path)
    if not (r_task or r_reg or r_lnk):
        print("[AutoStart] 所有自启方案均失败")
    else:
        print(f"[AutoStart] 自启触发器已注册: 任务={r_task} 注册表={r_reg} 启动项={r_lnk}")


def ensure_autostart_registered():
    """只要已保存凭据且未显式关闭自动登录，就（重新）注册开机自启触发器。

    强化点：
    - 普通 GUI 登录成功、--auto 模式、手动勾选后都会调用；
    - auto_login 字段缺失时按“开启”处理（默认开启自动挂载）；
    - 只要有凭据，下次重启必能自启，不再依赖 --auto 或用户手动勾选才注册。
    """
    try:
        cfg = load_config()
        if cfg.get("username") and cfg.get("password") and cfg.get("auto_login", True):
            exe = sys.executable if getattr(sys, "frozen", False) else os.path.join(BASE_DIR, "AlistDisk.exe")
            setup_autostart(exe)
    except Exception as e:
        print(f"[AutoStart] 注册检查异常: {e}")


def remove_autostart_registry():
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                             0, winreg.KEY_SET_VALUE)
        winreg.DeleteValue(key, "AlistDisk")
        winreg.CloseKey(key)
    except Exception:
        pass


def _remove_startup_lnk():
    lnk = _startup_lnk_path()
    if os.path.exists(lnk):
        try:
            os.remove(lnk)
        except Exception:
            pass


def remove_autostart():
    try:
        subprocess.run(
            ["schtasks", "/delete", "/tn", _TASK_NAME, "/f"],
            capture_output=True, creationflags=0x08000000)
    except Exception:
        pass
    remove_autostart_registry()
    _remove_startup_lnk()


def unmount(drive):
    drive = sanitize_drive_letter(drive)
    _force_release_drive_letter(drive)
    _kill_own_rclone(drive)
    _notify_shell_drive(drive, False)


def thorough_unmount(drive, label, remove_autostart_flag=True):
    """彻底卸载：断开连接、杀进程、清理注册表、删快捷方式、删自启"""
    drive = sanitize_drive_letter(drive)
    letter = drive.rstrip(":")
    safe_label = sanitize_label(label)
    CNW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)

    def _quiet_run(cmd):
        try:
            subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             creationflags=CNW).communicate(timeout=5)
        except Exception:
            pass

    # 1. 断开盘符（WinFsp 本地卷须用 mountvol/fsutil，net use 无效）
    _force_release_drive_letter(drive)

    # 2. 杀 rclone 进程
    _kill_own_rclone(drive)

    # 3. 清理驱动器图标注册表（原生 winreg，替代 reg.exe 命令行）
    import winreg as _wr
    _reg_delete_tree(_wr.HKEY_CURRENT_USER,
                     r"Software\Classes\Applications\explorer.exe\Drives" + "\\" + letter)
    _reg_delete_tree(_wr.HKEY_CURRENT_USER,
                     r"Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons" + "\\" + letter)

    # 4. 删除 SendTo 快捷方式（按盘符通配，避免标签不一致导致切换账号后残留）
    cleanup_sendto_for_letter(letter)

    # 5. 更新 PID 文件（仅删除当前盘符条目）
    try:
        if os.path.exists(PID_FILE):
            with open(PID_FILE, "r") as f:
                pid_data = json.load(f)
            pid_data.pop(drive.upper(), None)
            if pid_data:
                with open(PID_FILE, "w") as f:
                    json.dump(pid_data, f)
            else:
                os.remove(PID_FILE)
    except Exception:
        pass

    # 6. 删除开机自启（仅当 remove_autostart_flag=True 时）
    if remove_autostart_flag:
        remove_autostart()


def _unmount_all_managed_drives():
    """登录挂载前，先撕掉本程序曾经管理的所有盘符（按 rclone remote 前缀 ALIST_DRIVE_
    识别），保证【增删目录 / 调整顺序】后不残留旧盘符、不出现重复挂载。

    同时停掉旧的挂载监控、文件操作监控与本地 WebDAV 代理，避免资源泄漏。
    按 remote 前缀识别，因此无论程序刚重启还是长驻内存，都能清理干净。
    """
    global _file_log_observer, _all_file_log_observers, _file_log_uploader_stop, _proxy_servers
    # 1) 停文件操作监控上传
    try:
        if _file_log_uploader_stop:
            _file_log_uploader_stop.set()
    except Exception:
        pass
    try:
        for obs in list(_all_file_log_observers):
            try:
                stop_file_log_monitor(obs)
            except Exception:
                pass
        _all_file_log_observers.clear()
        _file_log_observer = None
    except Exception:
        pass
    # 2) 停挂载监控
    try:
        m = _app_state.get("monitor")
        if m:
            m.stop()
            _app_state["monitor"] = None
    except Exception:
        pass
    # 3) 停本地 WebDAV 代理
    for dl in list(_proxy_servers.keys()):
        try:
            stop_webdav_proxy(dl)
        except Exception:
            pass
    # 4) 卸载所有本程序管理的盘符（前缀 ALIST_DRIVE_）
    try:
        CNW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        out = subprocess.run([RCLONE_EXE, "listremotes"],
                             capture_output=True, text=True, timeout=20,
                             creationflags=CNW, startupinfo=si)
        for line in (out.stdout or "").splitlines():
            name = line.strip().rstrip(":").strip()
            if name.startswith("ALIST_DRIVE_"):
                letter = name[len("ALIST_DRIVE_"):].upper() + ":"
                try:
                    thorough_unmount(letter, "", remove_autostart_flag=False)
                except Exception:
                    pass
    except Exception:
        pass


# ============================================================
# System Tray Icon (Native Windows API via ctypes)
# ============================================================

# Windows 常量
WM_USER = 0x0400
WM_TRAYICON = WM_USER + 1
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIF_ICON = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_TIP = 0x00000004
WM_RBUTTONUP = 0x0205
WM_LBUTTONDBLCLK = 0x0203
WM_LBUTTONUP = 0x0202
MF_STRING = 0x00000000
MF_GRAYED = 0x00000003
MF_CHECKED = 0x00000008
MF_SEPARATOR = 0x00000800
IDM_UNMOUNT = 1001
IDM_EXIT = 1002
IDM_AUTOSTART = 1003
IDM_LOGOUT = 1004
IDM_OPEN = 1005

# 修复 64 位 Python 上 DefWindowProcW 的 LPARAM 溢出
ctypes.windll.user32.DefWindowProcW.argtypes = [
    wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
ctypes.windll.user32.DefWindowProcW.restype = ctypes.c_ssize_t


class NOTIFYICONDATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("hWnd", wt.HWND),
        ("uID", wt.UINT),
        ("uFlags", wt.UINT),
        ("uCallbackMessage", wt.UINT),
        ("hIcon", wt.HICON),
        ("szTip", ctypes.c_wchar * 128),
        ("dwState", wt.DWORD),
        ("dwStateMask", wt.DWORD),
        ("szInfo", ctypes.c_wchar * 256),
        ("uTimeout", wt.UINT),
        ("szInfoTitle", ctypes.c_wchar * 64),
        ("dwInfoFlags", wt.DWORD),
    ]


def _load_brand_icon():
    """优先提取 exe 内嵌品牌图标（16x16 小图标），失败回退绘制图标。"""
    try:
        if getattr(sys, "frozen", False):
            large = wt.HICON()
            small = wt.HICON()
            n = ctypes.windll.user32.ExtractIconExW(
                sys.executable, 0, ctypes.byref(large), ctypes.byref(small), 1)
            if n > 0 and small:
                if large:
                    ctypes.windll.user32.DestroyIcon(large)
                return small
            if n > 0 and large:
                return large
    except Exception:
        pass
    return _create_simple_icon()


def _create_simple_icon():
    """创建 16x16 蓝色圆形图标"""
    width, height = 16, 16
    # XOR mask (blue circle with white Z)
    xor_data = bytearray(width * height * 4)  # BGRA
    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 4
            dx, dy = x - 7.5, y - 7.5
            dist = (dx*dx + dy*dy) ** 0.5
            if dist < 6.5:
                # 蓝色圆形
                xor_data[idx] = 0xEB    # B
                xor_data[idx+1] = 0x63  # G
                xor_data[idx+2] = 0x25  # R
                xor_data[idx+3] = 0xFF  # A
                # 中心白色字母区域
                if 5 <= y <= 11 and 5 <= x <= 10:
                    xor_data[idx] = 0xFF
                    xor_data[idx+1] = 0xFF
                    xor_data[idx+2] = 0xFF
            else:
                xor_data[idx] = 0
                xor_data[idx+1] = 0
                xor_data[idx+2] = 0
                xor_data[idx+3] = 0

    # AND mask (all transparent)
    and_data = bytearray(width * height // 8 + width * height)

    xor_bytes = bytes(xor_data)
    and_bytes = bytes(and_data)

    h_icon = ctypes.windll.user32.CreateIcon(
        None, width, height, 1, 32,
        ctypes.c_char_p(and_bytes),
        ctypes.c_char_p(xor_bytes))
    return h_icon


class NativeTrayIcon:
    """使用 Windows 原生 API 的系统托盘图标 + tkinter 自绘右键菜单"""

    def __init__(self, tooltip, on_unmount, on_exit, on_toggle_autostart=None, on_logout=None, on_open=None, root_ref=None):
        self.tooltip = tooltip
        self.on_unmount = on_unmount
        self.on_exit = on_exit
        self.on_toggle_autostart = on_toggle_autostart
        self.on_logout = on_logout
        self.on_open = on_open
        self._root_ref = root_ref
        self._hwnd = None
        self._hicon = None
        self._nid = None
        self._thread = None
        self._running = False
        self._menu_win = None
        self._WndProcType = ctypes.WINFUNCTYPE(
            ctypes.c_ssize_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._hwnd:
            try:
                ctypes.windll.user32.PostMessageW(self._hwnd, WM_DESTROY, 0, 0)
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=3)
        self._remove_icon()
        if self._hwnd:
            try:
                ctypes.windll.user32.DestroyWindow(self._hwnd)
            except Exception:
                pass
            self._hwnd = None
        if hasattr(self, '_class_name') and self._class_name:
            try:
                ctypes.windll.user32.UnregisterClassW(self._class_name, self._hinst if hasattr(self, '_hinst') else None)
            except Exception:
                pass
            self._class_name = None

    def _wnd_proc(self, hwnd, msg, wparam, lparam):
        if msg == WM_TRAYICON:
            if lparam == WM_LBUTTONUP:
                if self.on_open:
                    self.on_open()
                return 0
            if lparam == WM_RBUTTONUP:
                if hasattr(self, '_root_ref') and self._root_ref:
                    self._root_ref.after(0, self._show_tk_menu)
                return 0
            if lparam == WM_LBUTTONDBLCLK:
                if hasattr(self, '_root_ref') and self._root_ref:
                    self._root_ref.after(0, self._show_tk_menu)
            return 0
        if msg == WM_COMMAND:
            cmd_id = wparam & 0xFFFF
            self._handle_cmd(cmd_id)
            return 0
        if msg == WM_DESTROY:
            self._remove_icon()
            ctypes.windll.user32.PostQuitMessage(0)
            return 0
        return ctypes.windll.user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _handle_cmd(self, cmd_id):
        if cmd_id == IDM_UNMOUNT:
            if self.on_unmount:
                self.on_unmount()
        elif cmd_id == IDM_EXIT:
            if self.on_exit:
                self.on_exit()
        elif cmd_id == IDM_AUTOSTART:
            if self.on_toggle_autostart:
                self.on_toggle_autostart()
        elif cmd_id == IDM_LOGOUT:
            if self.on_logout:
                self.on_logout()
        elif cmd_id == IDM_OPEN:
            if self.on_open:
                self.on_open()

    def _run(self):
        user32 = ctypes.windll.user32

        class WNDCLASSEX(ctypes.Structure):
            _fields_ = [
                ("cbSize", wt.UINT),
                ("style", wt.UINT),
                ("lpfnWndProc", self._WndProcType),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wt.HINSTANCE),
                ("hIcon", wt.HICON),
                ("hCursor", wt.HANDLE),
                ("hbrBackground", wt.HBRUSH),
                ("lpszMenuName", wt.LPCWSTR),
                ("lpszClassName", wt.LPCWSTR),
                ("hIconSm", wt.HICON),
            ]

        self._wnd_proc_ref = self._WndProcType(self._wnd_proc)

        wc = WNDCLASSEX()
        wc.cbSize = ctypes.sizeof(WNDCLASSEX)
        wc.lpfnWndProc = self._wnd_proc_ref
        hinst = ctypes.windll.kernel32.GetModuleHandleW(None)
        wc.hInstance = hinst
        class_name = f"AlistDiskTrayClass_{id(self)}"
        wc.lpszClassName = class_name
        user32.RegisterClassExW(ctypes.byref(wc))
        self._class_name = class_name
        self._hinst = hinst

        HWND_MESSAGE = ctypes.c_void_p(-3)
        self._hwnd = user32.CreateWindowExW(
            0, class_name, "AlistDiskTray", 0,
            0, 0, 0, 0, HWND_MESSAGE, None, hinst, None)

        if not self._hwnd:
            print("[Tray] Failed to create message window")
            return

        self._hicon = _load_brand_icon()

        nid = NOTIFYICONDATA()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATA)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP
        nid.uCallbackMessage = WM_TRAYICON
        nid.hIcon = self._hicon
        nid.szTip = self.tooltip
        self._nid = nid

        ctypes.windll.shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))

        msg = wt.MSG()
        while self._running:
            ret = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
            if ret <= 0:
                break
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def _show_tk_menu(self):
        root = self._root_ref
        if not root:
            return

        if hasattr(self, '_menu_win') and self._menu_win and self._menu_win.winfo_exists():
            self._menu_win.destroy()
            self._menu_win = None

        if hasattr(self, '_close_timer') and self._close_timer:
            try:
                root.after_cancel(self._close_timer)
            except Exception:
                pass
            self._close_timer = None

        self._mouse_entered_menu = False

        menu = tk.Toplevel(root)
        menu.overrideredirect(True)
        menu.attributes("-topmost", True)
        menu.configure(bg="#C7D2E0")

        self._menu_win = menu

        container = tk.Frame(menu, bg="#FFFFFF", bd=0)
        container.pack(fill="both", expand=True, padx=1, pady=1)

        items = [
            ("", self.tooltip, None, False, False),
            None,
            ("\U0001f4c2", "打开磁盘", IDM_OPEN, False, False),
            None,
            ("\u2705" if is_autostart_enabled() else "\u25cb",
             "开机自动挂载", IDM_AUTOSTART, True, is_autostart_enabled()),
            None,
            ("\U0001f504", "切换账号", IDM_LOGOUT, False, False),
            ("\U0001f4e4", "卸载磁盘", IDM_UNMOUNT, False, False),
            ("\u274e", "退出程序", IDM_EXIT, False, False),
        ]

        C_MENU_TEXT = "#1E293B"
        C_MENU_HOVER = "#EFF6FF"
        C_MENU_TITLE = "#94A3B8"
        C_MENU_SEP = "#E2E8F0"

        _menu_closed = [False]

        def dismiss():
            if _menu_closed[0]:
                return
            _menu_closed[0] = True
            if hasattr(self, '_close_timer') and self._close_timer:
                try:
                    root.after_cancel(self._close_timer)
                except Exception:
                    pass
                self._close_timer = None
            try:
                if menu.winfo_exists():
                    menu.destroy()
            except Exception:
                pass
            self._menu_win = None

        menu.bind("<Escape>", lambda e: dismiss())

        def on_item_click(cmd_id):
            dismiss()
            if cmd_id is not None:
                self._handle_cmd(cmd_id)

        def on_item_enter(lbl):
            lbl.configure(bg=C_MENU_HOVER)

        def on_item_leave(lbl):
            lbl.configure(bg="#FFFFFF")

        for item in items:
            if item is None:
                sep = tk.Frame(container, bg=C_MENU_SEP, height=1)
                sep.pack(fill="x", padx=6, pady=3)
                continue

            emoji, text, cmd_id, is_toggle, toggle_state = item

            if cmd_id is None:
                row = tk.Frame(container, bg="#FFFFFF")
                row.pack(fill="x", padx=2, pady=0)
                lbl = tk.Label(row, text=f"  {text}", bg="#FFFFFF", fg=C_MENU_TITLE,
                               font=("Microsoft YaHei UI", 9), anchor="w",
                               padx=8, pady=5)
                lbl.pack(fill="x")
            else:
                row = tk.Frame(container, bg="#FFFFFF", cursor="hand2")
                row.pack(fill="x", padx=2, pady=0)

                display_text = f"  {emoji}  {text}" if emoji else f"  {text}"
                lbl = tk.Label(row, text=display_text, bg="#FFFFFF", fg=C_MENU_TEXT,
                               font=("Microsoft YaHei UI", 10), anchor="w",
                               padx=8, pady=5)
                lbl.pack(fill="x")

                lbl.bind("<Button-1>", lambda e, c=cmd_id: on_item_click(c))
                lbl.bind("<Enter>", lambda e, l=lbl: on_item_enter(l))
                lbl.bind("<Leave>", lambda e, l=lbl: on_item_leave(l))
                row.bind("<Button-1>", lambda e, c=cmd_id: on_item_click(c))
                row.bind("<Enter>", lambda e, l=lbl: on_item_enter(l))
                row.bind("<Leave>", lambda e, l=lbl: on_item_leave(l))

        menu.update_idletasks()
        sw = menu.winfo_screenwidth()
        sh = menu.winfo_screenheight()
        mw = 220
        mh = menu.winfo_reqheight()
        mx = sw - mw - 12
        my = sh - mh - 50
        menu.geometry(f"{mw}x{mh}+{mx}+{my}")

        def on_menu_enter(e):
            self._mouse_entered_menu = True
            if hasattr(self, '_close_timer') and self._close_timer:
                try:
                    root.after_cancel(self._close_timer)
                except Exception:
                    pass
                self._close_timer = None

        def on_menu_leave(e):
            if _menu_closed[0]:
                return
            if self._mouse_entered_menu:
                self._close_timer = root.after(3000, dismiss)

        menu.bind("<Enter>", on_menu_enter)
        menu.bind("<Leave>", on_menu_leave)
        container.bind("<Enter>", on_menu_enter)
        container.bind("<Leave>", on_menu_leave)

        self._close_timer = root.after(5000, dismiss)

    def _remove_icon(self):
        if self._nid:
            ctypes.windll.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid))
            self._nid = None
        if self._hicon:
            ctypes.windll.user32.DestroyIcon(self._hicon)

    def update_tooltip(self, text):
        self.tooltip = text
        if self._nid and self._hwnd:
            self._nid.szTip = text
            ctypes.windll.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self._nid))



class MountMonitor:
    def __init__(self, server, username, password, webdav_url, drive, label, drives=None, token="", alist_base_path="/公司文件"):
        self.server = server
        self.username = username
        self.password = password
        self.webdav_url = webdav_url
        self.drive = sanitize_drive_letter(drive)
        self.label = label
        self.drives = drives or []
        self.token = token
        self.alist_base_path = alist_base_path or "/公司文件"
        # 供本地 WebDAV 代理在令牌失效时静默重登（服务端重启/改密码/禁用启用后旧令牌立即失效）
        try:
            if server and username and password:
                _LIVE_CRED[server] = {"username": username, "password": password}
                if token:
                    _LIVE_TOKEN[server] = token
        except Exception:
            pass
        self._running = False
        self._thread = None
        self._net_running = False
        self._net_thread = None
        self._net_event = threading.Event()
        self._reconnect_count = 0
        self._last_cmd_fetch = time.time()
        self._last_notif_id = 0

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        self._net_running = True
        self._net_thread = threading.Thread(target=self._net_loop, daemon=True)
        self._net_thread.start()

    def stop(self):
        self._running = False
        self._net_running = False

    def _net_loop(self):
        """网络连通性看门狗：检测到“断->通”瞬间即唤醒重连监控，实现对 Wi-Fi 重连近乎实时的响应。"""
        last_up = None
        while self._net_running:
            # 10 秒一次探测即可：5 秒一次会让空闲客户端持续产生 TCP 连接与唤醒。
            time.sleep(10)
            try:
                up = is_network_available(self.server)
            except Exception:
                up = False
            if last_up is False and up:
                self._net_event.set()
            last_up = up

    def _wait_interval(self, interval):
        """等待 interval 秒，但网络恢复事件可立即唤醒（用于缩短掉线检测延迟）。"""
        remaining = interval
        while remaining > 0 and self._running:
            fired = self._net_event.wait(min(1.0, remaining))
            if fired:
                self._net_event.clear()
                return
            remaining -= 1.0

    def _loop(self):
        # 基础检测间隔 30s（原 10s）：盘符可用性检测会实际访问挂载点（os.path.exists
        # → rclone 目录缓存），空闲时每 10 秒一次同样会持续占用网络与 CPU。
        # 掉线检测延迟最多 30s，但恢复由网络看门狗事件立即唤醒，不影响重连体验。
        interval = 30         # 基础检测间隔（秒）
        max_interval = 300     # 最大 5 分钟
        miss = 0
        while self._running:
            if not self._running:
                break

            # 每 60 秒同步一次管理后台的远程命令（隐藏/恢复磁盘）+ 通知轮询
            now = time.time()
            if now - self._last_cmd_fetch >= 60:
                self._last_cmd_fetch = now
                try:
                    cmd_result = fetch_and_execute_commands(
                        self.server, self.username, self.password, token=self.token)
                    if cmd_result and cmd_result.get("remount"):
                        print("[Monitor] 服务端 base_path 已更新，正在重新挂载...")
                        self._remount_all()
                except Exception as e:
                    print(f"[Monitor] 命令同步异常: {e}")
                try:
                    self._poll_notifications()
                except Exception as e:
                    print(f"[Monitor] 通知轮询异常: {e}")

            # 逐盘判定可用性：多盘场景下若只检查“任意一个盘可用”，
            # 一个盘掉线时另一个盘还活着就永远不触发重连（旧实现的真实缺陷）。
            down = self._drives_down()
            if not down:
                miss = 0
                interval = 30
                self._wait_interval(interval)
                continue

            miss += 1
            # 首次未命中：短延时(2s)复查，过滤瞬时抖动，避免误触发重连
            if miss == 1:
                time.sleep(2)
                down = self._drives_down()
                if not down:
                    miss = 0
                    interval = 30
                    self._wait_interval(interval)
                    continue

            # 确认掉线，只重连真正掉线的盘
            self._reconnect_count += 1
            print(f"[Monitor] 断线检测，第{self._reconnect_count}次重连 (掉线: {','.join(down)}，间隔{interval}s)...")
            if not self._wait_net():
                self._wait_interval(interval)
                continue
            if not self._running:
                break
            self._remount_drives(down)
            if not self._drives_down():
                miss = 0
                interval = 30
                try:
                    self._show_toast("磁盘已重新连接", "莫朗远程磁盘已恢复挂载", 4)
                except Exception:
                    pass
                print("[Monitor] 重连成功!")
            else:
                interval = min(interval * 2, max_interval)
                print(f"[Monitor] 重连失败 (下次间隔{interval}s)")

    def _poll_notifications(self):
        if not self.token:
            return
        try:
            r = requests.get(
                f"{self.server}/api/auth/notifications",
                headers={"Authorization": f"Bearer {self.token}"},
                timeout=10)
            if r.status_code != 200:
                return
            notifs = r.json()
            if not isinstance(notifs, list):
                return
            for n in notifs:
                nid = n.get("id", 0)
                if nid <= self._last_notif_id:
                    continue
                if n.get("is_read"):
                    continue
                title = n.get("title", "")
                content = n.get("content", "")
                duration = n.get("duration", 5) or 5
                if title:
                    self._show_toast(title, content, duration)
                    self._last_notif_id = nid
                    try:
                        requests.post(
                            f"{self.server}/api/auth/notifications/{nid}/read",
                            headers={"Authorization": f"Bearer {self.token}"},
                            timeout=5)
                    except Exception:
                        pass
                break
        except Exception:
            pass

    def _show_toast(self, title, content, duration=5):
        try:
            _toast_queue.put((title, content, duration))
        except Exception:
            pass

    def _configured_drives(self):
        """返回 [(实际盘符, drives 配置项或 None), ...]

        盘符被占用而顺延时，这里必须返回实际挂载的盘符，
        否则健康检查会去盯着一个根本没挂的盘符。
        """
        if self.drives and len(self.drives) >= 1:
            return [(_actual_drive(d.get("drive_letter", "Z:")), d) for d in self.drives]
        return [(_actual_drive(self.drive), None)]

    def _drives_down(self):
        """返回当前不可用的盘符列表。逐盘判定，避免“任意一个盘可用就算正常”。"""
        down = []
        for dl, _d in self._configured_drives():
            if not is_drive_accessible(dl):
                down.append(dl)
        return down

    def _remount_all(self):
        self._remount_drives([dl for dl, _d in self._configured_drives()])

    def _remount_drives(self, letters):
        """只重连指定盘符，其它盘保持不动。整轮重连合并刷新（合计 2 次）。"""
        by_letter = {dl: d for dl, d in self._configured_drives()}
        _begin_shell_notify_batch()
        try:
            self._remount_drives_inner(letters, by_letter)
        finally:
            _end_shell_notify_batch()

    def _remount_drives_inner(self, letters, by_letter):
        for dl in letters:
            d = by_letter.get(dl)
            if d is None:
                mount_alist_path = self.alist_base_path
                proxy_cfg = _build_proxy_cfg(self.webdav_url, mount_alist_path, self.server, self.token, webdav_rel_path="")
                ok, msg = mount_webdav(self.webdav_url, self.username, self.password, dl, self.label,
                                       proxy_cfg=proxy_cfg)
                print(f"[Monitor] 重新挂载 {dl}: {'成功' if ok else '失败 - ' + msg}")
                if ok:
                    try:
                        setup_drive_ui(dl, self.label)
                        setup_sendto(dl, self.label)
                    except Exception:
                        pass
                continue
            wp = d.get("webdav_path", "")
            if wp:
                dir_name = wp.rstrip("/").split("/")[-1]
                cfg_label = d.get("label", "")
                lb = sanitize_label(cfg_label) if cfg_label else (
                    sanitize_label(dir_name) if dir_name else sanitize_label("远程磁盘"))
            else:
                lb = sanitize_label(d.get("label", "远程磁盘"))
            mount_url = self.webdav_url
            if wp:
                if not wp.startswith("/"):
                    wp = "/" + wp
                mount_url = self.webdav_url.rstrip("/") + wp
            config_name = f"ALIST_DRIVE_{dl.rstrip(':').upper()}"
            mount_alist_path = self.alist_base_path.rstrip("/") + (wp if wp else "")
            proxy_cfg = _build_proxy_cfg(self.webdav_url, mount_alist_path, self.server, self.token, webdav_rel_path=wp)
            ok, msg = mount_webdav(mount_url, self.username, self.password, dl, lb,
                                   config_name=config_name, proxy_cfg=proxy_cfg)
            print(f"[Monitor] 重新挂载 {dl}: {'成功' if ok else '失败 - ' + msg}")
            if ok:
                try:
                    setup_drive_ui(dl, lb)
                    setup_sendto(dl, lb)
                except Exception:
                    pass

    def _wait_net(self, max_s=60):
        for _ in range(max_s // 5):
            if not self._running:
                return False
            if is_network_available(self.server):
                return True
            time.sleep(5)
        return False


# ============================================================
# Login Window
# ============================================================

C_PRIMARY = "#2563EB"
C_PRIMARY_HOVER = "#1D4ED8"
C_DANGER = "#DC2626"
C_BG = "#F1F5F9"
C_CARD = "#FFFFFF"
C_SUBTEXT = "#64748B"
C_BORDER = "#E2E8F0"
C_TEXT = "#1E293B"
C_SUCCESS = "#27AE60"


class LoginWindow:
    def __init__(self, root, on_success, skip_auto_login=False):
        self.root = root
        self.on_success = on_success
        self.config = load_config()
        self._logging_in = False
        self._skip_auto_login = skip_auto_login
        self._mount_done = threading.Event()  # 线程安全的完成标志
        self._mount_ok = False
        self._mount_msg = ""
        self._build_ui()
        self._load_saved()

    def _build_ui(self):
        self.root.title("AlistDisk远程磁盘")
        self.root.geometry("400x520")
        self.root.resizable(False, False)
        self.root.configure(bg=C_BG)


        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth() - 400) // 2
        y = (self.root.winfo_screenheight() - 520) // 2
        self.root.geometry(f"+{x}+{y}")

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.bind("<Return>", lambda e: self._do_login())

        card = tk.Frame(self.root, bg=C_CARD, highlightbackground=C_BORDER, highlightthickness=1)
        card.place(relx=0.5, rely=0.48, anchor="center", width=340, height=440)

        tk.Label(card, text="ALISTDISK", bg=C_CARD, fg=C_PRIMARY,
                 font=("Segoe UI", 24, "bold")).pack(pady=(24, 0))
        tk.Label(card, text="远程磁盘挂载客户端", bg=C_CARD, fg=C_SUBTEXT,
                 font=("Microsoft YaHei UI", 10)).pack(pady=(2, 14))

        # 服务器地址 + 测试按钮
        f1 = tk.Frame(card, bg=C_CARD)
        f1.pack(fill="x", padx=28, pady=4)
        tk.Label(f1, text="服务器地址", bg=C_CARD, fg=C_SUBTEXT,
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w")
        sf = tk.Frame(f1, bg=C_CARD)
        sf.pack(fill="x", pady=(3, 0))
        self.e_server = tk.Entry(sf, font=("Consolas", 11), relief="solid", bd=1)
        self.e_server.pack(side="left", fill="x", expand=True)
        self.btn_test = tk.Label(sf, text="测试", bg=C_BORDER, fg=C_SUBTEXT,
                                  font=("Microsoft YaHei UI", 9), cursor="hand2",
                                  width=5, pady=3)
        self.btn_test.pack(side="right", padx=(4, 0))
        self.btn_test.bind("<Button-1>", lambda e: self._test_server())
        self.btn_test.bind("<Enter>", lambda e: self.btn_test.configure(bg=C_PRIMARY, fg="white"))
        self.btn_test.bind("<Leave>", lambda e: self.btn_test.configure(bg=C_BORDER, fg=C_SUBTEXT))

        f2 = tk.Frame(card, bg=C_CARD)
        f2.pack(fill="x", padx=28, pady=4)
        tk.Label(f2, text="用户名", bg=C_CARD, fg=C_SUBTEXT,
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w")
        uf = tk.Frame(f2, bg=C_CARD)
        uf.pack(fill="x", pady=(3, 0))
        self.e_user = tk.Entry(uf, font=("Microsoft YaHei UI", 11), relief="solid", bd=1)
        self.e_user.pack(side="left", fill="x", expand=True)
        tk.Label(uf, text="", bg=C_CARD, width=5, pady=3).pack(side="right", padx=(4, 0))

        # 密码 + 可见性切换
        f3 = tk.Frame(card, bg=C_CARD)
        f3.pack(fill="x", padx=28, pady=4)
        tk.Label(f3, text="密码", bg=C_CARD, fg=C_SUBTEXT,
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w")
        pf = tk.Frame(f3, bg=C_CARD)
        pf.pack(fill="x", pady=(3, 0))
        self.e_pwd = tk.Entry(pf, font=("Microsoft YaHei UI", 11), show="*", relief="solid", bd=1)
        self.e_pwd.pack(side="left", fill="x", expand=True)
        self._pwd_visible = False
        self.btn_eye = tk.Label(pf, text="\U0001F648", bg=C_CARD, fg=C_SUBTEXT,
                                 font=("Segoe UI Emoji", 13), cursor="hand2", width=3)
        self.btn_eye.pack(side="right", padx=(2, 0))
        self.btn_eye.bind("<Button-1>", lambda e: self._toggle_pwd_visibility())
        self.btn_eye.bind("<Enter>", lambda e: self.btn_eye.configure(fg=C_PRIMARY))
        self.btn_eye.bind("<Leave>", lambda e: self.btn_eye.configure(fg=C_SUBTEXT))

        f4 = tk.Frame(card, bg=C_CARD)
        f4.pack(fill="x", padx=28, pady=(6, 0))
        self.var_remember = tk.BooleanVar(value=False)
        self.var_auto = tk.BooleanVar(value=False)
        tk.Checkbutton(f4, text="记住密码", variable=self.var_remember,
                       bg=C_CARD, fg=C_SUBTEXT, selectcolor=C_CARD, activebackground=C_CARD,
                       font=("Microsoft YaHei UI", 9)).pack(side="left")
        tk.Checkbutton(f4, text="开机自动挂载", variable=self.var_auto,
                       bg=C_CARD, fg=C_SUBTEXT, selectcolor=C_CARD, activebackground=C_CARD,
                       font=("Microsoft YaHei UI", 9)).pack(side="right")

        # 状态 + 加载动画
        sf2 = tk.Frame(card, bg=C_CARD)
        sf2.pack(pady=(6, 0))
        self.lbl_status = tk.Label(sf2, text="", bg=C_CARD, fg=C_DANGER,
                                    font=("Microsoft YaHei UI", 9))
        self.lbl_status.pack(side="left")
        self._spinner_angle = 0
        self._spinner_canvas = tk.Canvas(sf2, width=16, height=16, bg=C_CARD, highlightthickness=0)
        self._spinner_canvas.pack(side="left", padx=(4, 0))
        self._spinner_canvas.pack_forget()

        self.btn = tk.Label(card, text="登  录", bg=C_PRIMARY, fg="white",
                            font=("Microsoft YaHei UI", 12, "bold"),
                            cursor="hand2", padx=60, pady=8)
        self.btn.pack(pady=(8, 4))
        self.btn.bind("<Button-1>", lambda e: self._do_login())
        self.btn.bind("<Enter>", lambda e: self.btn.configure(bg=C_PRIMARY_HOVER))
        self.btn.bind("<Leave>", lambda e: self.btn.configure(bg=C_PRIMARY))

        self.btn_chpwd = tk.Label(card, text="修改密码", bg=C_CARD, fg=C_SUBTEXT,
                                   font=("Microsoft YaHei UI", 9), cursor="hand2")
        self.btn_chpwd.pack(pady=(0, 8))
        self.btn_chpwd.bind("<Button-1>", lambda e: self._show_change_password())
        self.btn_chpwd.bind("<Enter>", lambda e: self.btn_chpwd.configure(fg=C_PRIMARY))
        self.btn_chpwd.bind("<Leave>", lambda e: self.btn_chpwd.configure(fg=C_SUBTEXT))

    def _toggle_pwd_visibility(self):
        self._pwd_visible = not self._pwd_visible
        if self._pwd_visible:
            self.e_pwd.config(show="")
            self.btn_eye.config(text="\U0001F441")
        else:
            self.e_pwd.config(show="*")
            self.btn_eye.config(text="\U0001F648")

    def _test_server(self):
        server = self.e_server.get().strip().rstrip("/")
        if not server:
            self._set_status("请输入服务器地址", C_DANGER)
            return
        self.btn_test.config(text="...", bg=C_SUBTEXT, fg="white")
        self.root.update()

        def _do_test():
            try:
                r = requests.get(f"{server}/api/health", timeout=5)
                if r.status_code == 200:
                    d = r.json()
                    msg = f"连接成功 v{d.get('version','?')} ({d.get('users',0)} 用户)"
                    self.root.after(0, lambda: self._set_status(msg, C_SUCCESS))
                    self.root.after(0, lambda: self.btn_test.config(text="OK", bg=C_SUCCESS, fg="white"))
                else:
                    self.root.after(0, lambda: self._set_status(f"服务器响应异常: HTTP {r.status_code}", C_DANGER))
                    self.root.after(0, lambda: self.btn_test.config(text="!", bg=C_DANGER, fg="white"))
            except Exception as ex:
                # 注意：except ... as ex 结束时 Python 会 del ex，而 after(0, lambda) 是
                # 稍后在 Tk 事件循环里执行的，直接引用 ex 会抛 NameError 导致提示永远不出现。
                # 必须先把消息固化进默认参数。
                err = f"连接失败: {ex}"
                self.root.after(0, lambda m=err: self._set_status(m, C_DANGER))
                self.root.after(0, lambda: self.btn_test.config(text="!", bg=C_DANGER, fg="white"))
            self.root.after(3000, lambda: self.btn_test.config(text="测试", bg=C_BORDER, fg=C_SUBTEXT))

        threading.Thread(target=_do_test, daemon=True).start()

    def _start_spinner(self):
        self._spinner_canvas.pack(side="left", padx=(4, 0))
        self._animate_spinner()

    def _stop_spinner(self):
        self._spinner_canvas.pack_forget()

    def _animate_spinner(self):
        if not self._logging_in:
            self._stop_spinner()
            return
        c = self._spinner_canvas
        c.delete("all")
        cx, cy, r = 8, 8, 6
        self._spinner_angle = (self._spinner_angle + 30) % 360
        import math
        for i in range(8):
            a = math.radians(self._spinner_angle + i * 45)
            alpha = 1.0 - i * 0.12
            x1 = cx + r * math.cos(a)
            y1 = cy + r * math.sin(a)
            color = C_PRIMARY if i < 2 else C_SUBTEXT if i < 5 else C_BORDER
            c.create_oval(x1 - 1.5, y1 - 1.5, x1 + 1.5, y1 + 1.5, fill=color, outline="")
        self.root.after(80, self._animate_spinner)

    def _load_saved(self):
        c = self.config
        if c.get("server"):
            self.e_server.delete(0, "end")
            self.e_server.insert(0, c.get("server", ""))
        if c.get("username"):
            self.e_user.insert(0, c.get("username", ""))
            if c.get("password"):
                self.e_pwd.insert(0, c.get("password", ""))
            self.var_remember.set(True)
        # 强化开机自启：已保存凭据且用户未显式关闭时，默认开启自动登录
        _auto = c.get("auto_login", None)
        if _auto is None:
            _auto = bool(c.get("username") and c.get("password"))
        self.var_auto.set(_auto)
        # 强化：--auto/--silent 启动即代表要自动登录，只要有保存的凭据就自动提交，
        # 不再依赖 auto_login 标志（避免加密配置里该字段缺失/为 False 时白启）。
        _auto_launch = "--auto" in sys.argv or "--silent" in sys.argv
        if not self._skip_auto_login and c.get("username") and c.get("password") and (c.get("auto_login") or _auto_launch):
            if _auto_launch:
                self.root.withdraw()
                self.root.overrideredirect(True)
                self.root.geometry("1x1+0+0")
                self.root.title("")
                self.root.attributes("-alpha", 0.0)
                def _block_map(evt):
                    try:
                        self.root.withdraw()
                        self.root.overrideredirect(True)
                        self.root.geometry("1x1+0+0")
                        self.root.attributes("-alpha", 0.0)
                    except Exception:
                        pass
                    return "break"
                self.root.bind("<Map>", _block_map)
            self.root.after(300, self._do_login)

    def _set_status(self, text, color=C_DANGER):
        self.lbl_status.config(text=text, fg=color)

    def _do_login(self):
        if self._logging_in:
            return
        server = self.e_server.get().strip().rstrip("/")
        username = self.e_user.get().strip()
        password = self.e_pwd.get()

        if not server:
            self._set_status("请输入服务器地址"); return
        if not username:
            self._set_status("请输入用户名"); return
        if not password:
            self._set_status("请输入密码"); return

        remember = self.var_remember.get()
        auto = self.var_auto.get()

        self._logging_in = True
        self._mount_done.clear()
        self._mount_ok = False
        self._poll_count = 0
        self.btn.config(state="disabled", bg="#94A3B8")
        self._set_status("正在验证...", C_SUBTEXT)
        self._start_spinner()

        threading.Thread(
            target=self._login_thread,
            args=(server, username, password, remember, auto),
            daemon=True).start()

        # 轮询挂载结果（主线程检查，避免 root.after 从后台线程调用）
        self._poll_mount()

    def _poll_mount(self):
        """主线程轮询挂载结果"""
        if self._mount_done.is_set():
            if self._mount_ok:
                self._logging_in = False
                self._stop_spinner()
                self.on_success(self._auth_data, self._password)
            else:
                self._fail(self._mount_msg)
            return
        # 超时保护：最多等待 60 秒（600 × 100ms）
        self._poll_count = getattr(self, '_poll_count', 0) + 1
        if self._poll_count >= 600:
            self._fail("挂载响应超时，请检查网络和 rclone 状态")
            return
        # 继续轮询
        self.root.after(100, self._poll_mount)

    def _login_thread(self, server, username, password, remember, auto):
        try:
            enc_pwd, encrypted = _rsa_encrypt_password(server, password)
            r = requests.post(
                f"{server}/api/auth/login",
                json={"username": username, "password": enc_pwd, "encrypted": encrypted},
                timeout=10)
            if r.status_code != 200:
                try:
                    data = r.json()
                except Exception:
                    data = {}
                self._mount_msg = data.get("error", f"认证失败 (HTTP {r.status_code})")
                self._mount_done.set()
                return
            data = r.json()
            print(f"[DEBUG] Login response drives: {data.get('drives', [])}")
        except requests.exceptions.ConnectionError:
            self._mount_msg = "无法连接服务器"
            self._mount_done.set()
            return
        except requests.exceptions.Timeout:
            self._mount_msg = "连接超时"
            self._mount_done.set()
            return
        except Exception as e:
            self._mount_msg = f"网络错误: {e}"
            self._mount_done.set()
            return

        if not data.get("success"):
            self._mount_msg = data.get("error", "认证失败")
            self._mount_done.set()
            return

        self.config.update({
            "server": server, "username": username,
            "password": password if remember else "",
            "remember_password": remember, "auto_login": auto,
            "drive": data.get("drive", "Z:"),
            "label": data.get("label", "远程磁盘"),
            "drives": data.get("drives", []),
        })
        save_config(self.config)

        # 上报硬件信息（后台线程，不阻塞挂载）
        threading.Thread(
            target=_send_system_info,
            args=(server, data.get("token", "")),
            daemon=True
        ).start()

        # 在主线程更新状态文字
        self.root.after(0, self._set_status, "认证成功，正在挂载...", "#27AE60")

        # 认证完成即视为登录成功，挂载统一交给 on_success → 主流程的挂载线程。
        # 以前这里也挂一遍、on_success 又整体清理重挂一遍，日志里 Z/L 各出现
        # 两次挂载记录，既慢又容易留下旧 rclone 进程。
        self._auth_data = data
        self._password = password
        self._mount_ok = True
        self._mount_done.set()

    def _do_mount_legacy(self, auth_data, password, auto):
        """已停用：旧版“登录窗口内挂载”实现，保留代码以便回溯。

        挂载入口已统一到 on_login_success 里的 _do_mount_bg（含盘符顺延
        与失败提示），此函数不再被调用。
        """
        """在后台线程执行挂载（支持多盘符）"""
        webdav_url = auth_data["webdav_url"]
        drive = sanitize_drive_letter(auth_data.get("drive", "Z:"))
        label = sanitize_label(auth_data.get("label", "远程磁盘"))
        username = auth_data["username"]
        drives = auth_data.get("drives", [])
        server = self.config.get("server", "http://YOUR_SERVER_IP:9800")
        token = auth_data.get("token", "")
        alist_base_path = auth_data.get("alist_base_path", "/公司文件") or "/公司文件"
        logging.info(f"[登录] base_path={alist_base_path!r} "
                     f"drives={[(d.get('drive_letter'), d.get('webdav_path')) for d in drives]}")


        if not is_winfsp_installed():
            self.root.after(0, self._set_status, "首次运行，正在安装 WinFsp...", C_SUBTEXT)
            ok, msg = install_winfsp()
            if not ok:
                self._mount_msg = f"WinFsp 安装失败: {msg}"
                self._mount_done.set()
                return
            time.sleep(2)

        if not os.path.exists(RCLONE_EXE):
            self._mount_msg = "找不到 rclone.exe"
            self._mount_done.set()
            return

        if drives and len(drives) >= 1:
            first_ok = False
            failed_drives = []  # (dl, lb, cat, detail, alist_path)
            for i, d in enumerate(drives):
                dl = _actual_drive(d.get("drive_letter", "Z:"))
                wp = d.get("webdav_path", "")
                if wp:
                    dir_name = wp.rstrip("/").split("/")[-1]
                    cfg_label = d.get("label", "")
                    # 优先使用后台配置的磁盘标签，fallback 才用 AList 目录名
                    lb = sanitize_label(cfg_label) if cfg_label else (sanitize_label(dir_name) if dir_name else sanitize_label("远程磁盘"))
                else:
                    lb = sanitize_label(d.get("label", "远程磁盘"))
                mount_url = webdav_url
                if wp:
                    if not wp.startswith("/"):
                        wp = "/" + wp
                    mount_url = webdav_url.rstrip("/") + wp
                config_name = f"ALIST_DRIVE_{dl.rstrip(':').upper()}"
                mount_alist_path = alist_base_path.rstrip("/") + (wp if wp else "")
                proxy_cfg = _build_proxy_cfg(webdav_url, mount_alist_path, server, token, webdav_rel_path=wp)
                ok, msg = mount_webdav(mount_url, username, password, dl, lb,
                                       config_name=config_name, proxy_cfg=proxy_cfg)
                if ok:
                    try:
                        setup_drive_ui(dl, lb)
                        setup_sendto(dl, lb)
                    except Exception:
                        pass
                    if not first_ok:
                        first_ok = True
                else:
                    _kill_own_rclone(dl)
                    cat, detail = _classify_mount_failure(msg)
                    failed_drives.append((dl, lb, cat, detail, mount_alist_path))
                    if i == 0:
                        self._mount_msg = msg
                        self._mount_done.set()
                        # 首盘（通常为 Z）失败时，也给出账号检查提示
                        if failed_drives:
                            self._notify_mount_failures(failed_drives)
                        return
                    print(f"[Mount] 盘符 {dl} 挂载失败: {msg}")
            # 部分盘挂载失败（典型：Y 盘卡住），给用户明确提示检查账号
            if failed_drives:
                self._notify_mount_failures(failed_drives)
        else:
            mount_alist_path = alist_base_path
            proxy_cfg = _build_proxy_cfg(webdav_url, mount_alist_path, server, token, webdav_rel_path="")
            ok, msg = mount_webdav(webdav_url, username, password, drive, label, proxy_cfg=proxy_cfg)
            if not ok:
                self._mount_msg = msg
                self._mount_done.set()
                return
            try:
                setup_drive_ui(drive, label)
                setup_sendto(drive, label)
            except Exception:
                pass

        if auto:
            try:
                ensure_autostart_registered()
            except Exception:
                pass

        self._auth_data = auth_data
        self._password = password
        self._mount_ok = True
        self._mount_done.set()

    def _notify_mount_failures(self, failed):
        """挂载后有部分盘失败时，弹出明确提示，引导用户检查 AList 账号。

        failed: list of (dl, lb, cat, detail, alist_path)"""
        try:
            blocks = []
            for dl, lb, cat, detail, alist_path in failed:
                if cat == "access":
                    blocks.append(
                        f"● {dl} 盘（{lb}）挂载失败\n"
                        f"   原因：AList 拒绝访问（401/403）——该登录账号在 AList 中可能"
                        f"尚未创建用户，或没有该目录的访问权限。\n"
                        f"   目录：{alist_path}\n"
                        f"   建议：请到 AList 后台确认此账号已创建用户并拥有该目录权限；"
                        f"若刚创建/修改，请稍后重新登录，或联系管理员。"
                    )
                else:
                    blocks.append(
                        f"● {dl} 盘（{lb}）挂载失败：{detail}\n"
                        f"   目录：{alist_path}\n"
                        f"   建议：检查网络与服务器连接，或重新登录后再试。"
                    )
            text = "部分磁盘挂载失败，请检查账号：\n\n" + "\n\n".join(blocks)
            title = "AlistDisk 挂载提示"
            # 在后台线程用原生 MessageBox 弹出，避免与 tkinter 主线程冲突
            try:
                ctypes.windll.user32.MessageBoxW(0, text, title, 0x00040030)  # TOPMOST + ICONWARNING
            except Exception:
                try:
                    messagebox.showwarning(title, text)
                except Exception:
                    pass
        except Exception:
            pass

    def _fail(self, msg):
        self._logging_in = False
        self._stop_spinner()
        self._set_status(msg)
        self.btn.config(state="normal", bg=C_PRIMARY)
        if ("--auto" in sys.argv or "--silent" in sys.argv) and _app_state.get("root"):
            _ensure_auto_reconnect_tray()
            _schedule_auto_background_retry()

    def _schedule_auto_retry(self):
        pass

    def _auto_retry(self):
        pass

    def _show_change_password(self):
        if self._logging_in:
            return
        dlg = tk.Toplevel(self.root)
        dlg.title("修改密码")
        dlg.geometry("360x320")
        dlg.resizable(False, False)
        dlg.configure(bg=C_CARD)
        dlg.attributes("-topmost", True)
        dlg.transient(self.root)
        dlg.grab_set()

        dlg.update_idletasks()
        x = (dlg.winfo_screenwidth() - 360) // 2
        y = (dlg.winfo_screenheight() - 320) // 2
        dlg.geometry(f"+{x}+{y}")

        tk.Label(dlg, text="修改密码", bg=C_CARD, fg=C_PRIMARY,
                 font=("Microsoft YaHei UI", 16, "bold")).pack(pady=(20, 12))

        f1 = tk.Frame(dlg, bg=C_CARD)
        f1.pack(fill="x", padx=30, pady=4)
        tk.Label(f1, text="当前密码", bg=C_CARD, fg=C_SUBTEXT,
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w")
        e_old = tk.Entry(f1, font=("Microsoft YaHei UI", 11), show="*", relief="solid", bd=1)
        e_old.pack(fill="x", pady=(2, 0))

        f2 = tk.Frame(dlg, bg=C_CARD)
        f2.pack(fill="x", padx=30, pady=4)
        tk.Label(f2, text="新密码", bg=C_CARD, fg=C_SUBTEXT,
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w")
        e_new = tk.Entry(f2, font=("Microsoft YaHei UI", 11), show="*", relief="solid", bd=1)
        e_new.pack(fill="x", pady=(2, 0))

        f3 = tk.Frame(dlg, bg=C_CARD)
        f3.pack(fill="x", padx=30, pady=4)
        tk.Label(f3, text="确认新密码", bg=C_CARD, fg=C_SUBTEXT,
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w")
        e_confirm = tk.Entry(f3, font=("Microsoft YaHei UI", 11), show="*", relief="solid", bd=1)
        e_confirm.pack(fill="x", pady=(2, 0))

        lbl_msg = tk.Label(dlg, text="", bg=C_CARD, fg=C_DANGER,
                           font=("Microsoft YaHei UI", 9), wraplength=300)
        lbl_msg.pack(pady=(6, 0))

        def do_change():
            server = self.e_server.get().strip().rstrip("/")
            username = self.e_user.get().strip()
            old_pwd = e_old.get()
            new_pwd = e_new.get()
            confirm_pwd = e_confirm.get()

            if not server or not username:
                lbl_msg.config(text="请先填写服务器地址和用户名", fg=C_DANGER)
                return
            if not old_pwd:
                lbl_msg.config(text="请输入当前密码", fg=C_DANGER)
                return
            if not new_pwd or len(new_pwd) < 6:
                lbl_msg.config(text="新密码至少6个字符", fg=C_DANGER)
                return
            if len(new_pwd) > 128:
                lbl_msg.config(text="新密码不能超过128个字符", fg=C_DANGER)
                return
            if new_pwd != confirm_pwd:
                lbl_msg.config(text="两次输入的新密码不一致", fg=C_DANGER)
                return
            if old_pwd == new_pwd:
                lbl_msg.config(text="新密码不能与当前密码相同", fg=C_DANGER)
                return

            lbl_msg.config(text="正在修改...", fg=C_SUBTEXT)
            dlg.update()

            def _change_thread():
                try:
                    enc_old_pwd, old_enc = _rsa_encrypt_password(server, old_pwd)
                    r_login = requests.post(
                        f"{server}/api/auth/login",
                        json={"username": username, "password": enc_old_pwd, "encrypted": old_enc},
                        timeout=10)
                    login_data = r_login.json()
                    if r_login.status_code != 200 or not login_data.get("success"):
                        dlg.after(0, lambda: lbl_msg.config(text="当前密码错误", fg=C_DANGER))
                        return
                    token = login_data.get("token", "")
                    if not token:
                        dlg.after(0, lambda: lbl_msg.config(text="获取令牌失败", fg=C_DANGER))
                        return


                    enc_new, new_enc = _rsa_encrypt_password(server, new_pwd)
                    use_enc = old_enc and new_enc
                    r = requests.post(
                        f"{server}/api/auth/change-password",
                        json={"old_password": enc_old_pwd if use_enc else old_pwd,
                              "new_password": enc_new if use_enc else new_pwd,
                              "encrypted": use_enc},
                        headers={"Authorization": f"Bearer {token}"},
                        timeout=10)
                    result = r.json()
                    if r.status_code == 200 and result.get("success"):
                        dlg.after(0, lambda: lbl_msg.config(text="密码修改成功！", fg="#27AE60"))
                        self.e_pwd.delete(0, tk.END)
                        self.config["password"] = ""
                        self.config["remember_password"] = False
                        save_config(self.config)
                        dlg.after(1200, dlg.destroy)
                    else:
                        dlg.after(0, lambda: lbl_msg.config(
                            text=result.get("error", "修改失败"), fg=C_DANGER))
                except requests.exceptions.ConnectionError:
                    dlg.after(0, lambda: lbl_msg.config(text="无法连接服务器", fg=C_DANGER))
                except Exception as ex:
                    # 同上：先固化消息，避免 lambda 执行时 ex 已被删除（NameError）
                    err = f"错误: {ex}"
                    dlg.after(0, lambda m=err: lbl_msg.config(text=m, fg=C_DANGER))

            threading.Thread(target=_change_thread, daemon=True).start()

        btn_frame = tk.Frame(dlg, bg=C_CARD)
        btn_frame.pack(pady=(10, 0))
        tk.Button(btn_frame, text="确认修改", command=do_change,
                  bg=C_PRIMARY, fg="white", font=("Microsoft YaHei UI", 10, "bold"),
                  relief="flat", padx=20, pady=4, cursor="hand2").pack(side="left", padx=8)
        tk.Button(btn_frame, text="取消", command=dlg.destroy,
                  bg="#E2E8F0", fg=C_TEXT, font=("Microsoft YaHei UI", 10),
                  relief="flat", padx=20, pady=4, cursor="hand2").pack(side="left", padx=8)

    def _on_close(self):
        try:
            _kill_own_rclone()
        except Exception:
            pass
        try:
            if os.path.exists(PID_FILE):
                os.remove(PID_FILE)
        except Exception:
            pass
        self.root.destroy()


# ============================================================
# Main
# ============================================================

def _ask_unmount_password(root, drive, username, password):
    """自定义密码确认弹窗（兼容 root withdrawn 状态）"""
    try:
        was_hidden = not root.winfo_viewable()
    except Exception:
        was_hidden = True

    if was_hidden:
        try:
            root.withdraw()
        except Exception:
            pass

    result = [None]
    C_TEXT = "#1E293B"
    C_HINT = "#475569"

    try:
        dlg = tk.Toplevel(root)
        dlg.title("卸载确认")
        dlg.geometry("380x284")
        dlg.resizable(False, False)
        dlg.configure(bg=C_CARD)
        dlg.attributes("-topmost", True)
        dlg.grab_set()

        dlg.update_idletasks()
        x = (dlg.winfo_screenwidth() - 380) // 2
        y = (dlg.winfo_screenheight() - 284) // 2
        dlg.geometry(f"+{x}+{y}")

        tk.Label(dlg, text="\u26a0\ufe0f  卸载确认", bg=C_CARD, fg=C_PRIMARY,
                 font=("Segoe UI", 16, "bold")).pack(pady=(20, 6))
        tk.Label(dlg, text=f"\U0001f511  请输入密码以确认卸载 {drive}",
                 bg=C_CARD, fg=C_TEXT,
                 font=("Microsoft YaHei UI", 10)).pack(pady=(0, 4))
        tk.Label(dlg, text="仅断开本机盘符，服务器上的文件不受影响",
                 bg=C_CARD, fg=C_HINT,
                 font=("Microsoft YaHei UI", 9)).pack(pady=(0, 10))

        pwd_var = tk.StringVar()
        entry = tk.Entry(dlg, textvariable=pwd_var, show="\u25cf",
                         font=("Microsoft YaHei UI", 13), relief="solid", bd=1)
        entry.pack(fill="x", padx=44)

        status_lbl = tk.Label(dlg, text="", bg=C_CARD, fg=C_DANGER,
                              font=("Microsoft YaHei UI", 9))
        status_lbl.pack(pady=(4, 0))

        def do_verify():
            pwd = pwd_var.get()
            if not pwd:
                status_lbl.config(text="\u274c  请输入密码")
                return
            config = load_config()
            server_url = config.get("server", "")
            verified = False
            try:
                enc_pwd, encrypted = _rsa_encrypt_password(server_url, pwd)
                r = requests.post(
                    f"{server_url}/api/auth/login",
                    json={"username": username, "password": enc_pwd, "encrypted": encrypted}, timeout=10)
                if r.status_code == 200:
                    d = r.json()
                    if d.get("success"):
                        verified = True
            except Exception:
                if pwd == password:
                    verified = True
            if verified:
                result[0] = True
                dlg.destroy()
            else:
                status_lbl.config(text="\u274c  密码错误，请重试")
                entry.delete(0, "end")

        entry.bind("<Return>", lambda e: do_verify())

        btn_f = tk.Frame(dlg, bg=C_CARD)
        btn_f.pack(pady=(12, 0))
        tk.Label(btn_f, text="\u2705  确  认", bg=C_PRIMARY, fg="white",
                 font=("Microsoft YaHei UI", 10, "bold"),
                 cursor="hand2", padx=20, pady=5
                 ).bind("<Button-1>", lambda e: do_verify())

        def cancel():
            result[0] = None
            dlg.destroy()

        tk.Label(dlg, text="\u274e  取消", bg=C_CARD, fg=C_HINT,
                 font=("Microsoft YaHei UI", 9), cursor="hand2"
                 ).bind("<Button-1>", lambda e: cancel())

        dlg.protocol("WM_DELETE_WINDOW", cancel)
        entry.focus_set()
        dlg.wait_window()
    except Exception as e:
        print(f"[Unmount] 密码弹窗异常: {e}")

    return result[0]


def _do_self_uninstall():
    """AlistDisk 自身卸载：清理所有数据、注册表、快捷方式，然后删除自身"""
    CNW = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)

    # 0. 确认对话框
    MB_YESNO = 0x00000004
    MB_ICONQUESTION = 0x00000020
    MB_TOPMOST = 0x00040000
    MB_ICONWARNING = 0x00000030
    IDYES = 6
    ret = ctypes.windll.user32.MessageBoxW(
        0,
        "确定要卸载 AlistDisk远程磁盘 吗？\n\n"
        "将清理以下内容：\n"
        "  · 程序文件及安装目录\n"
        "  · 桌面快捷方式和开机自启\n"
        "  · 配置文件和缓存数据\n"
        "  · 注册表相关条目\n\n"
        "注：WinFsp 驱动不会被卸载（可能被其他程序使用）。",
        "AlistDisk远程磁盘 卸载",
        MB_YESNO | MB_ICONQUESTION | MB_TOPMOST
    )
    if ret != IDYES:
        sys.exit(0)

    # 1. 终止 rclone 进程
    try:
        proc = subprocess.Popen(
            ["tasklist", "/FI", "IMAGENAME eq rclone.exe", "/FO", "CSV", "/NH"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=CNW)
        stdout, _ = proc.communicate(timeout=5)
        for line in stdout.decode("utf-8", errors="replace").split("\n"):
            line = line.strip()
            if "rclone" in line.lower():
                parts = line.split(",")
                if len(parts) >= 2:
                    pid = parts[1].strip('"')
                    _terminate_pid(pid)
    except Exception:
        pass

    # 2. 断开所有 WebDAV 挂载 + 强制释放 WinFsp 本地盘符（含僵尸）
    try:
        proc = subprocess.Popen(
            ["net", "use"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=CNW)
        stdout, _ = proc.communicate(timeout=5)
        for line in stdout.decode("utf-8", errors="replace").split("\n"):
            if "\\\\" in line and "WebDAV" in line:
                parts = line.split()
                for p in parts:
                    if len(p) == 2 and p[1] == ":":
                        subprocess.Popen(
                            ["net", "use", p, "/delete", "/y"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=CNW)
    except Exception:
        pass
    # WinFsp 本地挂载（Z-P）必须用 mountvol/fsutil 释放，net use 对其无效
    for _dl in "ZYXWVUTSRQP":
        try:
            _force_release_drive_letter(_dl + ":")
        except Exception:
            pass

    # 3. 删除开机自启快捷方式
    startup = os.path.join(
        os.environ.get("APPDATA", ""),
        r"Microsoft\Windows\Start Menu\Programs\Startup",
        "AlistDisk.lnk")
    try:
        if os.path.exists(startup):
            os.remove(startup)
    except Exception:
        pass

    # 4. 删除桌面快捷方式
    desktop = os.path.join(os.path.expanduser("~"), "Desktop", "AlistDisk远程磁盘.lnk")
    try:
        if os.path.exists(desktop):
            os.remove(desktop)
    except Exception:
        pass

    # 5. 删除 SendTo 快捷方式（按盘符通配，清理所有本客户端创建的，避免标签不一致残留）
    cleanup_all_sendto()

    # 6. 删除配置目录（含 _shortcut.vbs 等）
    appdata = os.environ.get("APPDATA", "")
    config_dir = os.path.join(appdata, "AlistDisk")
    try:
        if os.path.isdir(config_dir):
            shutil.rmtree(config_dir, ignore_errors=True)
    except Exception:
        pass

    # 7. 清理注册表（HKCU + HKLM 都检查）
    reg_paths = [
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AlistDisk"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AlistDisk"),
    ]
    for hive, path in reg_paths:
        try:
            parent = "\\".join(path.split("\\")[:-1])
            key_name = path.split("\\")[-1]
            key = winreg.OpenKey(hive, parent, 0, winreg.KEY_ALL_ACCESS)
            winreg.DeleteKey(key, key_name)
            winreg.CloseKey(key)
        except Exception:
            pass

    # 清理驱动器图标注册表
    for letter in "DEFGHIJKLMNOPQRSTUVWXYZ":
        for sub in ("DefaultIcon", "DefaultLabel"):
            try:
                key_path = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\{letter}"
                key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_ALL_ACCESS)
                winreg.DeleteValue(key, sub)
                winreg.CloseKey(key)
            except Exception:
                pass
        # 尝试删除空的盘符 key
        try:
            parent_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons"
            parent = winreg.OpenKey(winreg.HKEY_CURRENT_USER, parent_path, 0, winreg.KEY_ALL_ACCESS)
            winreg.DeleteKey(parent, letter)
            winreg.CloseKey(parent)
        except Exception:
            pass
        # 清理 setup_drive_ui 写入的 Classes 路径
        try:
            cls_path = rf"SOFTWARE\Classes\Applications\explorer.exe\Drives\{letter}"
            cls_parent = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"SOFTWARE\Classes\Applications\explorer.exe\Drives",
                0, winreg.KEY_ALL_ACCESS)
            winreg.DeleteKey(cls_parent, letter)
            winreg.CloseKey(cls_parent)
        except Exception:
            pass

    # 8. 延迟删除安装目录（使用 Python 子进程，避免 bat 自删除被杀软标记）
    install_dir = os.path.dirname(os.path.abspath(sys.executable))
    exe_path = os.path.abspath(sys.executable)
    _cleanup_script = os.path.join(
        os.environ.get("TEMP", r"C:\Windows\Temp"), "md_cleanup.py")
    with open(_cleanup_script, "w", encoding="utf-8") as f:
        f.write(
            "import os, time, shutil\n"
            f"target_dir = {repr(install_dir)}\n"
            f"target_exe = {repr(exe_path)}\n"
            "for i in range(10):\n"
            "    time.sleep(1)\n"
            "    try:\n"
            "        if os.path.exists(target_exe):\n"
            "            os.remove(target_exe)\n"
            "    except Exception:\n"
            "        pass\n"
            "    if not os.path.exists(target_exe):\n"
            "        break\n"
            "try:\n"
            "    if os.path.isdir(target_dir):\n"
            "        shutil.rmtree(target_dir, ignore_errors=True)\n"
            "except Exception:\n"
            "    pass\n"
            "try:\n"
            "    os.remove(__file__)\n"
            "except Exception:\n"
            "    pass\n"
        )

    # 9. 启动清理子进程
    subprocess.Popen(
        [sys.executable, _cleanup_script],
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000) |
        getattr(subprocess, 'DETACHED_PROCESS', 0x8))

    # 10. 最小清理后退出
    try:
        _kill_own_rclone()
    except Exception:
        pass
    try:
        if os.path.exists(PID_FILE):
            os.remove(PID_FILE)
    except Exception:
        pass
    os._exit(0)


def _setup_file_logging():
    """把运行日志同时写入 %APPDATA%\\AlistDisk\\alistdisk_client.log。

    客户端是窗口程序，stderr 不可见；回收代理、心跳、重连这些后台线程的问题
    此前完全无法排查（2026-12-09 定位“删除没进回收站”时无从下手）。
    """
    try:
        from logging.handlers import RotatingFileHandler
        p = os.path.join(DATA_DIR, "alistdisk_client.log")
        h = RotatingFileHandler(p, maxBytes=4 * 1024 * 1024, backupCount=2, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        root = logging.getLogger()
        root.addHandler(h)
        if root.level > logging.INFO:
            root.setLevel(logging.INFO)
        return h
    except Exception:
        return None


def main():
    _setup_file_logging()
    if "--uninstall" in sys.argv:
        _do_self_uninstall()
        return

    # 单实例保护：防止同时运行多个客户端
    # 使用 PID 文件 + 文件锁代替命名 Mutex，避免杀软误报
    _SINGLE_INSTANCE_FILE = os.path.join(
        os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "AlistDisk", "client.lock")
    _instance_lock_fd = None
    _already_running = False
    try:

        os.makedirs(os.path.dirname(_SINGLE_INSTANCE_FILE), exist_ok=True)
        # 用内核命名互斥体做原子判重：CreateMutexW 是系统级原子操作，
        # 两个进程同时启动只可能有一个拿到。旧实现是“先查锁文件存在、再写 PID”，
        # 双击两次会双开，两个监控各自上报、日志互相覆盖（2026-12-10 实测 4 个进程）。
        # 句柄全程不关闭，进程退出由系统自动释放；残留文件不影响判断。
        _k32 = ctypes.windll.kernel32
        _mutex_handle = _k32.CreateMutexW(None, False, "Global\\AlistDiskClientSingleton_v2")
        if _mutex_handle and _k32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            _already_running = True
            try:
                _k32.CloseHandle(_mutex_handle)
            except Exception:
                pass
        else:
            _instance_lock_fd = _mutex_handle
    except (OSError, IOError, PermissionError):
        _already_running = True
    if _already_running:
        try:
            hwnd = ctypes.windll.user32.FindWindowW(None, "AlistDiskLogin")
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 9)
                ctypes.windll.user32.SetForegroundWindow(hwnd)
        except Exception:
            pass
        return

    # 配置 Windows 安全区域，避免从挂载盘打开文件时弹出 Internet 安全提示。
    # 在用户上下文执行（HKCU），无需管理员权限。
    try:
        _configure_security_zones()
    except Exception:
        pass

    # 自启自愈：有保存凭据时，每次启动都检查并（重新）注册开机自启触发器，
    # 这样即使杀软/Defender 清掉计划任务或注册表项，下次启动即可自动恢复，
    # 不再依赖用户手动重新勾选。
    try:
        if getattr(sys, "frozen", False):
            ensure_autostart_registered()
            print("[AutoStart] 自愈：已检查/重新注册开机自启触发器")
    except Exception as e:
        print(f"[AutoStart] 自愈异常: {e}")

    auto_mode = "--auto" in sys.argv or "--silent" in sys.argv

    # 开机【不再】自动隐藏/脱机任何磁盘（含非系统盘 D:/E: 等）。
    # 历史曾因“开机重新隐藏磁盘”在普通机器上把用户真实本地盘脱机，
    # 并可能触发 UAC/PowerShell 黑窗口。磁盘隐藏（kiosk 锁定盘）仅保留为
    # 管理后台显式下发的远程命令（fetch_and_execute_commands -> hide_disks），
    # 启动阶段一律不自动执行，杜绝误伤真实本地盘与启动黑窗口。

    root = tk.Tk()
    if auto_mode:
        root.overrideredirect(True)
        root.geometry("1x1+0+0")
        root.title("")
        root.attributes("-alpha", 0.0)
        root.withdraw()
        def _auto_block_map(evt):
            try:
                root.withdraw()
                root.overrideredirect(True)
                root.geometry("1x1+0+0")
                root.attributes("-alpha", 0.0)
            except Exception:
                pass
            return "break"
        root.bind("<Map>", _auto_block_map)
        def _auto_force_hide():
            try:
                hwnd = ctypes.windll.user32.FindWindowW(None, 'AlistDisk\u8fdc\u7a0b\u78c1\u76d8')
                if hwnd:
                    ctypes.windll.user32.ShowWindow(hwnd, 0)
                    style = ctypes.windll.user32.GetWindowLongW(hwnd, -16)
                    ctypes.windll.user32.SetWindowLongW(hwnd, -16, style & ~0x10000000)
            except Exception:
                pass
            if _app_state.get("monitor") is None:
                root.after(300, _auto_force_hide)
        root.after(50, _auto_force_hide)

    _app_state["root"] = root

    def _full_cleanup(drive, label, drives=None):
        """彻底清理并退出"""
        global _file_log_observer, _all_file_log_observers, _file_log_uploader_stop
        if _file_log_uploader_stop:
            _file_log_uploader_stop.set()
        for obs in _all_file_log_observers:
            stop_file_log_monitor(obs)
        _all_file_log_observers.clear()
        _file_log_observer = None
        if _app_state.get("monitor"):
            _app_state["monitor"].stop()
            _app_state["monitor"] = None
        if _app_state.get("tray"):
            _app_state["tray"].stop()
            _app_state["tray"] = None
        if drives and len(drives) >= 1:
            for i, d in enumerate(drives):
                dl = _actual_drive(d.get("drive_letter", "Z:"))
                lb = sanitize_label(d.get("label", "远程磁盘"))
                thorough_unmount(dl, lb, remove_autostart_flag=(i == len(drives) - 1))
        else:
            thorough_unmount(drive, label)
        try:
            root.destroy()
        except Exception:
            pass

    def on_login_success(auth_data, password):

        _app_state["on_login_success"] = on_login_success
        if auto_mode:
            root.withdraw()
            root.overrideredirect(True)
            root.geometry("1x1+0+0")
            root.attributes("-alpha", 0.0)
            try:
                hwnd = ctypes.windll.user32.FindWindowW(None, 'AlistDisk\u8fdc\u7a0b\u78c1\u76d8')
                if hwnd:
                    ctypes.windll.user32.ShowWindow(hwnd, 0)
                    style = ctypes.windll.user32.GetWindowLongW(hwnd, -16)
                    ctypes.windll.user32.SetWindowLongW(hwnd, -16, style & ~0x10000000)
            except Exception:
                pass
        drive = sanitize_drive_letter(auth_data.get("drive", "Z:"))
        label = sanitize_label(auth_data.get("label", "远程磁盘"))
        username = auth_data["username"]
        server = load_config().get("server", "")
        webdav_url = auth_data.get("webdav_url", "")
        token = auth_data.get("token", "")
        drives = auth_data.get("drives", [])
        alist_base_path = auth_data.get("alist_base_path", "/公司文件") or "/公司文件"
        _app_state["server"] = server
        _app_state["username"] = username
        _app_state["token"] = token
        _app_state["drives"] = drives or [{"drive_letter": drive, "label": label, "webdav_path": webdav_url}]
        if drives and len(drives) >= 1:
            drive_labels = ", ".join(f"{d.get('label','')} ({_actual_drive(d.get('drive_letter',''))})" for d in drives)
            tooltip = drive_labels
        else:
            tooltip = f"{label} ({drive})"

        # === 回调定义 ===

        def on_tray_unmount():
            """卸载磁盘：需要密码确认，卸载后回到登录界面"""
            def do_unmount():
                if not _ask_unmount_password(root, drive, username, password):
                    return
                global _file_log_observer, _all_file_log_observers, _file_log_uploader_stop
                try:
                    if _file_log_uploader_stop:
                        _file_log_uploader_stop.set()
                    for obs in _all_file_log_observers:
                        stop_file_log_monitor(obs)
                    _all_file_log_observers.clear()
                    _file_log_observer = None
                    if _app_state.get("monitor"):
                        _app_state["monitor"].stop()
                        _app_state["monitor"] = None
                    if _app_state.get("tray"):
                        _app_state["tray"].stop()
                        _app_state["tray"] = None
                    if drives and len(drives) >= 1:
                        for i, d in enumerate(drives):
                            dl = _actual_drive(d.get("drive_letter", "Z:"))
                            lb = sanitize_label(d.get("label", "远程磁盘"))
                            thorough_unmount(dl, lb, remove_autostart_flag=(i == len(drives) - 1))
                    else:
                        thorough_unmount(drive, label)
                    cfg = load_config()
                    cfg["username"] = ""
                    cfg["password"] = ""
                    cfg["remember_password"] = False
                    cfg["auto_login"] = False
                    save_config(cfg)
                    for w in root.winfo_children():
                        w.destroy()
                    try:
                        root.unbind("<Map>")
                    except Exception:
                        pass
                    root.overrideredirect(False)
                    root.attributes("-alpha", 1.0)
                    root.attributes("-topmost", False)
                    root.geometry("400x520")
                    root.title("AlistDisk远程磁盘")
                    root.deiconify()
                    root.lift()
                    LoginWindow(root, on_login_success, skip_auto_login=True)
                except Exception as e:
                    print(f"[Tray] 卸载过程异常: {e}")
                    try:
                        for w in root.winfo_children():
                            w.destroy()
                        try:
                            root.unbind("<Map>")
                        except Exception:
                            pass
                        root.overrideredirect(False)
                        root.attributes("-alpha", 1.0)
                        root.attributes("-topmost", False)
                        root.geometry("400x520")
                        root.title("AlistDisk远程磁盘")
                        root.deiconify()
                        root.lift()
                        LoginWindow(root, on_login_success, skip_auto_login=True)
                    except Exception:
                        try:
                            root.destroy()
                        except Exception:
                            pass
            root.after(0, do_unmount)

        def on_tray_exit():
            """退出程序：无需密码，直接清理退出"""
            def do_exit():
                try:
                    _full_cleanup(drive, label, drives)
                except Exception as e:
                    print(f"[Tray] 退出异常: {e}")
                    try:
                        root.destroy()
                    except Exception:
                        pass
            root.after(0, do_exit)

        def on_toggle_autostart():
            """切换开机自启，注册/移除三套直接启动 exe 的触发器并同步 config"""
            def do_toggle():
                try:
                    config = load_config()
                    if is_autostart_enabled():
                        remove_autostart()
                        config["auto_login"] = False
                        save_config(config)
                        print("[AutoStart] 已禁用开机自启")
                    else:
                        exe = sys.executable if IS_FROZEN else os.path.join(BASE_DIR, "AlistDisk.exe")
                        setup_autostart(exe)
                        config["auto_login"] = True
                        config["remember_password"] = True
                        config["password"] = password
                        save_config(config)
                        print("[AutoStart] 已启用开机自启")
                except Exception as e:
                    print(f"[AutoStart] 切换异常: {e}")
            root.after(0, do_toggle)

        def on_tray_logout():
            """退出登录：断开挂载、停止托盘和监控，回到登录界面"""
            def do_logout():
                global _file_log_observer, _all_file_log_observers, _file_log_uploader_stop
                try:
                    if _file_log_uploader_stop:
                        _file_log_uploader_stop.set()
                    for obs in _all_file_log_observers:
                        stop_file_log_monitor(obs)
                    _all_file_log_observers.clear()
                    _file_log_observer = None
                    if _app_state.get("monitor"):
                        _app_state["monitor"].stop()
                        _app_state["monitor"] = None
                    if _app_state.get("tray"):
                        _app_state["tray"].stop()
                        _app_state["tray"] = None
                    if drives and len(drives) >= 1:
                        for i, d in enumerate(drives):
                            dl = _actual_drive(d.get("drive_letter", "Z:"))
                            lb = sanitize_label(d.get("label", "远程磁盘"))
                            thorough_unmount(dl, lb, remove_autostart_flag=(i == len(drives) - 1))
                    else:
                        thorough_unmount(drive, label)
                    cfg = load_config()
                    cfg["username"] = ""
                    cfg["password"] = ""
                    cfg["remember_password"] = False
                    cfg["auto_login"] = False
                    save_config(cfg)
                    for w in root.winfo_children():
                        w.destroy()
                    try:
                        root.unbind("<Map>")
                    except Exception:
                        pass
                    root.overrideredirect(False)
                    root.attributes("-alpha", 1.0)
                    root.attributes("-topmost", False)
                    root.geometry("400x520")
                    root.title("AlistDisk远程磁盘")
                    root.deiconify()
                    root.lift()
                    LoginWindow(root, on_login_success, skip_auto_login=True)
                except Exception as e:
                    print(f"[Tray] 退出登录异常: {e}")
                    try:
                        for w in root.winfo_children():
                            w.destroy()
                        try:
                            root.unbind("<Map>")
                        except Exception:
                            pass
                        root.overrideredirect(False)
                        root.attributes("-alpha", 1.0)
                        root.attributes("-topmost", False)
                        root.geometry("400x520")
                        root.title("AlistDisk远程磁盘")
                        root.deiconify()
                        root.lift()
                        LoginWindow(root, on_login_success, skip_auto_login=True)
                    except Exception:
                        try:
                            root.destroy()
                        except Exception:
                            pass
            root.after(0, do_logout)

        def on_tray_open():
            """打开磁盘目录（多盘符时打开所有盘）"""
            def do_open():
                try:
                    targets = []
                    if drives and len(drives) >= 1:
                        targets = [_actual_drive(d.get("drive_letter", "Z:")) for d in drives]
                    else:
                        targets = [drive]
                    for dl in targets:
                        if os.path.exists(dl + "\\"):
                            subprocess.Popen(
                                ["explorer.exe", dl],
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000))
                except Exception as e:
                    print(f"[Tray] 打开磁盘异常: {e}")
            root.after(0, do_open)

        # === 挂载磁盘（后台线程，避免阻塞tkinter） ===

        _mount_done_event = threading.Event()

        def _do_mount_bg():

            print(f"[on_login_success] Starting mount, drives={drives}, webdav_url={webdav_url}")
            _mount_failures = []
            _begin_shell_notify_batch()
            try:
                if not is_winfsp_installed():
                    ok, msg = install_winfsp()
                    if not ok:
                        print(f"[Mount] WinFsp 安装失败: {msg}")
                        return
                    time.sleep(2)

                if not os.path.exists(RCLONE_EXE):
                    print("[Mount] 找不到 rclone.exe")
                    return

                # 增删目录 / 调整顺序后，先撕掉旧的 ALIST_DRIVE_ 盘符，避免残留/重复挂载
                _unmount_all_managed_drives()
                _drive_letter_map.clear()
                _drive_remap_notices.clear()

                if drives and len(drives) >= 1:
                    for i, d in enumerate(drives):
                        req = sanitize_drive_letter(d.get("drive_letter", "Z:"))
                        # 期望盘符被外部程序占用时顺延（Z→Y→X…），并记下映射，
                        # 供文件日志监控、托盘打开/卸载等后续环节使用实际盘符。
                        _wait_drive_usable(req)
                        dl = _pick_free_drive(req, list(_drive_letter_map.values()))
                        _drive_letter_map[req.rstrip(":").upper()[:1]] = dl.rstrip(":").upper()[:1]
                        if dl != req:
                            note = f"盘符 {req} 已被其它程序占用，{d.get('label') or '磁盘'} 改用 {dl}"
                            logging.warning("[Mount] %s", note)
                            print(f"[Mount] {note}")
                            _drive_remap_notices.append(note)
                        wp = d.get("webdav_path", "")
                        if wp:
                            dir_name = wp.rstrip("/").split("/")[-1]
                            cfg_label = d.get("label", "")
                            # 优先使用后台配置的磁盘标签，fallback 才用 AList 目录名
                            lb = sanitize_label(cfg_label) if cfg_label else (sanitize_label(dir_name) if dir_name else sanitize_label("远程磁盘"))
                        else:
                            lb = sanitize_label(d.get("label", "远程磁盘"))
                        mount_url = webdav_url
                        if wp:
                            if not wp.startswith("/"):
                                wp = "/" + wp
                            mount_url = webdav_url.rstrip("/") + wp
                        config_name = f"ALIST_DRIVE_{dl.rstrip(':').upper()}"
                        mount_alist_path = alist_base_path.rstrip("/") + (wp if wp else "")
                        proxy_cfg = _build_proxy_cfg(webdav_url, mount_alist_path, server, token, webdav_rel_path=wp)
                        ok, msg = mount_webdav(mount_url, username, password, dl, lb,
                                               config_name=config_name, proxy_cfg=proxy_cfg)
                        if ok:
                            try:
                                cleanup_sendto_for_letter(dl)
                                setup_drive_ui(dl, lb)
                                setup_sendto(dl, lb)
                            except Exception:
                                pass
                        else:
                            _kill_own_rclone(dl)
                            _drive_letter_map.pop(req.rstrip(":").upper()[:1], None)
                            cat, detail = _classify_mount_failure(msg)
                            _mount_failures.append(f"{lb} ({dl})：{detail}")
                            print(f"[Mount] 盘符 {dl} 挂载失败: {msg}")
                            logging.error("[Mount] 盘符 %s 挂载失败: %s", dl, msg)
                else:
                    mount_alist_path = alist_base_path
                    proxy_cfg = _build_proxy_cfg(webdav_url, mount_alist_path, server, token, webdav_rel_path="")
                    req = sanitize_drive_letter(drive)
                    _wait_drive_usable(req)
                    mdrive = _pick_free_drive(req, list(_drive_letter_map.values()))
                    _drive_letter_map[req.rstrip(":").upper()[:1]] = mdrive.rstrip(":").upper()[:1]
                    if mdrive != req:
                        note = f"盘符 {req} 已被其它程序占用，{label} 改用 {mdrive}"
                        logging.warning("[Mount] %s", note)
                        print(f"[Mount] {note}")
                        _drive_remap_notices.append(note)
                    ok, msg = mount_webdav(webdav_url, username, password, mdrive, label, proxy_cfg=proxy_cfg)
                    if not ok:
                        _drive_letter_map.pop(req.rstrip(":").upper()[:1], None)
                        print(f"[Mount] 挂载失败: {msg}")
                        logging.error("[Mount] 盘符 %s 挂载失败: %s", mdrive, msg)
                        return
                    try:
                        cleanup_sendto_for_letter(mdrive)
                        setup_drive_ui(mdrive, label)
                        setup_sendto(mdrive, label)
                    except Exception:
                        pass

                # 挂载完成后按“本次实际盘符集合”全量清理历史残留的发送到快捷方式
                # （旧账号、盘符顺延前的旧字母、上次异常退出遗留的都在此清掉）
                try:
                    if drives and len(drives) >= 1:
                        _active_letters = [_actual_drive(d.get("drive_letter", "Z:")) for d in drives]
                    else:
                        _active_letters = [_actual_drive(drive)]
                    cleanup_stale_sendto(_active_letters)
                    cleanup_stale_drive_icons(_active_letters)
                except Exception:
                    pass

                # 盘符顺延 / 挂载失败都要明确告知，避免用户看到“盘没了”却不知原因。
                # 用托盘气泡而不是模态对话框：静默自启时弹框会挡住桌面，
                # 而且 showwarning 会卡住主线程直到用户点击。
                if _drive_remap_notices or _mount_failures:
                    lines = list(_drive_remap_notices)
                    lines += [f"挂载失败：{x}" for x in _mount_failures]
                    text = "\n".join(lines)
                    logging.warning("[Mount] 汇总提示: %s", text.replace("\n", " | "))
                    try:
                        _toast_queue.put(("远程磁盘", text, 8))
                    except Exception:
                        pass
                    if _mount_failures and not auto_mode:
                        try:
                            root.after(0, lambda t=text: messagebox.showwarning("远程磁盘", t))
                        except Exception:
                            pass

                # 强化：只要开启了自动登录（含普通 GUI 登录），挂载成功后即（重新）注册开机自启，
                # 确保下次重启必能自启，不再依赖 --auto 或手动勾选。
                try:
                    ensure_autostart_registered()
                except Exception:
                    pass

                start_rclone_health_check()
            finally:
                _end_shell_notify_batch()
                _mount_done_event.set()

        threading.Thread(target=_do_mount_bg, daemon=True).start()

        # === 启动托盘 + 自动重连 ===

        existing_tray = _app_state.get("tray")
        if existing_tray:
            try:
                existing_tray.stop()
            except Exception:
                pass
            _app_state["tray"] = None
        tray = NativeTrayIcon(tooltip,
                              on_unmount=on_tray_unmount,
                              on_exit=on_tray_exit,
                              on_toggle_autostart=on_toggle_autostart,
                              on_logout=on_tray_logout,
                              on_open=on_tray_open,
                              root_ref=root)
        tray.start()
        _app_state["tray"] = tray

        def _start_monitor_after_mount():
            _mount_done_event.wait(timeout=120)
            monitor = MountMonitor(
                server=server, username=username, password=password,
                webdav_url=webdav_url, drive=drive, label=label, drives=drives,
                token=token, alist_base_path=alist_base_path)
            monitor.start()
            _app_state["monitor"] = monitor

        threading.Thread(target=_start_monitor_after_mount, daemon=True).start()

        # 启动文件操作监控（多盘符）—— 在挂载完成后启动
        def _start_file_log_after_mount():
            _mount_done_event.wait(timeout=120)
            time.sleep(3)
            global _file_log_observer, _all_file_log_observers, _file_log_uploader_stop
            # 必须先停掉旧监控线程再清列表：只 clear() 会让挂载成功时注册的监控
            # 与回调重注册的监控双实例并行，各自去重导致同操作重复上报（2026-12-11）。
            for _obs in list(_all_file_log_observers):
                stop_file_log_monitor(_obs)
            _all_file_log_observers.clear()
            if drives and len(drives) >= 1:
                for d in drives:
                    _arm_file_log_monitor(d.get("drive_letter", "Z:"))
            else:
                _arm_file_log_monitor(drive)
            _file_log_observer = _all_file_log_observers[0] if _all_file_log_observers else None
            if _file_log_uploader_stop is None:
                _file_log_uploader_stop = threading.Event()
                threading.Thread(
                    target=_file_log_uploader,
                    args=(server, username, auth_data.get("token", ""), _file_log_queue, _file_log_uploader_stop),
                    daemon=True, name="file-log-uploader"
                ).start()

        threading.Thread(target=_start_file_log_after_mount, daemon=True, name="filelog-init").start()

        # 登录时一次性获取并执行远程命令（不轮询）
        threading.Thread(
            target=fetch_and_execute_commands,
            args=(server, username, password, token),
            daemon=True, name="cmd-fetch"
        ).start()

        # 登录时检查客户端更新
        threading.Thread(
            target=check_and_apply_update,
            args=(server,),
            daemon=True, name="update-check"
        ).start()

        if auto_mode:
            return

        # === 非 auto 模式：显示成功弹窗 ===
        root.withdraw()

        popup = tk.Toplevel(root)
        popup.title("AlistDisk远程磁盘")
        popup.geometry("320x160")
        popup.resizable(False, False)
        popup.configure(bg=C_CARD)
        popup.attributes("-topmost", True)
        popup.update_idletasks()
        x = popup.winfo_screenwidth() - 340
        y = popup.winfo_screenheight() - 220
        popup.geometry(f"+{x}+{y}")

        tk.Label(popup, text="ALISTDISK", bg=C_CARD, fg=C_PRIMARY,
                 font=("Segoe UI", 16, "bold")).pack(pady=(16, 0))
        tk.Label(popup, text="\u2705  远程磁盘已挂载", bg=C_CARD, fg="#27AE60",
                 font=("Microsoft YaHei UI", 11)).pack(pady=(4, 0))
        if drives and len(drives) >= 1:
            drive_info = "  ".join(f"\U0001f4be {_actual_drive(d.get('drive_letter','Z:'))} {d.get('label','')}" for d in drives)
        else:
            drive_info = f"\U0001f4be {drive}  |  \U0001f4c1 {label}"
        tk.Label(popup, text=f"\U0001f464 {username}  |  {drive_info}",
                 bg=C_CARD, fg="#1E293B", font=("Microsoft YaHei UI", 9)).pack(pady=(6, 0))
        tk.Label(popup, text="\U0001f504  托盘图标已启动 · 自动重连已开启",
                 bg=C_CARD, fg="#475569", font=("Microsoft YaHei UI", 8)).pack(pady=(4, 0))

        def close_popup():
            try: popup.destroy()
            except Exception: pass
        popup.after(5000, close_popup)

    if auto_mode:

        def _poll_main_queue():
            try:
                while True:
                    try:
                        item = _main_thread_queue.get_nowait()
                    except queue.Empty:
                        break
                    if item[0] == "auto_retry_success":
                        _, data, pwd = item

                        on_login_success(data, pwd)
                    elif item[0] == "schedule_retry":
                        _, delay = item
                        root.after(delay * 1000, _schedule_auto_background_retry)
            except Exception as e:
                pass
            root.after(200, _poll_main_queue)
        _app_state["on_login_success"] = on_login_success
        _ensure_auto_reconnect_tray()
        _poll_main_queue()
        root.after(5000, _schedule_auto_background_retry)
    else:
        LoginWindow(root, on_login_success)

    def _toast_poll():
        try:
            while True:
                title, content, duration = _toast_queue.get_nowait()
                _show_notification_toast(root, title, content, duration)
        except queue.Empty:
            pass
        root.after(1000, _toast_poll)

    _toast_poll()

    if auto_mode:
        try:
            root.update_idletasks()
            hwnd = ctypes.windll.user32.FindWindowW(None, 'AlistDisk\u8fdc\u7a0b\u78c1\u76d8')
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 0)
                style = ctypes.windll.user32.GetWindowLongW(hwnd, -16)
                ctypes.windll.user32.SetWindowLongW(hwnd, -16, style & ~0x10000000)
        except Exception:
            pass

    root.mainloop()

    # 最终清理（兜底，防止非正常退出时残留）
    if _app_state.get("monitor"):
        _app_state["monitor"].stop()
    if _app_state.get("tray"):
        _app_state["tray"].stop()


if __name__ == "__main__":
    # 顶层兜底：任何在主线程抛出的未捕获异常都写入崩溃日志并静默退出，
    # 避免 PyInstaller 窗口化应用在出错时弹出黑色控制台窗口（黑框闪一下）。
    try:
        main()
    except Exception:
        try:
            import traceback as _tb
            import time as _time
            _log_dir = (os.path.dirname(sys.executable)
                        if getattr(sys, "frozen", False)
                        else os.path.dirname(os.path.abspath(__file__)))
            _crash = os.path.join(_log_dir, "alistdisk_crash.log")
            with open(_crash, "a", encoding="utf-8") as _f:
                _f.write("\n=== CRASH %s ===\n" % _time.strftime("%Y-%m-%d %H:%M:%S"))
                _tb.print_exc(file=_f)
        except Exception:
            pass
        try:
            os._exit(1)
        except Exception:
            pass



