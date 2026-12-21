#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AlistDisk Auth Server v1.17.0
远程磁盘统一认证服务 + AList 双向同步
"""

import os
import sys
import json
import time
import hmac
import hashlib
import base64
import sqlite3
import secrets
import argparse
import logging
import threading
import queue
import re
from datetime import datetime
from functools import wraps
from collections import defaultdict

from flask import Flask, request, jsonify, render_template_string, g, make_response, stream_with_context, Response
import requests as http_requests
from cryptography.hazmat.primitives.asymmetric import rsa as crypto_rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

# ============================================================
# Configuration
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(sys.argv[0]))
DB_PATH = os.path.join(BASE_DIR, "auth.db")
CONFIG_PATH = os.path.join(BASE_DIR, "server_config.json")

# 版本号单一来源：改版本只改这一处（version_server.txt 供 exe 资源元数据使用，需同步）
SERVER_VERSION = "1.17.0"

DEFAULT_CONFIG = {
    "host": "0.0.0.0",
    "port": 9800,
    "secret_key": "",
    "token_expire_days": 365,
    "default_webdav_url": "http://YOUR_SERVER_IP:5244/dav",
    "default_drive": "Z:",
    "default_label": "远程磁盘",
    "alist_url": "http://YOUR_SERVER_IP:5244",
    "alist_token": "",
    "alist_admin_user": "",
    "alist_admin_pass": "",
    "alist_token_expire": 0,
    "alist_sync_on_login": True,
}


def load_config():
    config = DEFAULT_CONFIG.copy()
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            config.update(json.load(f))
    if not config["secret_key"]:
        config["secret_key"] = secrets.token_hex(32)
        save_config(config)
    return config


def save_config(config):
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)


CONFIG = load_config()

log = logging.getLogger("werkzeug")
log.setLevel(logging.WARNING)


# ============================================================
# RSA Key Pair (密码传输加密)
# ============================================================

RSA_KEY_PATH = os.path.join(BASE_DIR, "rsa_private.pem")

def _derive_key_from_secret(secret, salt=b"alistdisk-rsa-key-v1"):
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
    return base64.urlsafe_b64encode(kdf.derive(secret.encode()))

def _load_or_generate_rsa_key():
    enc_path = RSA_KEY_PATH + ".enc"
    if os.path.exists(enc_path):
        try:
            with open(enc_path, "rb") as f:
                enc_data = f.read()
            key_bytes = _derive_key_from_secret(CONFIG["secret_key"])
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
            try:
                from cryptography.hazmat.decrepit.ciphers.modes import CFB8
            except ImportError:
                from cryptography.hazmat.primitives.ciphers.modes import CFB8
            iv = enc_data[:16]
            ct = enc_data[16:]
            cipher = Cipher(algorithms.AES(key_bytes[:32]), CFB8(iv))
            decryptor = cipher.decryptor()
            pem_data = decryptor.update(ct) + decryptor.finalize()
            return serialization.load_pem_private_key(pem_data, password=None)
        except Exception as e:
            logging.error(f"[RSA] 加密密钥文件解密失败: {e}")
    if os.path.exists(RSA_KEY_PATH):
        try:
            with open(RSA_KEY_PATH, "rb") as f:
                pem_data = f.read()
            key = serialization.load_pem_private_key(pem_data, password=None)
            _save_rsa_key_encrypted(key)
            try:
                os.remove(RSA_KEY_PATH)
            except Exception:
                pass
            return key
        except Exception as e:
            logging.error(f"[RSA] 明文密钥文件加载失败: {e}")
    key = crypto_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _save_rsa_key_encrypted(key)
    return key

def _save_rsa_key_encrypted(key):
    try:
        pem_data = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        key_bytes = _derive_key_from_secret(CONFIG["secret_key"])
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        try:
            from cryptography.hazmat.decrepit.ciphers.modes import CFB8
        except ImportError:
            from cryptography.hazmat.primitives.ciphers.modes import CFB8
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(key_bytes[:32]), CFB8(iv))
        encryptor = cipher.encryptor()
        ct = encryptor.update(pem_data) + encryptor.finalize()
        enc_path = RSA_KEY_PATH + ".enc"
        with open(enc_path, "wb") as f:
            f.write(iv + ct)
    except Exception as e:
        logging.error(f"[RSA] 密钥加密保存失败: {e}")

_RSA_PRIVATE_KEY = _load_or_generate_rsa_key()

def _rsa_public_key_pem():
    return _RSA_PRIVATE_KEY.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")

def _rsa_decrypt_password(encrypted_b64):
    try:
        ciphertext = base64.b64decode(encrypted_b64)
        plaintext = _RSA_PRIVATE_KEY.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None))
        return plaintext.decode("utf-8")
    except Exception:
        return None


# ============================================================
# Brute-force Protection (登录暴力破解防护)
# ============================================================

_LOGIN_ATTEMPTS = defaultdict(lambda: {"count": 0, "locked_until": 0, "last_attempt": 0})
_LOGIN_ATTEMPTS_LOCK = threading.Lock()
_MAX_LOGIN_ATTEMPTS = 5
_LOGIN_LOCK_SECONDS = 300

def _check_login_rate(username, ip):
    with _LOGIN_ATTEMPTS_LOCK:
        key = f"{username}|{ip}"
        info = _LOGIN_ATTEMPTS[key]
        if info["locked_until"] > time.time():
            remaining = int(info["locked_until"] - time.time())
            return False, f"登录失败次数过多，请{remaining}秒后重试"
        return True, None

def _record_login_failure(username, ip):
    with _LOGIN_ATTEMPTS_LOCK:
        key = f"{username}|{ip}"
        info = _LOGIN_ATTEMPTS[key]
        info["count"] += 1
        info["last_attempt"] = time.time()
        if info["count"] >= _MAX_LOGIN_ATTEMPTS:
            info["locked_until"] = time.time() + _LOGIN_LOCK_SECONDS
            info["count"] = 0
        _cleanup_login_attempts_unlocked()

def _record_login_success(username, ip):
    with _LOGIN_ATTEMPTS_LOCK:
        key = f"{username}|{ip}"
        if key in _LOGIN_ATTEMPTS:
            del _LOGIN_ATTEMPTS[key]
        _cleanup_login_attempts_unlocked()

def _cleanup_login_attempts_unlocked():
    now = time.time()
    expired = [k for k, v in _LOGIN_ATTEMPTS.items()
               if (v["locked_until"] > 0 and v["locked_until"] < now)
               or (v["locked_until"] == 0 and v["last_attempt"] > 0 and now - v["last_attempt"] > 3600)]
    for k in expired:
        del _LOGIN_ATTEMPTS[k]


# ============================================================
# Input Validation (输入验证)
# ============================================================

_USERNAME_RE = re.compile(r'^[a-zA-Z0-9_\u4e00-\u9fff]{1,32}$')
_MAX_PASSWORD_LEN = 128
_MAX_FIELD_LEN = 256

def validate_username(username):
    if not username or not _USERNAME_RE.match(username):
        return False, "用户名仅支持中英文、数字、下划线，1-32字符"
    return True, None

def validate_password_length(password):
    if not password or len(password) < 1:
        return False, "密码不能为空"
    if len(password) > _MAX_PASSWORD_LEN:
        return False, f"密码长度不能超过{_MAX_PASSWORD_LEN}字符"
    return True, None

def sanitize_string(value, max_len=_MAX_FIELD_LEN):
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if len(value) > max_len:
        value = value[:max_len]
    return value


def norm_win_path(value):
    """Windows 路径归一化：去掉结尾多余的 \\ 或 /，盘根 X:\\ 保留。

    目录删除时客户端/代理给出的路径可能是 "Z:\\_D53\\"，与客户端上报的
    "Z:\\_D53" 不一致，会导致同一次删除在日志里出现两条（2026-12-10）。
    """
    if not isinstance(value, str) or not value:
        return value
    q = value.rstrip("\\/")
    if len(q) == 2 and q[1] == ":":
        return q + "\\"
    return q


def _is_temp_file(path):
    """判断路径是否为 Office/Windows 缓存文件，不应记录到日志/回收站。"""
    if not path:
        return False
    name = os.path.basename(path)
    lower_name = name.lower()
    if name.startswith("~$"):
        return True
    if lower_name.endswith(".tmp"):
        return True
    if "~" in name and lower_name.endswith(".tmp"):
        return True
    return False


def _sanitize_webdav_path(path):
    import posixpath
    path = sanitize_string(path, 512)
    if not path:
        return ""
    if ".." in path:
        return ""
    normalized = posixpath.normpath(path)
    if normalized.startswith("..") or normalized.endswith(".."):
        return ""
    return normalized


# ============================================================
# Password / JWT
# ============================================================

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000)
    return salt + ":" + h.hex()


_DUMMY_HASH = hash_password("timing_attack_dummy")


def verify_password(password, stored_hash):
    try:
        salt, h = stored_hash.split(":", 1)
        check = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000)
        return hmac.compare_digest(check.hex(), h)
    except Exception:
        return False


_JTI_STORE = {}
_JTI_STORE_LOCK = threading.Lock()
_JTI_MAX_ENTRIES = 5000
_JTI_REPLAY_WINDOW = 5

def _check_and_register_jti(jti):
    with _JTI_STORE_LOCK:
        now = time.time()
        if jti in _JTI_STORE:
            if now - _JTI_STORE[jti] < _JTI_REPLAY_WINDOW:
                return False
        _JTI_STORE[jti] = now
        if len(_JTI_STORE) > _JTI_MAX_ENTRIES:
            expired = [k for k, v in _JTI_STORE.items() if now - v > 86400]
            if expired:
                for k in expired:
                    del _JTI_STORE[k]
            else:
                sorted_items = sorted(_JTI_STORE.items(), key=lambda x: x[1])
                for k, _ in sorted_items[:len(sorted_items) // 10]:
                    del _JTI_STORE[k]
        return True

def jwt_encode(payload):
    header = {"alg": "HS256", "typ": "JWT"}
    payload["iat"] = int(time.time())
    payload["jti"] = secrets.token_hex(16)
    h = base64.urlsafe_b64encode(json.dumps(header, separators=(',', ':')).encode()).rstrip(b"=")
    p = base64.urlsafe_b64encode(json.dumps(payload, separators=(',', ':')).encode()).rstrip(b"=")
    sig = hmac.new(CONFIG["secret_key"].encode(), h + b"." + p, hashlib.sha256).digest()
    s = base64.urlsafe_b64encode(sig).rstrip(b"=")
    return (h + b"." + p + b"." + s).decode()


def jwt_decode(token):
    try:
        if len(token) > 2048:
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        h, p, s = parts
        if len(h) > 512 or len(p) > 1024 or len(s) > 512:
            return None
        header = json.loads(base64.urlsafe_b64decode(h + "=="))
        if header.get("alg") != "HS256":
            return None
        expected = hmac.new(CONFIG["secret_key"].encode(), h.encode() + b"." + p.encode(), hashlib.sha256).digest()
        actual = base64.urlsafe_b64decode(s + "==")
        if not hmac.compare_digest(expected, actual):
            return None
        payload = json.loads(base64.urlsafe_b64decode(p + "=="))
        if payload.get("exp", 0) < time.time():
            return None


        return payload
    except Exception:
        return None


# ============================================================
# Database
# ============================================================

# 数据库锁诊断计数：database is locked 发生时累加，/api/health 暴露
_db_lock_errors = {"count": 0, "last": "", "op": ""}


def _note_db_lock(op):
    try:
        _db_lock_errors["count"] += 1
        _db_lock_errors["last"] = datetime.now().isoformat(timespec="seconds")
        _db_lock_errors["op"] = op
    except Exception:
        pass


def get_db():
    # 注意：busy_timeout 必须与 connect timeout 一致或更大（此前 pragma 写 5000
    # 反而把 connect(timeout=10) 的等待降到了 5 秒，导致心跳等写入在批量
    # 文件日志上传持锁期间过早抛 database is locked）。统一提到 30 秒。
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")  # WAL 推荐档：提交不再每次 fsync
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db():
    conn = get_db()
    try:
        conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            webdav_url TEXT DEFAULT '',
            drive_letter TEXT DEFAULT 'Z:',
            label TEXT DEFAULT '远程磁盘',
            alist_id INTEGER DEFAULT 0,
            alist_base_path TEXT DEFAULT '/公司文件',
            alist_role_id INTEGER DEFAULT 0,
            alist_disabled INTEGER DEFAULT 0,
            active INTEGER DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            last_login TEXT DEFAULT ''
        )
    """)
        for col, default in [
            ("alist_id", "0"), ("alist_base_path", "'/公司文件'"),
            ("alist_role_id", "0"), ("alist_disabled", "0"),
            ("alist_role", "''"), ("alist_enabled", "0"),
            ("last_heartbeat", "''"), ("disk_hidden", "0"),
            ("drive_letter_map", "''"), ("pwd_ver", "0"),
            ("status_remark", "''"), ("status_remark_at", "''"), ("status_remark_by", "''"),
        ]:
            try:
                conn.execute(f"ALTER TABLE users ADD COLUMN {col} TEXT DEFAULT {default}")
            except Exception:
                pass

        conn.execute("""
        CREATE TABLE IF NOT EXISTS hardware_info (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            hostname TEXT DEFAULT '',
            os_info TEXT DEFAULT '',
            bios_sn TEXT DEFAULT '',
            bios_vendor TEXT DEFAULT '',
            cpu_model TEXT DEFAULT '',
            cpu_cores INTEGER DEFAULT 0,
            cpu_threads INTEGER DEFAULT 0,
            cpu_speed TEXT DEFAULT '',
            cpu_cache TEXT DEFAULT '',
            ram_total_gb REAL DEFAULT 0,
            ram_details TEXT DEFAULT '',
            gpu_info TEXT DEFAULT '',
            disk_info TEXT DEFAULT '',
            network_info TEXT DEFAULT '',
            monitor_info TEXT DEFAULT '',
            raw_json TEXT DEFAULT '',
            updated_at TEXT DEFAULT ''
        )
    """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS remote_commands (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            command_type TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            result TEXT DEFAULT '',
            created_at TEXT DEFAULT '',
            executed_at TEXT DEFAULT ''
        )
    """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS file_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            event_type TEXT NOT NULL,
            path TEXT NOT NULL,
            dest_path TEXT DEFAULT '',
            is_dir INTEGER DEFAULT 0,
            file_size INTEGER DEFAULT 0,
            drive_letter TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
        try:
            conn.execute("SELECT drive_letter FROM file_logs LIMIT 1")
        except Exception:
            conn.execute("ALTER TABLE file_logs ADD COLUMN drive_letter TEXT DEFAULT ''")
        # 兼容旧库：补充 event_id 列，用于客户端重复上报去重（修复“重复生成文件”）
        try:
            conn.execute("SELECT event_id FROM file_logs LIMIT 1")
        except Exception:
            conn.execute("ALTER TABLE file_logs ADD COLUMN event_id TEXT DEFAULT ''")
        try:
            conn.execute("CREATE INDEX IF NOT EXISTS idx_file_logs_dedup ON file_logs (username, event_id)")
            # 修改事件回填大小查询（username+path+created_at）在 70 万行表上无索引全扫，
            # 且跑在写事务内 → 写锁被持有数十秒，心跳等全部 database is locked（2026-10-27 定位）
            conn.execute("CREATE INDEX IF NOT EXISTS idx_file_logs_user_path ON file_logs (username, path, created_at)")
        except Exception:
            pass


        conn.execute("""
        CREATE TABLE IF NOT EXISTS recycle_bin (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            original_path TEXT NOT NULL,
            file_name TEXT NOT NULL,
            file_size INTEGER DEFAULT 0,
            is_dir INTEGER DEFAULT 0,
            deleted_at TEXT DEFAULT CURRENT_TIMESTAMP,
            expires_at TEXT DEFAULT '',
            deleted_by TEXT DEFAULT '',
            remark TEXT DEFAULT ''
        )
    """)
        # 兼容旧库：补充「原 AList 父目录」列，用于还原时精确回到原位置
        try:
            conn.execute("ALTER TABLE recycle_bin ADD COLUMN alist_dir TEXT DEFAULT ''")
        except Exception:
            pass
        # 兼容旧库：补充「回收站真实路径」列，使后台列表能精确匹配物理文件
        try:
            conn.execute("ALTER TABLE recycle_bin ADD COLUMN recycle_path TEXT DEFAULT ''")
        except Exception:
            pass

        conn.execute("""
        CREATE TABLE IF NOT EXISTS recycle_delete_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            file_name TEXT NOT NULL,
            original_path TEXT DEFAULT '',
            file_size INTEGER DEFAULT 0,
            deleted_by TEXT DEFAULT '',
            remark TEXT DEFAULT '',
            deleted_at TEXT DEFAULT '',
            permanent_deleted_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
        # 台账补两列：操作类型（删除/永久删除/还原/自动清理）与还原时间（2026-12-10）
        for _col in ("action", "restored_at"):
            try:
                conn.execute(f"ALTER TABLE recycle_delete_logs ADD COLUMN {_col} TEXT DEFAULT ''")
            except Exception:
                pass

        conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT DEFAULT '',
            ip TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS user_quotas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            quota_mb INTEGER DEFAULT 0,
            used_mb REAL DEFAULT 0,
            updated_at TEXT DEFAULT ''
        )
    """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT DEFAULT '',
            title TEXT NOT NULL,
            content TEXT DEFAULT '',
            duration INTEGER DEFAULT 5,
            is_read INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS bookmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            path TEXT NOT NULL,
            display_name TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS user_drives (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            drive_letter TEXT NOT NULL DEFAULT 'Z:',
            label TEXT DEFAULT '远程磁盘',
            webdav_path TEXT DEFAULT '',
            sort_order INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
        try:
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_user_drives_uniq ON user_drives(username, drive_letter)")
        except Exception:
            pass

        conn.commit()
        row = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()
        if not row:
            # 不再使用固定的 admin/admin123：新部署生成随机初始密码并落盘，
            # 避免"装完不改密码 = 管理后台全开"。（存量库不受影响）
            initial_pwd = secrets.token_urlsafe(12)
            conn.execute("INSERT INTO users (username, password_hash, alist_id) VALUES (?, ?, ?)",
                         ("admin", hash_password(initial_pwd), 2))
            conn.commit()
            pwd_file = os.path.join(BASE_DIR, "admin_initial_password.txt")
            try:
                with open(pwd_file, "w", encoding="utf-8") as _pf:
                    _pf.write(initial_pwd + "\n")
                print(f"  [*] 已创建管理员 admin，初始密码写入: {pwd_file}")
            except Exception:
                print(f"  [*] 已创建管理员 admin，初始密码: {initial_pwd}（请立即登录改密）")

        try:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(recycle_bin)").fetchall()]
            if "deleted_by" not in cols:
                conn.execute("ALTER TABLE recycle_bin ADD COLUMN deleted_by TEXT DEFAULT ''")
            if "remark" not in cols:
                conn.execute("ALTER TABLE recycle_bin ADD COLUMN remark TEXT DEFAULT ''")
            conn.commit()
        except Exception:
            pass
    finally:
        conn.close()


def get_user(username):
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_alist_id(alist_id):
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM users WHERE alist_id=?", (alist_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_user(username, password, webdav_url="", drive_letter="Z:", label="远程磁盘",
                alist_id=0, alist_base_path="/公司文件", alist_role_id=0):
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, webdav_url, drive_letter, label,"
            " alist_id, alist_base_path, alist_role_id) VALUES (?,?,?,?,?,?,?,?)",
            (username, hash_password(password), webdav_url, drive_letter, label,
             alist_id, alist_base_path, alist_role_id),
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def update_user(username, **kwargs):
    conn = get_db()
    try:
        allowed = {"password_hash", "webdav_url", "drive_letter", "label", "active",
                   "alist_id", "alist_base_path", "alist_role_id", "alist_disabled",
                   "drive_letter_map", "pwd_ver",
                   "status_remark", "status_remark_at", "status_remark_by"}
        sets, vals = [], []
        for k, v in kwargs.items():
            if k in allowed:
                sets.append(f"{k}=?")
                vals.append(v)
        if not sets:
            return False
        vals.append(username)
        conn.execute(f"UPDATE users SET {','.join(sets)} WHERE username=?", vals)
        conn.commit()
        return True
    finally:
        conn.close()


def set_user_password(username, new_password):
    """修改密码并递增密码版本（pwd_ver）。版本变化后，已签发的旧令牌全部失效，
    避免改密/重置后旧 token 仍能用满 365 天。"""
    user = get_user(username) or {}
    try:
        cur = int(user.get("pwd_ver", 0) or 0)
    except (TypeError, ValueError):
        cur = 0
    return update_user(username, password_hash=hash_password(new_password), pwd_ver=cur + 1)


def delete_user_db(username):
    conn = get_db()
    try:
        for table in ("user_drives", "hardware_info", "remote_commands",
                      "file_logs", "notifications", "bookmarks",
                      "user_quotas", "recycle_bin", "audit_logs"):
            try:
                conn.execute(f"DELETE FROM {table} WHERE username=?", (username,))
            except Exception:
                pass
        conn.execute("DELETE FROM users WHERE username=?", (username,))
        conn.commit()
    finally:
        conn.close()


def list_users():
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, username, webdav_url, drive_letter, label, alist_id, alist_base_path,"
            " alist_role_id, alist_disabled, active, created_at, last_login, last_heartbeat, disk_hidden,"
            " status_remark, status_remark_at, status_remark_by FROM users"
        ).fetchall()
        result = [dict(r) for r in rows]
        usernames = [u["username"] for u in result]
        drives_map = {}
        if usernames:
            placeholders = ",".join("?" * len(usernames))
            drive_rows = conn.execute(
                f"SELECT id, username, drive_letter, label, webdav_path, sort_order"
                f" FROM user_drives WHERE username IN ({placeholders}) ORDER BY sort_order, id",
                usernames
            ).fetchall()
            for dr in drive_rows:
                drives_map.setdefault(dr["username"], []).append(dict(dr))
        for u in result:
            u["drives"] = drives_map.get(u["username"], [])
        return result
    finally:
        conn.close()


def record_login(username):
    conn = get_db()
    try:
        conn.execute("UPDATE users SET last_login=? WHERE username=?", (datetime.now().isoformat(), username))
        conn.commit()
    finally:
        conn.close()


def get_user_drives(username):
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, drive_letter, label, webdav_path, sort_order FROM user_drives"
            " WHERE username=? ORDER BY sort_order, id",
            (username,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def sanitize_drive_letter(drive):
    if not drive:
        return "Z:"
    d = str(drive).strip().upper()
    if len(d) >= 2 and d[1] == ':':
        return d[:2]
    if len(d) == 1 and d.isalpha():
        return d + ":"
    return "Z:"


def set_user_drives(username, drives):
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM user_drives WHERE username=?", (username,))
        for i, d in enumerate(drives):
            dl = d.get("drive_letter", "Z:")
            lb = d.get("label", "远程磁盘")
            wp = d.get("webdav_path", "")
            so = d.get("sort_order", i)
            conn.execute(
                "INSERT INTO user_drives (username, drive_letter, label, webdav_path, sort_order)"
                " VALUES (?,?,?,?,?)",
                (username, dl, lb, wp, so),
            )
        conn.commit()
        return True
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return False
    finally:
        conn.close()


def _relative_webdav_path(full_path, base_path):
    """把 AList 角色【完整】路径转为相对于 base_path 的 webdav_path（客户端挂载用）。

    AList 的 WebDAV 根 /dav/ 已对应账号 base_path，因此客户端挂载 URL = webdav_url + 本函数结果。

    关键约定：当角色路径【等于】base_path（单 scope 场景）时必须返回空串 ""，
    让客户端走"整根挂载 /dav"分支——这是 8.4 版生产验证过的行为。
    若返回 "/"，客户端会判定为子路径并拼出 /dav/，属于不必要的偏离。

    必须保留完整的中间目录段（如 /技术中心/部门共享盘），不能只取最后一段。
    """
    bp = (base_path or "").strip().rstrip("/")
    fp = (full_path or "").strip()
    if not fp or fp == "/":
        return ""
    if bp and fp.startswith(bp) and fp[len(bp):] in ("", "/"):
        return ""
    rel = fp[len(bp):] if (bp and fp.startswith(bp)) else fp
    rel = rel.rstrip("/")
    if not rel.startswith("/"):
        rel = "/" + rel
    return rel


def _load_prev_map(user):
    """读取用户已持久化的盘符映射 {完整路径: 盘符}，用于稳定分配。"""
    if not user:
        return {}
    raw = user.get("drive_letter_map") or ""
    if not raw:
        return {}
    try:
        m = json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        return {}
    return m if isinstance(m, dict) else {}


def _next_free_letter(assigned):
    """在已分配集合之外找一个空闲盘符（兜底，极少触发）。"""
    for c in "YXWVUTSRQPONMLKJIHGFEDCBA":
        L = c + ":"
        if L not in assigned and L != "Z:":
            return L
    return "Z:"


def _assign_stable_drives(user, paths, bp):
    """稳定盘符分配：已有目录的盘符在【增删目录】后保持不变，避免客户端残留/跳变。

    - 个人盘固定 Z:（历史约定）。Z 的归属【必须稳定】：优先沿用 drive_letter_map 中
      已锁定为 Z: 的路径；若无则取含"个人"的路径；再无则取排序最前者。
      绝不能简单取"排序末位"——否则新增一个排序更靠后的目录会抢走 Z: 并整体 reshuffle。
    - 其余目录优先复用上次的盘符（drive_letter_map），只有新增目录才分配空闲字母。
    - 删除的目录其盘符被释放，可被后续新增目录复用。
    - 支持任意数量目录（>=2），字母池耗尽时优雅降级不崩溃。
    """
    prev_map = _load_prev_map(user)
    # 1) 确定 Z: 归属（稳定优先级：已锁定的 Z 路径 > 含"个人" > 排序最前）
    z_path = None
    for p, dl in prev_map.items():
        if p in paths and sanitize_drive_letter(dl) == "Z:":
            z_path = p
            break
    if z_path is None:
        z_path = next((p for p in paths if "个人" in p), None)
    if z_path is None:
        z_path = paths[0]
    assigned = {}        # letter -> path
    letter_map = {}      # path -> letter
    # 2) 个人盘固定 Z:
    assigned["Z:"] = z_path
    letter_map[z_path] = "Z:"
    # 3) 复用上次已分配且仍存在的盘符（这些字母被"认领"，不会被新目录占用）
    claimed = set()
    for p, dl in prev_map.items():
        if p in paths and p != z_path:
            sdl = sanitize_drive_letter(dl)
            if sdl not in assigned and sdl != "Z:":
                assigned[sdl] = p
                letter_map[p] = sdl
                claimed.add(sdl)
    # 4) 新目录分配空闲字母（跳过 Z: 与已被认领的字母）
    pool = [L for L in ("Y:", "X:", "W:", "V:", "U:", "T:", "S:", "R:", "Q:",
                        "P:", "O:", "N:", "M:", "L:", "K:", "J:", "I:", "H:",
                        "G:", "F:", "E:") if L not in claimed]
    for p in paths:
        if p in letter_map:
            continue
        dl = None
        for cand in pool:
            if cand not in assigned:
                dl = cand
                break
        if dl is None:
            dl = _next_free_letter(assigned)
        assigned[dl] = p
        letter_map[p] = dl
    drives = []
    for i, p in enumerate(paths):
        dl = letter_map[p]
        drives.append({
            "drive_letter": dl,
            "label": p.rstrip("/").split("/")[-1] or p,
            "webdav_path": _relative_webdav_path(p, bp),
            "sort_order": i,
        })
    return drives, letter_map


def _derive_drives_from_paths(user, role_full_paths, base_path_override=None, persist=False):
    """根据 AList 角色【完整】路径列表推导用户盘符配置（与登录/客户端挂载保持一致）。

    每个角色路径生成一个盘符，盘名取该目录名，使用户在资源管理器里直接看到
    "二厂UV打印""部门共享盘"这样的真实名称，而不是统一的"远程磁盘"。

    多路径采用【稳定分配】（见 _assign_stable_drives）：增删目录时已有目录的盘符
    保持不变，新增目录用空闲字母，删除目录释放字母——彻底避免客户端"残留旧盘符 /
    盘符跳变"类 bug，满足"后续增删目录都要同步更新、不能出 bug"。

    相对路径基准：base_path_override 必须传入 AList 侧当前真实 base_path，
    不能用本地过期缓存（历史漂移事故根因）。

    persist: 是否把计算出的盘符映射写回 users.drive_letter_map。
    仅登录/校验时设 True；管理后台只读展示时必须 False，避免误写。
    """
    if not user or not isinstance(role_full_paths, list):
        return []
    base_path = (base_path_override if base_path_override is not None
                 else (user.get("alist_base_path") or "/公司文件"))
    base_path = (base_path or "").strip()
    bp = base_path.rstrip("/") if base_path and base_path != "/" else ""
    # 排序保证盘符分配确定：AList 返回的 scope 顺序不保证稳定，
    # 不排序会让同一用户两次登录拿到不同盘符。
    paths = sorted({p for p in role_full_paths if p and p != "/"})
    n = len(paths)
    user_letter = sanitize_drive_letter(user.get("drive_letter", "Z:") or "Z:")
    if n == 0:
        return [{"drive_letter": user_letter,
                 "label": user.get("label", "远程磁盘") or "远程磁盘",
                 "webdav_path": "", "sort_order": 0}]
    if n == 1:
        full = paths[0]
        return [{"drive_letter": user_letter,
                 "label": full.rstrip("/").split("/")[-1] or (user.get("label") or "远程磁盘"),
                 "webdav_path": _relative_webdav_path(full, bp),
                 "sort_order": 0}]
    # 多路径：稳定盘符分配
    drives, letter_map = _assign_stable_drives(user, paths, bp)
    if persist:
        try:
            uname = user.get("username")
            if uname:
                update_user(uname, drive_letter_map=json.dumps(letter_map, ensure_ascii=False))
        except Exception:
            pass
    return drives


def get_effective_user_drives(username, user=None, base_path_override=None, persist=False):
    """获取用户最终生效的盘符配置：优先 user_drives 表（管理员手工配置），
    表为空则按 AList 角色权限范围自动推导多盘符。

    base_path_override: AList 侧当前真实 base_path，登录/校验时应显式传入，
    避免用本地过期缓存算出漂移的 webdav_path。
    """
    drives = get_user_drives(username)
    if drives:
        return drives
    if user is None:
        user = get_user(username)
    if not user:
        return []
    role_id = int(user.get("alist_role_id", 0) or 0)
    role_paths = []
    if role_id:
        try:
            rp_map, _ = alist_get_role_full_paths()
            if rp_map:
                role_paths = rp_map.get(role_id, [])
        except Exception:
            pass
    if not role_paths:
        # 无角色/取不到权限范围：退化为整根挂载单盘，行为与 8.4 基线一致
        return [{"drive_letter": sanitize_drive_letter(user.get("drive_letter", "Z:") or "Z:"),
                 "label": user.get("label", "远程磁盘") or "远程磁盘",
                 "webdav_path": "", "sort_order": 0}]
    return _derive_drives_from_paths(user, role_paths, base_path_override=base_path_override, persist=persist)


def add_user_drive(username, drive_letter, label="远程磁盘", webdav_path="", sort_order=0):
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO user_drives (username, drive_letter, label, webdav_path, sort_order)"
            " VALUES (?,?,?,?,?)",
            (username, drive_letter, label, webdav_path, sort_order),
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def delete_user_drive(username, drive_letter):
    conn = get_db()
    try:
        conn.execute("DELETE FROM user_drives WHERE username=? AND drive_letter=?",
                      (username, drive_letter))
        conn.commit()
    finally:
        conn.close()


def record_heartbeat(username, disk_hidden=None):
    conn = get_db()
    try:
        if disk_hidden is not None:
            conn.execute("UPDATE users SET last_heartbeat=?, disk_hidden=? WHERE username=?",
                         (datetime.now().isoformat(), "1" if disk_hidden else "0", username))
        else:
            conn.execute("UPDATE users SET last_heartbeat=? WHERE username=?", (datetime.now().isoformat(), username))
        conn.commit()
    except sqlite3.OperationalError as e:
        if "locked" in str(e):
            _note_db_lock("record_heartbeat")
        raise
    finally:
        conn.close()


# ============================================================
# AList Admin API  (自动刷新 Token)
# ============================================================

_alist_token_lock = threading.Lock()
_remount_users_lock = threading.Lock()
_remount_users = set()  # 用户名集合：base_path 被修正后需要客户端重新挂载


def _alist_base():
    return CONFIG.get("alist_url", "").rstrip("/")


def _alist_headers(token=None):
    t = token or CONFIG.get("alist_token", "")
    return {"Authorization": t, "Content-Type": "application/json"} if t else {"Content-Type": "application/json"}


def alist_refresh_token():
    """用管理员凭据登录 AList，刷新 token。线程安全。"""
    base = _alist_base()
    admin_user = CONFIG.get("alist_admin_user", "")
    admin_pass = CONFIG.get("alist_admin_pass", "")
    if not base or not admin_user or not admin_pass:
        logging.warning("[AList] 无法刷新 token: 缺少地址或管理员凭据")
        return False, "缺少 AList 地址或管理员凭据"
    try:
        r = http_requests.post(f"{base}/api/auth/login",
                               json={"username": admin_user, "password": admin_pass}, timeout=15)
        d = r.json()
        if d.get("code") == 200:
            new_token = d.get("data", {}).get("token", "")
            if new_token:
                with _alist_token_lock:
                    CONFIG["alist_token"] = new_token
                    CONFIG["alist_token_expire"] = int(time.time()) + 86400  # 24h
                    save_config(CONFIG)
                logging.info("[AList] Token 刷新成功，有效期 24h")
                return True, None
        return False, d.get("message", "登录失败")
    except Exception as e:
        logging.error(f"[AList] Token 刷新异常: {e}")
        return False, str(e)


def alist_ensure_token():
    """检查 token 是否有效，过期则自动刷新。"""
    with _alist_token_lock:
        expire = CONFIG.get("alist_token_expire", 0)
        token = CONFIG.get("alist_token", "")
        if token and expire and expire - time.time() > 600:
            return True, None
    logging.info("[AList] Token 已过期或即将过期，自动刷新...")
    return alist_refresh_token()


def _alist_request(method, path, retry=True, **kwargs):
    """统一的 AList API 请求封装，token 失效时自动刷新重试一次。"""
    alist_ensure_token()
    base = _alist_base()
    if not base:
        return None, "未配置 AList 地址"
    url = f"{base}{path}"
    headers = _alist_headers()
    kwargs.setdefault("timeout", 15)
    try:
        r = getattr(http_requests, method)(url, headers=headers, **kwargs)
        d = r.json()
        # token 失效(401/403) 且允许重试 → 刷新后重试一次
        if retry and r.status_code in (401, 403):
            logging.info(f"[AList] API 返回 {r.status_code}，尝试刷新 token 后重试")
            ok, err = alist_refresh_token()
            if ok:
                return _alist_request(method, path, retry=False, **kwargs)
            return None, f"Token 刷新失败: {err}"
        return d, None
    except Exception as e:
        return None, str(e)


def alist_login(username, password):
    """用凭据尝试登录 AList（用于代理验证，不走 admin token）"""
    base = _alist_base()
    if not base:
        return False, None
    try:
        r = http_requests.post(f"{base}/api/auth/login",
                               json={"username": username, "password": password}, timeout=10)
        d = r.json()
        return d.get("code") == 200, d.get("data", {}).get("token") if d.get("code") == 200 else None
    except Exception:
        return False, None


def alist_get_me(user_token):
    """用用户自己的 token 调用 /api/me 获取用户信息（id, base_path, role）。
    不依赖 admin token，比 _alist_request 更可靠。"""
    base = _alist_base()
    if not base or not user_token:
        return None
    try:
        r = http_requests.get(f"{base}/api/me",
                              headers=_alist_headers(user_token), timeout=10)
        d = r.json()
        if d.get("code") == 200:
            return d.get("data")
        logging.warning(f"[AList] /api/me 返回 code={d.get('code')}: {d.get('message', '')}")
    except Exception as e:
        logging.error(f"[AList] /api/me 异常: {e}")
    return None


def alist_get_users(token=None):
    """获取 AList 全部用户"""
    if token:
        # 直接用传入的 token（CLI 场景）
        base = _alist_base()
        if not base:
            return None, "未配置 AList 地址"
        try:
            r = http_requests.get(f"{base}/api/admin/user/list",
                                  headers=_alist_headers(token), timeout=15)
            d = r.json()
            if d.get("code") == 200:
                content = d.get("data", {})
                if isinstance(content, dict):
                    return content.get("content", []), None
                return content if isinstance(content, list) else [], None
            return None, d.get("message", "未知错误")
        except Exception as e:
            return None, str(e)
    d, err = _alist_request("get", "/api/admin/user/list")
    if err:
        return None, err
    if d.get("code") == 200:
        content = d.get("data", {})
        if isinstance(content, dict):
            return content.get("content", []), None
        return content if isinstance(content, list) else [], None
    return None, d.get("message", "未知错误")


# 此 AList 版本 user.permission 位掩码不生效，权限只由角色 permission_scopes 授予；
# 16383 为该版本全权限位掩码（实测 2026-12-11）。无角色用户必须自动建个人角色，
# 否则 WebDAV 403、挂载后无法读写。
ALIST_FULL_PERM = 16383


def alist_ensure_personal_role(username, base_path, token=None):
    """为无角色用户创建/更新个人角色：scopes=[{base_path, 全权限}]，返回角色 ID。"""
    name = f"alistdisk-{username}"
    scopes = [{"path": base_path or "/", "permission": ALIST_FULL_PERM}]
    roles, err = alist_get_roles_raw(token)
    if err:
        return None, err
    existing = next((r for r in (roles or []) if r.get("name") == name), None)
    payload = {"name": name, "description": "AlistDisk auto personal role",
               "permission_scopes": scopes}
    if existing:
        cur = existing.get("permission_scopes") or []
        if (len(cur) == 1 and cur[0].get("path") == scopes[0]["path"]
                and cur[0].get("permission") == ALIST_FULL_PERM):
            return existing["id"], None
        payload["id"] = existing["id"]
        d, err = _alist_request("post", "/api/admin/role/update", json=payload)
        if err:
            return None, err
        if d.get("code") != 200:
            return None, d.get("message", "角色更新失败")
        return existing["id"], None
    d, err = _alist_request("post", "/api/admin/role/create", json=payload)
    if err:
        return None, err
    if d.get("code") != 200:
        return None, d.get("message", "角色创建失败")
    roles, err = alist_get_roles_raw(token)
    if err:
        return None, err
    hit = next((r for r in (roles or []) if r.get("name") == name), None)
    return (hit["id"], None) if hit else (None, "角色创建后未找到 ID")


def alist_drop_personal_role(username, token=None):
    """删除用户时 best-effort 清理其自动个人角色。"""
    name = f"alistdisk-{username}"
    roles, err = alist_get_roles_raw(token)
    if err or not roles:
        return
    hit = next((r for r in roles if r.get("name") == name), None)
    if not hit:
        return
    try:
        _alist_request("post", "/api/admin/role/delete", json={"id": hit["id"]})
    except Exception:
        pass


def alist_create_user(username, password, base_path="/公司文件", role_id=0, disabled=False, token=None):
    """在 AList 中创建用户"""
    # 有角色时 base_path 设为角色权限路径的公共父目录，减少 WebDAV 目录层级
    effective_bp = _role_base_path(role_id) if role_id else (base_path or "/公司文件")
    effective_role = role_id
    if not effective_role:
        rid, _rerr = alist_ensure_personal_role(username, effective_bp, token)
        if rid:
            effective_role = rid
    payload = {
        "username": username, "password": password,
        "base_path": effective_bp, "role": [effective_role],
        "disabled": disabled, "permission": 0, "sso_id": ""
    }

    if token:
        base = _alist_base()
        if not base:
            return None, "未配置 AList"
        try:
            r = http_requests.post(f"{base}/api/admin/user/create",
                                   json=payload, headers=_alist_headers(token), timeout=15)
            d = r.json()
            if d.get("code") == 200:

                return (True, None)
            return (None, d.get("message", "创建失败"))
        except Exception as e:
            return None, str(e)
    d, err = _alist_request("post", "/api/admin/user/create", json=payload)
    if err:
        return None, err
    if d.get("code") == 200:

        return (True, None)
    return (None, d.get("message", "创建失败"))


def alist_update_user(alist_id, username, password=None, base_path=None,
                      role_id=None, disabled=None, token=None):
    """更新 AList 用户"""
    if not alist_id:
        return None, "缺少 AList ID"
    # 有角色时 base_path 设为角色权限路径的公共父目录，减少 WebDAV 目录层级
    effective_role = role_id if role_id is not None else 0
    if effective_role:
        effective_bp = _role_base_path(effective_role)
    elif base_path is not None:
        effective_bp = base_path
    else:
        # base_path 未指定且无角色时，保留数据库中已有的路径
        existing = get_user(username)
        effective_bp = (existing or {}).get("alist_base_path", "/公司文件") or "/公司文件"
    if not effective_role:
        rid, _rerr = alist_ensure_personal_role(username, effective_bp, token)
        if rid:
            effective_role = rid
    payload = {"id": alist_id, "username": username,
               "base_path": effective_bp,
               "role": [effective_role],
               "disabled": disabled if disabled is not None else False,
               "permission": 0, "sso_id": ""}
    if password:
        payload["password"] = password

    if token:
        base = _alist_base()
        if not base:
            return None, "缺少配置"
        try:
            r = http_requests.post(f"{base}/api/admin/user/update",
                                   json=payload, headers=_alist_headers(token), timeout=15)
            d = r.json()
            if d.get("code") == 200:
                return (True, None)
            return (None, d.get("message", "更新失败"))
        except Exception as e:
            return None, str(e)
    d, err = _alist_request("post", "/api/admin/user/update", json=payload)
    if err:
        return None, err
    if d.get("code") == 200:
        return (True, None)
    return (None, d.get("message", "更新失败"))


def alist_delete_user(alist_id, token=None, username=None):
    """删除 AList 用户"""
    if not alist_id:
        return None, "缺少 AList ID"
    if username:
        alist_drop_personal_role(username, token)
    if token:
        base = _alist_base()
        if not base:
            return None, "缺少配置"
        try:
            r = http_requests.post(f"{base}/api/admin/user/delete?id={alist_id}",
                                   headers=_alist_headers(token), timeout=15)
            d = r.json()
            return (True, None) if d.get("code") == 200 else (None, d.get("message", "删除失败"))
        except Exception as e:
            return None, str(e)
    d, err = _alist_request("post", f"/api/admin/user/delete?id={alist_id}")
    if err:
        return None, err
    return (True, None) if d.get("code") == 200 else (None, d.get("message", "删除失败"))


def alist_get_user(alist_id, token=None):
    """获取单个 AList 用户"""
    if token:
        base = _alist_base()
        if not base:
            return None, "未配置"
        try:
            r = http_requests.get(f"{base}/api/admin/user/get?id={alist_id}",
                                  headers=_alist_headers(token), timeout=15)
            d = r.json()
            return (d.get("data"), None) if d.get("code") == 200 else (None, d.get("message", "获取失败"))
        except Exception as e:
            return None, str(e)
    d, err = _alist_request("get", f"/api/admin/user/get?id={alist_id}")
    if err:
        return None, err
    return (d.get("data"), None) if d.get("code") == 200 else (None, d.get("message", "获取失败"))



def alist_get_roles(token=None):
    """获取 AList 所有角色，返回 {role_id: [缩短后的最终路径名, ...]}
    AList v3 角色 API 返回 permission_scopes: [{path, permission}, ...]"""
    def _extract_paths(content):
        role_paths = {}
        for role in content:
            rid = role.get("id", 0)
            if not rid:
                continue
            scopes = role.get("permission_scopes", [])
            if not isinstance(scopes, list):
                scopes = []
            short = []
            seen = set()
            for sc in scopes:
                if not isinstance(sc, dict):
                    continue
                bp = sc.get("path", "")
                if bp and bp != "/":
                    name = bp.rstrip("/").split("/")[-1]
                    if name and name not in seen:
                        short.append(name)
                        seen.add(name)
            role_paths[rid] = short
        return role_paths

    def _do_request(t):
        base = _alist_base()
        if not base:
            return None, "未配置 AList 地址"
        r = http_requests.get(f"{base}/api/admin/role/list",
                              headers=_alist_headers(t), timeout=15)
        d = r.json()
        if d.get("code") != 200:
            return None, d.get("message", "获取角色列表失败")
        content = d.get("data", [])
        if isinstance(content, dict):
            content = content.get("content", [])
        if not isinstance(content, list):
            content = []
        return _extract_paths(content), None

    if token:
        return _do_request(token)
    d, err = _alist_request("get", "/api/admin/role/list")
    if err:
        return None, err
    content = d.get("data", [])
    if isinstance(content, dict):
        content = content.get("content", [])
    if not isinstance(content, list):
        content = []
    return _extract_paths(content), None


def alist_get_role_full_paths(token=None):
    """获取 AList 所有角色，返回 {role_id: [完整路径, ...]}（保留完整中间目录段）。

    与 alist_get_roles 不同，这里不截断为最后一段，供挂载盘符推导使用，
    避免 /技术中心/部门共享盘 之类嵌套路径被截成 /部门共享盘 导致挂载失败。
    """
    def _extract_full(content):
        role_paths = {}
        for role in content:
            rid = role.get("id", 0)
            if not rid:
                continue
            scopes = role.get("permission_scopes", [])
            if not isinstance(scopes, list):
                scopes = []
            fulls = []
            seen = set()
            for sc in scopes:
                if not isinstance(sc, dict):
                    continue
                bp = sc.get("path", "")
                if bp and bp != "/" and bp not in seen:
                    fulls.append(bp)
                    seen.add(bp)
            role_paths[rid] = fulls
        return role_paths

    def _do_request(t):
        base = _alist_base()
        if not base:
            return None, "未配置 AList 地址"
        r = http_requests.get(f"{base}/api/admin/role/list",
                              headers=_alist_headers(t), timeout=15)
        d = r.json()
        if d.get("code") != 200:
            return None, d.get("message", "获取角色列表失败")
        content = d.get("data", [])
        if isinstance(content, dict):
            content = content.get("content", [])
        if not isinstance(content, list):
            content = []
        return _extract_full(content), None

    if token:
        return _do_request(token)
    d, err = _alist_request("get", "/api/admin/role/list")
    if err:
        return None, err
    content = d.get("data", [])
    if isinstance(content, dict):
        content = content.get("content", [])
    if not isinstance(content, list):
        content = []
    return _extract_full(content), None


def alist_get_roles_raw(token=None):
    """获取 AList 原始角色列表，返回 [{id, name, base_path, description}, ...]
    用于管理后台角色下拉选择"""
    def _extract_roles(content):
        roles = []
        for role in content:
            if not isinstance(role, dict):
                continue
            rid = role.get("id", 0)
            if not rid:
                continue
            scopes = role.get("permission_scopes", [])
            if not isinstance(scopes, list):
                scopes = []
            bp = _common_parent_path([s.get("path", "") for s in scopes if isinstance(s, dict)])
            roles.append({
                "id": rid,
                "name": role.get("name", ""),
                "description": role.get("description", ""),
                "base_path": bp,
                "permission_scopes": scopes,
            })
        return roles

    def _do_request(t):
        base = _alist_base()
        if not base:
            return None, "未配置 AList 地址"
        r = http_requests.get(f"{base}/api/admin/role/list",
                              headers=_alist_headers(t), timeout=15)
        d = r.json()
        if d.get("code") != 200:
            return None, d.get("message", "获取角色列表失败")
        content = d.get("data", [])
        if isinstance(content, dict):
            content = content.get("content", [])
        if not isinstance(content, list):
            content = []
        return _extract_roles(content), None

    if token:
        return _do_request(token)
    d, err = _alist_request("get", "/api/admin/role/list")
    if err:
        return None, err
    content = d.get("data", [])
    if isinstance(content, dict):
        content = content.get("content", [])
    if not isinstance(content, list):
        content = []
    return _extract_roles(content), None


def _common_parent_path(paths):
    """计算多个路径的公共父目录，如 ['/a/b/c', '/a/b/d/e'] → '/a/b'"""
    if not paths:
        return "/"
    parts_list = [p.strip("/").split("/") for p in paths if p and p != "/"]
    if not parts_list:
        return "/"
    common = parts_list[0]
    for parts in parts_list[1:]:
        i = 0
        while i < len(common) and i < len(parts) and common[i] == parts[i]:
            i += 1
        common = common[:i]
    if not common:
        return "/"
    return "/" + "/".join(common)


def _parent_path(path):
    """返回 path 的父目录：'/a/b/c' -> '/a/b'，'/a' -> '/'，'/' 或空 -> '/'"""
    p = (path or "").strip("/")
    if not p:
        return "/"
    parts = p.split("/")
    if len(parts) == 1:
        return "/"
    return "/" + "/".join(parts[:-1])


def _role_scope_base_path(paths):
    """【已废弃】曾把单 scope 抬升为父目录，导致 WebDAV 挂载失败的严重回归。

    不要再使用抬升逻辑：AList 的 WebDAV 根 /dav/ 直接对应账号 base_path，
    单 scope 必须保持为 scope 本身（叶子目录），否则挂载根与权限边界错位。
    保留此函数仅为兼容历史调用，行为已统一委托给 _common_parent_path。"""
    return _common_parent_path(paths)


def _role_base_path(role_id):
    """根据角色权限范围计算用户的最佳 base_path（公共父目录），
    使 WebDAV 挂载后用户只需最少点击即可到达最终文件夹。

    注意：单 scope 时返回该 scope 本身（叶子目录），这是 8.4 版生产验证过的行为——
    AList WebDAV 根 /dav/ 直接对应 base_path，客户端整根挂载即落在最终目录。
    切勿改为抬升父目录：会与角色 permission_scopes 的权限边界错位，
    并与客户端的路径拼接逻辑冲突，导致挂载失败。"""
    if not role_id:
        return "/公司文件"
    try:
        d, err = _alist_request("get", "/api/admin/role/list")
        if err:
            return "/"
        content = d.get("data", [])
        if isinstance(content, dict):
            content = content.get("content", [])
        if not isinstance(content, list):
            return "/"
        for role in content:
            if role.get("id") == role_id:
                scopes = role.get("permission_scopes", [])
                paths = [s.get("path", "") for s in scopes if isinstance(s, dict)]
                return _common_parent_path(paths)
    except Exception:
        pass
    return "/"


def _alist_create_alias(mount_path, source_path):
    """在 AList 中创建 Alias 存储，将 source_path 映射到 mount_path。
    source_path 可以是换行分隔的多个路径（Alias 驱动支持多源）。"""
    try:
        addition = json.dumps({"paths": source_path, "writable": True}, ensure_ascii=False)
        payload = {
            "mount_path": mount_path, "order": 10, "driver": "Alias",
            "cache_expiration": 0, "web_proxy": False,
            "webdav_policy": "native_proxy", "disable_index": False,
            "enable_sign": False, "addition": addition,
        }
        d, err = _alist_request("post", "/api/admin/storage/create", json=payload)
        if err:
            return None, err
        if d.get("code") == 200:
            return d.get("data", {}).get("id"), None
        return None, d.get("message", "创建 Alias 失败")
    except Exception as e:
        return None, str(e)


def _alist_update_alias(storage_id, mount_path, source_path):
    """更新 AList 中已有的 Alias 存储"""
    try:
        addition = json.dumps({"paths": source_path, "writable": True}, ensure_ascii=False)
        payload = {
            "id": storage_id,
            "mount_path": mount_path, "order": 10, "driver": "Alias",
            "cache_expiration": 0, "web_proxy": False,
            "webdav_policy": "native_proxy", "disable_index": False,
            "enable_sign": False, "addition": addition,
        }
        d, err = _alist_request("post", "/api/admin/storage/update", json=payload)
        if err:
            return False, err
        if d.get("code") == 200:
            return True, None
        return False, d.get("message", "更新 Alias 失败")
    except Exception as e:
        return False, str(e)


def _alist_delete_alias(storage_id):
    """删除 AList 中的 Alias 存储"""
    if not storage_id:
        return
    try:
        _alist_request("post", f"/api/admin/storage/delete?id={storage_id}")
    except Exception:
        pass


def _alias_mount_from_personal(pp):
    """从个人文件夹路径推导 Alias 挂载路径。
    /公司文件/信息化部/个人盘/张三 → /公司文件/信息化部/张三
    /公司文件/信息化部/张三(无"个人盘") → /公司文件/信息化部/张三
    """
    parts = pp.strip("/").split("/")
    if len(parts) < 2:
        return ""
    person_name = parts[-1]
    try:
        idx = parts.index("个人盘")
        dept_parts = parts[:idx]
    except ValueError:
        dept_parts = parts[:-1]
    if not dept_parts:
        return f"/{person_name}"
    return "/" + "/".join(dept_parts) + f"/{person_name}"


def _ensure_role_aliases(username, role_id):
    """已废弃：不再自动创建 AList Alias 存储。
    AList 存储管理应由管理员在 AList 后台手动操作，避免自动创建导致冲突或重复。"""
    return 0


def _ensure_user_drive_alias(username, role_id):
    """为用户创建/更新 Alias 存储，将角色权限的最终目录映射到 /drives/{username}/ 下。
    这样 rclone 挂载 /dav/drives/{username}/ 时，用户直接看到最终目录而无需逐级点击。
    返回 Alias 挂载路径（如 /drives/xu），失败返回 None。"""
    if not role_id:
        return None
    try:
        token = CONFIG.get("alist_token", "")
        if not token:
            return None

        # 获取角色权限路径
        d, rerr = _alist_request("get", "/api/admin/role/list")
        if rerr or not d:
            return None
        rcontent = d.get("data", [])
        if isinstance(rcontent, dict):
            rcontent = rcontent.get("content", [])
        if not isinstance(rcontent, list):
            return None

        target_role = None
        for role in rcontent:
            if role.get("id") == role_id:
                target_role = role
                break
        if not target_role:
            return None

        scopes = target_role.get("permission_scopes", [])
        paths = [s.get("path", "") for s in scopes if isinstance(s, dict)]
        if not paths:
            return None

        # 构造 Alias 源路径：每个权限路径一行
        alias_paths = "\n".join(p for p in paths if p and p != "/")
        if not alias_paths:
            return None

        mount_path = f"/drives/{username}"

        # 检查是否已有同名 Alias 存储
        d2, err2 = _alist_request("get", "/api/admin/storage/list")
        if err2 or not d2:
            return None
        storages = d2.get("data", {})
        if isinstance(storages, dict):
            storages = storages.get("content", [])
        existing_id = None
        existing_paths = None
        for s in storages:
            if s.get("mount_path") == mount_path and s.get("driver") == "Alias":
                existing_id = s.get("id")
                existing_paths = s.get("addition", "")
                break

        if existing_id:
            # 已存在：检查 paths 是否变化，变化则更新
            try:
                existing_data = json.loads(existing_paths) if isinstance(existing_paths, str) else {}
                old_paths = existing_data.get("paths", "")
            except Exception:
                old_paths = ""
            if old_paths != alias_paths:
                ok, _ = _alist_update_alias(existing_id, mount_path, alias_paths)
                if ok:
                    logging.info(f"[Alias] 已更新 {mount_path} (id={existing_id})")
                else:
                    logging.warning(f"[Alias] 更新失败 {mount_path}")
            return mount_path
        else:
            # 不存在：创建
            sid, err3 = _alist_create_alias(mount_path, alias_paths)
            if sid:
                logging.info(f"[Alias] 已创建 {mount_path} (id={sid}), paths: {paths}")
                return mount_path
            else:
                logging.warning(f"[Alias] 创建失败 {mount_path}: {err3}")
                return None
    except Exception as e:
        logging.error(f"[Alias] _ensure_user_drive_alias 异常: {e}")
        return None


def _alist_token_refresh_loop():
    """后台线程：每 12 小时自动刷新 AList token"""
    while True:
        time.sleep(12 * 3600)
        try:
            admin_user = CONFIG.get("alist_admin_user", "")
            admin_pass = CONFIG.get("alist_admin_pass", "")
            if admin_user and admin_pass:
                logging.info("[AList] 定时刷新 token (12h)")
                alist_refresh_token()
        except Exception as e:
            logging.error(f"[AList] 定时刷新异常: {e}")


def _alist_basepath_sync_loop():
    """后台线程：每 60 秒自动同步角色用户的 base_path 和 Alias 到 AList
    1) base_path 修正为角色权限路径的公共父目录
    2) 为个人文件夹创建 Alias 存储（使其出现在部门目录下）"""
    while True:
        time.sleep(60)
        try:
            token = CONFIG.get("alist_token", "")
            if not token:
                continue

            # 一次性拉取角色列表
            d, rerr = _alist_request("get", "/api/admin/role/list")
            if rerr or not d:
                continue
            rcontent = d.get("data", [])
            if isinstance(rcontent, dict):
                rcontent = rcontent.get("content", [])
            if not isinstance(rcontent, list):
                rcontent = []

            # 构建 role_id -> {base_path, personal_paths} 映射
            role_info = {}
            for role in rcontent:
                rid = role.get("id", 0)
                if not rid:
                    continue
                scopes = role.get("permission_scopes", [])
                paths = [s.get("path", "") for s in scopes if isinstance(s, dict)]
                personal = [p for p in paths if "个人盘" in p]
                role_info[rid] = {
                    # 必须与 _role_base_path 完全一致（单 scope = 叶子目录）。
                    # 此循环每 60s 会回写 AList 账号 base_path，若算法与登录不一致，
                    # 会周期性覆盖掉正确值，导致挂载间歇性/持续失败。
                    "base_path": _common_parent_path(paths),
                    "personal_paths": personal,
                    "all_paths": paths,
                }

            # 拉取 AList 侧所有用户
            alist_users, err = alist_get_users(token)
            if err or not alist_users:
                continue
            alist_map = {}
            for au in alist_users:
                aid = au.get("id", 0)
                if aid:
                    alist_map[aid] = au

            # 遍历本地有角色的用户
            local_users = list_users()
            fixed_bp = 0
            for lu in local_users:
                role_id = int(lu.get("alist_role_id", 0) or 0)
                alist_id = int(lu.get("alist_id", 0) or 0)
                if role_id <= 0 or alist_id <= 0:
                    continue
                info = role_info.get(role_id)
                if not info:
                    continue
                expected_bp = info["base_path"]
                au = alist_map.get(alist_id)
                if not au:
                    continue

                # 检查并修正 base_path
                cur_bp = au.get("base_path", "")
                if cur_bp != expected_bp:
                    ok, err = alist_update_user(
                        alist_id=alist_id,
                        username=lu["username"],
                        base_path=expected_bp,
                        role_id=role_id,
                        token=token,
                    )
                    if ok:
                        fixed_bp += 1
                        update_user(lu["username"], alist_base_path=expected_bp)
                        with _remount_users_lock:
                            _remount_users.add(lu["username"])
                        logging.info(f"[AList] 自动修正 base_path: {lu['username']} '{cur_bp}' → '{expected_bp}'")
                    else:
                        logging.warning(f"[AList] 修正 base_path 失败: {lu['username']} - {err}")

            if fixed_bp:
                logging.info(f"[AList] 自动同步完成: base_path 修正 {fixed_bp} 个")
        except Exception as e:
            logging.error(f"[AList] base_path 自动同步异常: {e}")


def alist_auto_init():
    """启动时自动刷新 token 并启动后台刷新线程"""
    admin_user = CONFIG.get("alist_admin_user", "")
    admin_pass = CONFIG.get("alist_admin_pass", "")
    if not admin_user or not admin_pass:
        logging.info("[AList] 未配置管理员凭据，跳过自动刷新 (可在管理面板配置)")
        return
    # 启动时最多重试 3 次（间隔 3 秒），防止 AList 尚未就绪
    for attempt in range(1, 4):
        ok, err = alist_refresh_token()
        if ok:
            logging.info("[AList] 启动刷新 token 成功")
            break
        logging.warning(f"[AList] 启动刷新 token 失败 (第{attempt}次): {err}")
        if attempt < 3:
            time.sleep(3)
    t = threading.Thread(target=_alist_token_refresh_loop, daemon=True, name="alist-token-refresh")
    t.start()
    logging.info("[AList] 后台 token 刷新线程已启动 (间隔 12h)")
    # 禁用自动 base_path 同步（用户要求不动 AList 后台），改为手动触发
    # t2 = threading.Thread(target=_alist_basepath_sync_loop, daemon=True, name="alist-basepath-sync")
    # t2.start()
    # logging.info("[AList] 后台 base_path 同步线程已启动 (间隔 60s)")


# ============================================================
# Bidirectional Sync
# ============================================================

def sync_from_alist(token=None):
    """从 AList 拉取全部用户到本地"""
    alist_users, err = alist_get_users(token)
    if err:
        return None, err

    results = {"created": 0, "updated": 0, "skipped": 0, "disabled": 0, "details": []}

    # 记录本次同步到的 AList ID 集合，用于后续清理
    synced_alist_ids = set()

    for u in alist_users:
        username = u.get("username", "").strip()
        if not username or username == "guest":
            results["skipped"] += 1
            continue

        alist_id = u.get("id", 0)
        base_path = u.get("base_path", "/公司文件")
        role_list = u.get("role", [0])
        role_id = role_list[0] if role_list else 0
        disabled = u.get("disabled", False)
        synced_alist_ids.add(alist_id)
        # 本地缓存严格镜像 AList 侧的真实 base_path，不做任何推导/抬升。
        # AList 是唯一事实来源；任何推导都会让本地缓存与 WebDAV 实际根目录错位。
        eff_bp = base_path

        local = get_user(username)
        if local:
            # 更新本地记录的 AList 信息，同时同步启用/禁用状态
            update_user(username, alist_id=alist_id, alist_base_path=eff_bp,
                        alist_role_id=role_id, alist_disabled=1 if disabled else 0,
                        active=0 if disabled else 1)
            results["updated"] += 1
            results["details"].append(f"~ {username} (id={alist_id}, path={eff_bp})")
        else:
            # 新建本地用户（随机占位密码，实际登录走 AList 代理验证）
            # 尊重 AList 的禁用状态
            ok = create_user(username, secrets.token_hex(16),
                             alist_id=alist_id, alist_base_path=eff_bp,
                             alist_role_id=role_id)
            if ok:
                if disabled:
                    update_user(username, alist_disabled=1, active=0)
                results["created"] += 1
                tag = " [禁用]" if disabled else ""
                results["details"].append(f"+ {username} (id={alist_id}, path={base_path}){tag}")
            else:
                results["skipped"] += 1
        if disabled:
            results["disabled"] += 1

    # 清理：AList 中已删除但本地仍存在的用户（标记为禁用而非删除）
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT username, alist_id FROM users WHERE alist_id > 0"
        ).fetchall()
        for row in rows:
            if row["alist_id"] not in synced_alist_ids:
                conn.execute(
                    "UPDATE users SET active=0, alist_disabled=1 WHERE username=?",
                    (row["username"],),
                )
                results["details"].append(f"! {row['username']} (AList中已不存在，已禁用)")
        conn.commit()
    finally:
        conn.close()

    return results, None


def push_to_alist(username, password=None, base_path=None, role_id=None, disabled=None):
    """将本地用户推送到 AList（创建或更新）"""
    local = get_user(username)
    if not local:
        return None, "本地用户不存在"

    alist_id = local.get("alist_id", 0)

    if alist_id and alist_id > 0:
        # AList 中已存在 → 更新
        ok, err = alist_update_user(
            alist_id=alist_id, username=username,
            password=password,
            base_path=base_path if base_path is not None else local.get("alist_base_path", "/公司文件"),
            role_id=role_id if role_id is not None else local.get("alist_role_id", 0),
            disabled=disabled if disabled is not None else bool(local.get("alist_disabled", 0)),
        )
        return ok, err
    else:
        # AList 中不存在 → 创建
        pwd = password or secrets.token_hex(16)
        bp = base_path if base_path is not None else local.get("alist_base_path", "/公司文件")
        rid = role_id if role_id is not None else local.get("alist_role_id", 0)
        ok, err = alist_create_user(username, pwd, base_path=bp, role_id=rid)
        if ok:
            # 创建成功后获取 AList ID
            users, _ = alist_get_users()
            if users:
                for u in users:
                    if u.get("username") == username:
                        update_user(username, alist_id=u.get("id", 0))
                        break
        return ok, err


# ============================================================
# Flask Application
# ============================================================

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024


@app.after_request
def _add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"error": "未提供认证令牌"}), 401
        payload = jwt_decode(token)
        if not payload:
            return jsonify({"error": "认证令牌无效或已过期"}), 401
        # 令牌只证明"签发时合法"，账号状态与密码版本必须回查数据库：
        # 否则禁用/删除账号后，手里那张 365 天有效期的旧令牌仍能继续调接口。
        user = get_user(payload.get("sub", "") or "")
        if not user or not user.get("active", 1):
            return jsonify({"error": "账号不存在或已被禁用"}), 401
        if int(payload.get("pv", 0) or 0) != int(user.get("pwd_ver", 0) or 0):
            return jsonify({"error": "密码已变更，请重新登录"}), 401
        request.user = payload
        return f(*args, **kwargs)
    return wrapper


_ADMIN_ATTEMPTS = defaultdict(lambda: {"count": 0, "locked_until": 0})
_ADMIN_ATTEMPTS_LOCK = threading.Lock()
_MAX_ADMIN_ATTEMPTS = 10
_ADMIN_LOCK_SECONDS = 600

_admin_tokens = {}
_ADMIN_TOKEN_LOCK = threading.Lock()
_ADMIN_TOKEN_TTL = 7200

def _verify_admin_token():
    """校验管理后台 Token（支持 X-Admin-Auth 头或 ?token= 查询参数，供 SSE/EventSource 使用）"""
    auth = request.headers.get("X-Admin-Auth", "") or request.args.get("token", "")
    if not auth:
        return False
    with _ADMIN_TOKEN_LOCK:
        token_info = _admin_tokens.get(auth)
        if token_info and token_info["expires"] > time.time():
            return True
    return False

def require_admin(f):
    """管理后台 API 需要管理员验证（Token 或密码）"""
    @wraps(f)
    def wrapper(*args, **kwargs):
        client_ip = request.remote_addr or "unknown"
        with _ADMIN_ATTEMPTS_LOCK:
            info = _ADMIN_ATTEMPTS[client_ip]
            if info["locked_until"] > time.time():
                return jsonify({"error": "管理员验证失败次数过多，请稍后重试"}), 429
        auth = request.headers.get("X-Admin-Auth", "")
        if not auth:
            return jsonify({"error": "需要管理员验证"}), 401
        token_valid = False
        with _ADMIN_TOKEN_LOCK:
            token_info = _admin_tokens.get(auth)
            if token_info:
                if token_info["expires"] > time.time():
                    token_valid = True
                else:
                    del _admin_tokens[auth]
                    now = time.time()
                    expired = [t for t, v in _admin_tokens.items() if v["expires"] < now]
                    for t in expired:
                        del _admin_tokens[t]
        if token_valid:
            with _ADMIN_ATTEMPTS_LOCK:
                if client_ip in _ADMIN_ATTEMPTS:
                    del _ADMIN_ATTEMPTS[client_ip]
            return f(*args, **kwargs)
        if len(auth) > _MAX_PASSWORD_LEN:
            return jsonify({"error": "管理员密码错误"}), 401
        admin = get_user("admin")
        if not admin or not verify_password(auth, admin["password_hash"]):
            with _ADMIN_ATTEMPTS_LOCK:
                info = _ADMIN_ATTEMPTS[client_ip]
                info["count"] += 1
                if info["count"] >= _MAX_ADMIN_ATTEMPTS:
                    info["locked_until"] = time.time() + _ADMIN_LOCK_SECONDS
                    info["count"] = 0
            return jsonify({"error": "管理员密码错误"}), 401
        with _ADMIN_ATTEMPTS_LOCK:
            if client_ip in _ADMIN_ATTEMPTS:
                del _ADMIN_ATTEMPTS[client_ip]
        return f(*args, **kwargs)
    return wrapper


@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not password:
        return jsonify({"error": "密码不能为空"}), 400
    client_ip = request.remote_addr or "unknown"
    with _ADMIN_ATTEMPTS_LOCK:
        info = _ADMIN_ATTEMPTS[client_ip]
        if info["locked_until"] > time.time():
            return jsonify({"error": "管理员验证失败次数过多，请稍后重试"}), 429
    admin = get_user("admin")
    if not admin or not verify_password(password, admin["password_hash"]):
        with _ADMIN_ATTEMPTS_LOCK:
            info = _ADMIN_ATTEMPTS[client_ip]
            info["count"] += 1
            if info["count"] >= _MAX_ADMIN_ATTEMPTS:
                info["locked_until"] = time.time() + _ADMIN_LOCK_SECONDS
                info["count"] = 0
        return jsonify({"error": "密码错误"}), 401
    with _ADMIN_ATTEMPTS_LOCK:
        if client_ip in _ADMIN_ATTEMPTS:
            del _ADMIN_ATTEMPTS[client_ip]
    _audit("admin", "admin_login", "管理员登录", client_ip)
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _ADMIN_TOKEN_LOCK:
        _admin_tokens[token] = {"expires": now + _ADMIN_TOKEN_TTL}
        expired = [t for t, v in _admin_tokens.items() if v["expires"] < now]
        for t in expired:
            del _admin_tokens[t]
    return jsonify({"token": token, "expires_at": int(now + _ADMIN_TOKEN_TTL), "expires_in": _ADMIN_TOKEN_TTL})


@app.route("/api/admin/refresh-token", methods=["POST"])
@require_admin
def admin_refresh_token():
    old_token = request.headers.get("X-Admin-Auth", "")
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _ADMIN_TOKEN_LOCK:
        _admin_tokens[token] = {"expires": now + _ADMIN_TOKEN_TTL}
        if old_token in _admin_tokens:
            del _admin_tokens[old_token]
    return jsonify({"token": token, "expires_at": int(now + _ADMIN_TOKEN_TTL), "expires_in": _ADMIN_TOKEN_TTL})


# ---------- Health & Info ----------

@app.route("/api/auth/public-key", methods=["GET"])
def api_public_key():
    return jsonify({"public_key": _rsa_public_key_pem()})


@app.route("/api/health", methods=["GET"])
def api_health():
    """健康检查：检测数据库和 AList 连通性"""
    db_ok = False
    conn = None
    try:
        conn = get_db()
        conn.execute("SELECT 1")
        db_ok = True
    except Exception:
        pass
    finally:
        try:
            if conn:
                conn.close()
        except Exception:
            pass
    alist_ok = bool(CONFIG.get("alist_token"))
    user_count = -1
    if db_ok:
        try:
            conn = get_db()
            row = conn.execute("SELECT COUNT(*) FROM users").fetchone()
            user_count = row[0] if row else 0
        except Exception:
            pass
        finally:
            try:
                if conn:
                    conn.close()
            except Exception:
                pass
    status = "ok" if (db_ok and alist_ok) else "degraded" if db_ok else "error"
    # ---- 数据库自诊断：journal_mode / 表规模 / WAL 文件 / 锁错误计数 ----
    journal_mode = ""
    filelog_count = -1
    recycle_count = -1
    wal_bytes = -1
    if db_ok:
        try:
            conn = get_db()
            journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            filelog_count = conn.execute("SELECT COUNT(*) FROM file_logs").fetchone()[0]
            recycle_count = conn.execute("SELECT COUNT(*) FROM recycle_bin").fetchone()[0]
            conn.close()
        except Exception:
            pass
        try:
            import os as _os
            _wal = DB_PATH + "-wal"
            wal_bytes = _os.path.getsize(_wal) if _os.path.exists(_wal) else 0
        except Exception:
            pass
    return jsonify({
        "status": status,
        "version": SERVER_VERSION,
        "db": db_ok,
        "alist": alist_ok,
        "users": user_count,
        "journal_mode": journal_mode,
        "file_logs": filelog_count,
        "recycle_bin": recycle_count,
        "wal_bytes": wal_bytes,
        "db_lock_errors": dict(_db_lock_errors),
    })


# ---------- Auth API ----------

@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "请求格式错误"}), 400
    username = sanitize_string(data.get("username") or "", 32)
    password = data.get("password") or ""
    encrypted = data.get("encrypted", False)

    valid, err = validate_username(username)
    if not valid:
        return jsonify({"error": err}), 400

    client_ip = request.remote_addr or "unknown"
    rate_ok, rate_err = _check_login_rate(username, client_ip)
    if not rate_ok:
        return jsonify({"error": rate_err}), 429

    if encrypted:
        decrypted = _rsa_decrypt_password(password)
        if decrypted is None:
            _record_login_failure(username, client_ip)
            return jsonify({"error": "密码解密失败"}), 400
        password = decrypted

    valid, err = validate_password_length(password)
    if not valid:
        return jsonify({"error": err}), 400

    user = get_user(username)
    local_ok = False
    if user:
        if not user.get("active", 1):
            verify_password(password, _DUMMY_HASH)
            time.sleep(0.5)
            return jsonify({"error": "用户名或密码错误"}), 401
        local_ok = verify_password(password, user["password_hash"])
    else:
        verify_password(password, _DUMMY_HASH)
        time.sleep(0.5)

    alist_ok = False
    alist_user_token = None
    if not local_ok and CONFIG.get("alist_sync_on_login", True):
        alist_ok, alist_user_token = alist_login(username, password)

    # 本地验证成功但 AList 信息缺失（role_id=0）→ 也尝试 AList 同步
    if local_ok and user and not int(user.get("alist_role_id", 0) or 0) and CONFIG.get("alist_sync_on_login", True):
        try:
            _ok, _tok = alist_login(username, password)
            if _ok and _tok:
                me = alist_get_me(_tok)
                if me:
                    role_val = me.get("role", 0)
                    if isinstance(role_val, list) and role_val:
                        rid = role_val[0]
                    elif isinstance(role_val, int):
                        rid = role_val
                    else:
                        rid = 0
                    update_user(username,
                                alist_id=me.get("id", 0),
                                alist_base_path=me.get("base_path", "/公司文件") or "/公司文件",
                                alist_role_id=rid)
                    user = get_user(username)
                    print(f"  [+] 本地验证成功，AList 信息已补全: {username} (role={rid})")
        except Exception as e:
            print(f"  [!] AList 信息补全异常: {e}")

    if not local_ok and not alist_ok:
        _record_login_failure(username, client_ip)
        time.sleep(0.5)
        return jsonify({"error": "用户名或密码错误"}), 401

    _record_login_success(username, client_ip)

    # AList 验证成功 + 本地没账号 → 自动创建并同步 AList 信息
    if alist_ok and not user:
        alist_id, alist_base_path, alist_role_id = 0, "/公司文件", 0
        try:
            me = alist_get_me(alist_user_token)
            if me:
                alist_id = me.get("id", 0)
                alist_base_path = me.get("base_path", "/公司文件") or "/公司文件"
                role_val = me.get("role", 0)
                if isinstance(role_val, list) and role_val:
                    alist_role_id = role_val[0]
                elif isinstance(role_val, int):
                    alist_role_id = role_val
                print(f"  [+] /api/me 获取成功: {username} (alist_id={alist_id}, role={alist_role_id}, bp={alist_base_path})")
            else:
                print(f"  [!] /api/me 返回空，尝试 admin token 回退")
                d, au_err = _alist_request("get", "/api/admin/user/list")
                if au_err:
                    print(f"  [!] admin token 也失败: {au_err}")
                if d and d.get("code") == 200:
                    content = d.get("data", {})
                    if isinstance(content, dict):
                        alist_users = content.get("content", [])
                    else:
                        alist_users = content if isinstance(content, list) else []
                    for au in alist_users:
                        if au.get("username") == username:
                            alist_id = au.get("id", 0)
                            alist_base_path = au.get("base_path", "/公司文件") or "/公司文件"
                            role_val = au.get("role", 0)
                            if isinstance(role_val, list) and role_val:
                                alist_role_id = role_val[0]
                            elif isinstance(role_val, int):
                                alist_role_id = role_val
                            break
        except Exception as e:
            print(f"  [!] AList 用户信息同步异常: {e}")
        create_user(username, password, alist_id=alist_id,
                    alist_base_path=alist_base_path, alist_role_id=alist_role_id)
        user = get_user(username)
        print(f"  [+] AList 用户自动同步完成: {username} (alist_id={alist_id}, role={alist_role_id}, bp={alist_base_path})")

    # AList 验证成功 + 本地有但密码不匹配 → 更新本地密码 + 同步 AList 信息
    if alist_ok and user and not local_ok:
        # AList 密码为准 → 本地同步并递增密码版本（旧令牌立即失效）
        set_user_password(username, password)
        if not user.get("alist_id"):
            try:
                me = alist_get_me(alist_user_token)
                if me:
                    role_val = me.get("role", 0)
                    if isinstance(role_val, list) and role_val:
                        rid = role_val[0]
                    elif isinstance(role_val, int):
                        rid = role_val
                    else:
                        rid = 0
                    update_user(username,
                                alist_id=me.get("id", 0),
                                alist_base_path=me.get("base_path", "/公司文件") or "/公司文件",
                                alist_role_id=rid)
                    print(f"  [+] 密码同步+用户信息更新: {username} (alist_id={me.get('id',0)}, role={rid})")
                else:
                    d, _ = _alist_request("get", "/api/admin/user/list")
                    if d and d.get("code") == 200:
                        content = d.get("data", {})
                        if isinstance(content, dict):
                            alist_users = content.get("content", [])
                        else:
                            alist_users = content if isinstance(content, list) else []
                        for au in alist_users:
                            if au.get("username") == username:
                                role_val = au.get("role", 0)
                                if isinstance(role_val, list) and role_val:
                                    rid = role_val[0]
                                elif isinstance(role_val, int):
                                    rid = role_val
                                else:
                                    rid = 0
                                update_user(username,
                                            alist_id=au.get("id", 0),
                                            alist_base_path=au.get("base_path", "/公司文件") or "/公司文件",
                                            alist_role_id=rid)
                                break
            except Exception as e:
                print(f"  [!] AList 信息同步异常(密码更新): {e}")

    if not user:
        user = get_user(username)

    record_login(username)
    _audit(username, "login", "用户登录", request.remote_addr or "")
    expire_days = CONFIG.get("token_expire_days", 7)
    payload = {"sub": username, "exp": int(time.time()) + expire_days * 86400,
               "pv": int(user.get("pwd_ver", 0) or 0)}
    token = jwt_encode(payload)
    webdav_url = user.get("webdav_url") or CONFIG["default_webdav_url"]
    # 登录时自动修正 AList 用户的 base_path 为角色权限的最终目录
    # 使 WebDAV 挂载 /dav/ 后用户直接看到最终目录，无需逐级点击
    role_id = int(user.get("alist_role_id", 0) or 0)
    alist_id = int(user.get("alist_id", 0) or 0)
    # effective_bp 始终代表 AList 侧【真实生效】的 base_path，即 WebDAV 根 /dav/ 所指目录。
    # 盘符相对路径必须以它为基准计算，绝不能用本地过期缓存（历史漂移事故根因）。
    effective_bp = (user.get("alist_base_path") or "").strip()
    if role_id and alist_id:
        try:
            expected_bp = _role_base_path(role_id)
            if expected_bp and expected_bp != "/":
                # 获取 AList 侧当前 base_path
                au, _ = alist_get_user(alist_id)
                cur_bp = (au or {}).get("base_path", "")
                if cur_bp != expected_bp:
                    ok, err = alist_update_user(alist_id=alist_id, username=username,
                                                password=password, base_path=expected_bp, role_id=role_id)
                    if ok:
                        # 仅在 AList 侧写入成功后才同步本地缓存，保证两侧始终一致
                        update_user(username, alist_base_path=expected_bp)
                        effective_bp = expected_bp
                        print(f"  [+] AList base_path 已修正: {username} '{cur_bp}' -> '{expected_bp}'")
                    else:
                        # 修正失败时以 AList 实际值为准，保证派生的 webdav_path 仍相对正确的根
                        effective_bp = cur_bp or effective_bp
                        print(f"  [!] AList base_path 修正失败: {username} - {err}")
                elif cur_bp:
                    effective_bp = cur_bp
        except Exception as e:
            print(f"  [!] base_path 修正异常: {e}")
    # 盘符配置：优先 user_drives 表（管理员手工配置），表为空则按 AList 角色
    # 权限范围自动派生多盘符（每个授权目录一个盘符，盘名=目录名）。
    # 相对路径统一以 effective_bp 为基准，保证多次登录结果幂等、不漂移。
    user_drives = get_effective_user_drives(username, user, base_path_override=effective_bp, persist=True)
    if not user_drives:
        user_drives = [{"drive_letter": user.get("drive_letter", "Z:"),
                         "label": user.get("label", "远程磁盘"),
                         "webdav_path": ""}]
    logging.info(f"[Login] user={username} base_path={effective_bp!r} drives={user_drives}")

    result = {
        "success": True, "token": token, "webdav_url": webdav_url,
        "drive": user.get("drive_letter", "Z:"),
        "label": user.get("label", "远程磁盘"), "username": username,
        "drives": user_drives,
        # 客户端拼“盘内删除”的 AList 绝对路径要用它；此前不下发，客户端退化成
        # 默认 "/公司文件"，导致 src 少一层部门目录、回收接口报 object not found，
        # 删除最终回退成真实删除、回收站永远空（2026-12-09 定位）。
        "alist_base_path": effective_bp,
    }

    return jsonify(result)


@app.route("/api/auth/verify", methods=["GET"])
@require_auth
def api_verify():
    user = get_user(request.user["sub"])
    if not user or not user.get("active", 1):
        return jsonify({"valid": False}), 401
    wurl = user.get("webdav_url") or CONFIG["default_webdav_url"]
    role_id = int(user.get("alist_role_id", 0) or 0)
    alist_id = int(user.get("alist_id", 0) or 0)
    effective_bp = (user.get("alist_base_path") or "").strip()
    if role_id and alist_id:
        try:
            expected_bp = _role_base_path(role_id)
            if expected_bp and expected_bp != "/":
                au, _ = alist_get_user(alist_id)
                cur_bp = (au or {}).get("base_path", "")
                if cur_bp != expected_bp:
                    ok, err = alist_update_user(alist_id=alist_id, username=user["username"],
                                                base_path=expected_bp, role_id=role_id)
                    if ok:
                        update_user(user["username"], alist_base_path=expected_bp)
                        effective_bp = expected_bp
                    else:
                        effective_bp = cur_bp or effective_bp
                        logging.warning(f"[Verify] base_path 修正失败: {user['username']} - {err}")
                elif cur_bp:
                    effective_bp = cur_bp
        except Exception:
            pass
    # 与登录保持完全一致：优先 user_drives 表，空则按角色权限派生多盘符
    user_drives = get_effective_user_drives(user["username"], user, base_path_override=effective_bp, persist=True)
    if not user_drives:
        user_drives = [{"drive_letter": user.get("drive_letter", "Z:"),
                         "label": user.get("label", "远程磁盘"),
                         "webdav_path": ""}]
    return jsonify({
        "valid": True, "username": user["username"],
        "webdav_url": wurl,
        "drive": user.get("drive_letter", "Z:"),
        "label": user.get("label", "远程磁盘"),
        "drives": user_drives,
        "alist_base_path": effective_bp,
    })


@app.route("/api/auth/hardware-info", methods=["POST"])
@require_auth
def upload_hardware_info():
    """客户端上报硬件信息"""
    username = request.user.get("sub", "")
    if not username:
        return jsonify({"error": "无效用户"}), 400
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "数据为空"}), 400

    # 解析结构化字段
    hostname = sanitize_string(data.get("hostname", ""), 64)
    os_info = sanitize_string(f'{data.get("os_name", "")} {data.get("os_arch", "")}'.strip(), 128)
    bios_sn = sanitize_string(data.get("bios_sn", ""), 128)
    sn_dec = data.get("bios_sn_dec", "")
    if sn_dec:
        bios_sn = f'{bios_sn}  SN(Dec): {sanitize_string(str(sn_dec), 64)}'
    bios_vendor = sanitize_string(f'{data.get("bios_vendor", "")} {data.get("bios_ver", "")}'.strip(), 128)
    cpu_model = sanitize_string(data.get("cpu_model", ""), 128)
    cpu_cores = data.get("cpu_cores", 0)
    cpu_threads = data.get("cpu_threads", 0)
    cpu_speed = sanitize_string(data.get("cpu_speed", ""), 32)
    cpu_cache = sanitize_string(data.get("cpu_cache", ""), 64)

    ram_total = data.get("ram_total_gb", 0)
    sticks = data.get("ram_sticks", [])
    ram_details_parts = []
    for s in sticks:
        ram_details_parts.append(
            f'{s.get("gb", 0)}GB {s.get("type", "")}/{s.get("speed", 0)} [{s.get("mfr", "")}] {s.get("pn", "")}'.strip()
        )
    ram_details = "\n".join(ram_details_parts)

    gpus = data.get("gpus", [])
    gpu_info = "\n".join(f'{g.get("name", "")} {g.get("vram_gb", 0)}GB' for g in gpus)

    disks = data.get("disks", [])
    disk_info = "\n".join(
        f'{d.get("model", "")} {d.get("size_gb", 0)}GB [{d.get("type", "")}]' for d in disks
    )

    nets = data.get("networks", [])
    net_parts = []
    for n in nets:
        status = n.get("status", "")
        mac = n.get("mac", "")
        name = n.get("name", "")
        ntype = n.get("type", "")
        if status == "使用中":
            line = f'[使用中] {mac} {ntype}'
        else:
            line = f'[闲置] {mac} {ntype}'
        if name:
            line += f' ({name})'
        if n.get("ip"):
            line += f'  IP:{n["ip"]}  网关:{n.get("gateway", "")}  {n.get("speed", "")}'
        net_parts.append(line)
    network_info = "\n".join(net_parts)

    mons = data.get("monitors", [])
    mon_parts = []
    for idx, m in enumerate(mons):
        name = m.get("name", "未知")
        size = m.get("size", "")
        mon_parts.append(f'显示器{idx+1}: {name}')
        if size:
            mon_parts.append(f'  尺寸: {size}')
    res = data.get("monitor_resolution", "")
    hz = data.get("monitor_refresh", "")
    if res:
        line = f'  分辨率: {res}'
        if hz:
            line += f'  刷新率: {hz}'
        mon_parts.append(line)
    if not mons and not res:
        mon_parts.append('未检测到显示器')
    monitor_info = "\n".join(mon_parts)

    raw_json = json.dumps(data, ensure_ascii=False)
    if len(raw_json) > 65536:
        raw_json = raw_json[:65536]
    updated_at = datetime.now().isoformat()

    conn = get_db()
    try:
        conn.execute("""
            INSERT INTO hardware_info (username, hostname, os_info, bios_sn, bios_vendor,
                cpu_model, cpu_cores, cpu_threads, cpu_speed, cpu_cache,
                ram_total_gb, ram_details, gpu_info, disk_info, network_info,
                monitor_info, raw_json, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                hostname=excluded.hostname, os_info=excluded.os_info,
                bios_sn=excluded.bios_sn, bios_vendor=excluded.bios_vendor,
                cpu_model=excluded.cpu_model, cpu_cores=excluded.cpu_cores,
                cpu_threads=excluded.cpu_threads, cpu_speed=excluded.cpu_speed,
                cpu_cache=excluded.cpu_cache, ram_total_gb=excluded.ram_total_gb,
                ram_details=excluded.ram_details, gpu_info=excluded.gpu_info,
                disk_info=excluded.disk_info, network_info=excluded.network_info,
                monitor_info=excluded.monitor_info, raw_json=excluded.raw_json,
                updated_at=excluded.updated_at
        """, (username, hostname, os_info, bios_sn, bios_vendor,
              cpu_model, cpu_cores, cpu_threads, cpu_speed, cpu_cache,
              ram_total, ram_details, gpu_info, disk_info, network_info,
              monitor_info, raw_json, updated_at))
        conn.commit()
    finally:
        conn.close()
    return jsonify({"success": True})


@app.route("/api/admin/users/<username>/hardware", methods=["GET"])
@require_admin
def admin_get_hardware(username):
    """管理员查看用户硬件信息"""
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM hardware_info WHERE username=?", (username,)).fetchone()
        if not row:
            return jsonify({"error": "该用户尚未上报硬件信息"}), 404
        return jsonify(dict(row))
    finally:
        conn.close()


# ---------- File Operation Logs ----------

@app.route("/api/auth/move-to-recycle", methods=["POST"])
@require_auth
def client_move_to_recycle():
    username = request.user.get("sub", "")
    data = request.get_json(silent=True) or {}
    file_path = data.get("path", "").strip()
    if not file_path:
        return jsonify({"success": False})
    recycle_dir = _get_recycle_dir(username)
    alist_ensure_token()
    token = CONFIG.get("alist_token", "")
    base = _alist_base()
    if not base or not token:
        return jsonify({"success": False})
    try:
        if ":" in file_path and len(file_path) >= 2 and file_path[1] == ":":
            dl = file_path[0].upper()
            user_drives = get_user_drives(username)
            drive_map = {sanitize_drive_letter(d["drive_letter"]).rstrip(":").upper(): d for d in user_drives}
            drive_info = drive_map.get(dl)
            if drive_info:
                wp = drive_info.get("webdav_path", "")
                user = get_user(username)
                alist_base = user.get("alist_base_path", "/公司文件") if user else "/公司文件"
                base_path = alist_base.rstrip("/") + ("/" + wp.lstrip("/") if wp else "")
                rest = file_path[3:].replace("\\", "/")
                alist_src_dir = base_path + ("/" + rest[:rest.rfind("/")] if "/" in rest else "")
                file_name = rest.rsplit("/", 1)[-1] if "/" in rest else rest
            else:
                return jsonify({"success": False})
        else:
            return jsonify({"success": False})
        r = http_requests.post(f"{base}/api/fs/move",
            json={"src_dir": alist_src_dir, "dst_dir": recycle_dir, "names": [file_name]},
            headers=_alist_headers(token), timeout=10)
        d = r.json()
        if d.get("code") == 200:
            # 缓存文件（~$*.xlsx、*.tmp 等）移动到回收站后不再记录归属，避免后台列表出现噪音。
            if _is_temp_file(file_path) or _is_temp_file(file_name):
                return jsonify({"success": True})
            # 记录归属，保证后台“回收站管理”能按归属用户检索到
            try:
                # 移动成功后取真实大小 / 是否目录，避免记录为 0B
                _sz = 0
                _isdir = 0
                try:
                    _gi = http_requests.post(f"{base}/api/fs/get",
                        json={"path": alist_src_dir.rstrip("/") + "/" + file_name},
                        headers=_alist_headers(token), timeout=10)
                    _gd = _gi.json()
                    if _gd.get("code") == 200:
                        _sz = int(_gd.get("data", {}).get("size", 0) or 0)
                        _isdir = 1 if _gd.get("data", {}).get("is_dir") else 0
                except Exception:
                    pass
                _rp = recycle_dir.rstrip("/") + "/" + file_name
                conn = get_db()
                conn.execute(
                    "INSERT INTO recycle_bin (username,original_path,file_name,file_size,is_dir,deleted_at,deleted_by,remark,alist_dir,recycle_path) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (username, file_path, file_name, _sz, _isdir, datetime.now().isoformat(),
                     username, "盘内删除", alist_src_dir, _rp)
                )
                # 回填该用户最近同名删除日志的 0B 大小
                try:
                    conn.execute(
                        "UPDATE file_logs SET file_size=? WHERE username=? AND event_type='删除' AND file_size=0 AND path LIKE ? AND julianday(created_at) >= julianday('now','localtime','-10 minutes')",
                        (_sz, username, "%" + file_name)
                    )
                except Exception:
                    pass
                conn.commit()
                conn.close()
            except Exception:
                pass
            return jsonify({"success": True})
        return jsonify({"success": False})
    except Exception:
        return jsonify({"success": False})


@app.route("/api/auth/file-log", methods=["POST"])
@require_auth
def client_upload_file_logs():
    """客户端批量上报文件操作日志"""
    data = request.get_json(silent=True) or {}
    username = request.user.get("sub", "")
    logs = data.get("logs", [])
    if not logs:
        return jsonify({"success": True, "count": 0})
    logs = logs[:1000]
    conn = get_db()
    try:
        inserted = 0
        batch = 0  # 分段提交计数：每 50 条 commit 一次，避免大事务长期持有写锁
        for log in logs:
            event_type = sanitize_string(log.get("event_type", ""), 20)
            path = sanitize_string(log.get("path", ""), 512)
            if not event_type or not path:
                continue
            dest_path = sanitize_string(log.get("dest_path", "") or "", 512)
            # 过滤 Office/Windows 缓存文件（~$*.xlsx、*.tmp 等）
            if _is_temp_file(path) or _is_temp_file(dest_path):
                continue
            drive_letter = sanitize_string(log.get("drive_letter", "") or "", 5)
            is_dir = 1 if log.get("is_dir") else 0
            # 路径归一化：目录删除时可能是 "Z:\_D53\"，与回收动作里记的 "Z:\_D53"
            # 不一致会让判重失效、同一次删除记两条（2026-12-10）
            path = norm_win_path(path)
            dest_path = norm_win_path(dest_path) if dest_path else dest_path
            # 回收动作里已经记过这条删除的（event_id 带 rcd- 前缀，90 秒内）：
            # 跳过客户端重复上报，同一次删除在日志里只留一条（否则一次删除两行，反而对不上账）。
            # 从回收站还原后，客户端 watcher 会把“文件回来”当成新建再报一条，
            # 与“还原”重复；同路径 180 秒内已有还原记录就丢弃这条新建（2026-12-10）
            if event_type == "新建":
                _rest_dup = conn.execute(
                    "SELECT 1 FROM file_logs WHERE username=? AND event_type='还原' AND "
                    "(path=? OR path LIKE ?) "
                    "AND julianday(created_at) >= julianday('now','localtime','-180 seconds') LIMIT 1",
                    (username, path, path + "\\%")).fetchone()
                if _rest_dup:
                    continue
            if event_type == "重命名" and dest_path:
                # 客户端把一次改名拆成“删除 A + 出现 B”两条上报，这里把刚落下的“删除 A”
                # 销账，保证同一次改名只留一条“重命名”（2026-12-10 实测一次改名记两行）。
                try:
                    conn.execute(
                        "DELETE FROM file_logs WHERE username=? AND event_type='删除' AND path=? "
                        "AND julianday(created_at) >= julianday('now','localtime','-120 seconds')",
                        (username, path))
                except Exception:
                    pass
            if event_type == "删除":
                _dup_log = conn.execute(
                    "SELECT 1 FROM file_logs WHERE username=? AND event_type='删除' AND path=? "
                    "AND event_id LIKE 'rcd-%' AND julianday(created_at) >= julianday('now','localtime','-90 seconds') LIMIT 1",
                    (username, path)).fetchone()
                if _dup_log:
                    continue
            try:
                file_size = min(abs(int(log.get("file_size", 0) or 0)), 2**53)
            except (ValueError, TypeError):
                file_size = 0
            ts = log.get("timestamp", 0)
            try:
                created_at = datetime.fromtimestamp(ts).isoformat() if ts and ts > 0 else datetime.now().isoformat()
            except (ValueError, OSError):
                created_at = datetime.now().isoformat()
            # 删除事件若客户端没拿到大小，尝试从 recycle_bin 回填真实大小
            if event_type == "删除" and file_size == 0:
                try:
                    fn = path.rstrip("/\\").split("/")[-1].split("\\")[-1]
                    rb = conn.execute(
                        "SELECT file_size FROM recycle_bin WHERE username=? AND file_name=? AND file_size > 0 ORDER BY abs(julianday(deleted_at) - julianday(?)) LIMIT 1",
                        (username, fn, created_at)
                    ).fetchone()
                    if rb:
                        file_size = rb[0]
                except Exception:
                    pass
            # 修改事件若为 0B，尝试用该用户该路径最近一条非 0 大小记录回填。
            # 只回填 1 天内的记录：拿更早的旧大小冒充"当前大小"会显示不准（2026-10-28）
            if event_type == "修改" and file_size == 0:
                try:
                    from datetime import timedelta as _td_backfill
                    _cut = (datetime.now() - _td_backfill(days=1)).isoformat(timespec="seconds")
                    rb = conn.execute(
                        "SELECT file_size FROM file_logs WHERE username=? AND path=? AND file_size > 0 AND created_at >= ? ORDER BY created_at DESC LIMIT 1",
                        (username, path, _cut)
                    ).fetchone()
                    if rb:
                        file_size = rb[0]
                except Exception:
                    pass

            # ---- 客户端重复上报去重 ----
            # 客户端断线重连会把队列里的条目原样重发，而条目在本地生成时已固化
            # timestamp（_push 里记录的是事件发生时刻），所以"秒级 timestamp + 内容"
            # 就能精确识别重发。此前用"7 天时间桶"会把同一周内两次真实的同名同尺寸
            # 操作也压成一条（用户反馈"记录不完整"），故改为精确到秒。
            try:
                _epoch = int(ts if ts and ts > 0 else time.time())
                _raw = "|".join([username, event_type, path, dest_path,
                                str(is_dir), str(file_size), str(_epoch)])
                event_id = hashlib.md5(_raw.encode("utf-8")).hexdigest()
            except Exception:
                event_id = ""
            if event_id:
                _dup = conn.execute(
                    "SELECT 1 FROM file_logs WHERE username=? AND event_id=?",
                    (username, event_id)
                ).fetchone()
                if _dup:
                    continue  # 重复上报，跳过

            # 同源重复上报去重（watchdog 与目录快照 diff 可能对同一操作各报一次）：
            # 5 秒内同用户/同类型/同路径/同目标视为重复；修改/打开允许短间隔重复。
            if event_type not in ("修改", "打开"):
                _dup_recent = conn.execute(
                    "SELECT 1 FROM file_logs WHERE username=? AND event_type=? AND path=? "
                    "AND IFNULL(dest_path,'')=? AND julianday(created_at) >= julianday('now','localtime','-5 seconds') LIMIT 1",
                    (username, event_type, path, dest_path or "")).fetchone()
                if _dup_recent:
                    continue
            # 修改按 45 秒合并窗口兜底去重：客户端双通道键不一致时仍可能各报一次，
            # 与客户端"45 秒内同一文件合并一条"语义对齐（2026-12-11 实测）。
            if event_type == "修改":
                try:
                    _mts = log.get("timestamp", 0) or time.time()
                    _mcut = datetime.fromtimestamp(max(0, _mts - 45)).isoformat()
                except (ValueError, OSError, TypeError):
                    _mcut = datetime.now().isoformat()
                _mod_dup = conn.execute(
                    "SELECT 1 FROM file_logs WHERE username=? AND event_type='修改' AND path=? "
                    "AND created_at >= ? LIMIT 1",
                    (username, path, _mcut)).fetchone()
                if _mod_dup:
                    continue

            conn.execute(
                "INSERT INTO file_logs (username, event_type, path, dest_path, is_dir, file_size, drive_letter, created_at, event_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (username, event_type, path, dest_path, is_dir, file_size, drive_letter, created_at, event_id)
            )
            # 删除/移动出：**每一条删除日志都必须在回收站里有对应条目**，一一对应。
            # 走 client_recycle_delete 的删除已自行写入（remark=盘内删除 + recycle_path 有值），
            # 这里判重跳过，避免一条删除出现两行。
            # 其余情况（文件还没传上云就被秒删、删除时服务端不可达、旧客户端不走代理）
            # 一律补一条：能找到实体就把 recycle_path 填实，找不到就把状态写进 remark，
            # 后台回收站会显示为“文件不在回收站目录、不可还原”，而不是凭空少一条。
            if event_type in ("删除", "移动出"):
                try:
                    _fn = path.rstrip("/\\").replace("/", "\\").split("\\")[-1]
                    if _fn:
                        _adir = ""
                        try:
                            _adir = _original_path_to_alist_dir(username, path) or ""
                        except Exception:
                            _adir = ""
                        if _adir:
                            _dup_rb = conn.execute(
                                "SELECT 1 FROM recycle_bin WHERE username=? AND file_name=? AND alist_dir=? "
                                "AND IFNULL(recycle_path,'') != '' AND remark='盘内删除' "
                                "AND julianday(deleted_at) >= julianday('now','localtime','-15 minutes') LIMIT 1",
                                (username, _fn, _adir)).fetchone()
                        else:
                            _dup_rb = conn.execute(
                                "SELECT 1 FROM recycle_bin WHERE username=? AND file_name=? "
                                "AND IFNULL(recycle_path,'') != '' AND remark='盘内删除' "
                                "AND julianday(deleted_at) >= julianday('now','localtime','-15 minutes') LIMIT 1",
                                (username, _fn)).fetchone()
                        if not _dup_rb:
                            _real = _find_recycle_entity(_adir, _fn)
                            _remark = "客户端删除" if _real else "未进回收站（源文件未上传或删除时服务端不可达）"
                            conn.execute(
                                "INSERT INTO recycle_bin (username,original_path,file_name,file_size,is_dir,deleted_at,deleted_by,remark,alist_dir,recycle_path) "
                                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                                (username, path, _fn, file_size, is_dir, created_at,
                                 username, _remark, _adir, _real or "")
                            )
                except Exception as _rb_err:
                    logging.warning(f"[FileLog] recycle_bin 补写失败: {_rb_err}")

            inserted += 1
            batch += 1
            if batch % 50 == 0:
                conn.commit()  # 分段提交释放写锁，防止心跳等写入等待超时
        conn.commit()
        return jsonify({"success": True, "count": inserted})
    except Exception as e:
        if "locked" in str(e).lower():
            _note_db_lock("file-log-upload")
        logging.error(f"[FileLog] 上传失败: {e}")
        return jsonify({"success": False, "error": "内部错误"}), 500
    finally:
        conn.close()


@app.route("/api/admin/users/<username>/file-logs", methods=["GET"])
@require_admin
def admin_get_file_logs(username):
    """管理员查看用户文件操作日志"""
    limit = min(request.args.get("limit", 100, type=int), 1000)
    offset = max(request.args.get("offset", 0, type=int), 0)
    event_type = request.args.get("event_type", "")
    conn = get_db()
    try:
        query = "SELECT id, event_type, path, dest_path, is_dir, file_size, drive_letter, created_at FROM file_logs WHERE username=?"
        params = [username]
        if event_type:
            query += " AND event_type=?"
            params.append(event_type)
        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = conn.execute(query, params).fetchall()
        total = conn.execute(
            "SELECT COUNT(*) FROM file_logs WHERE username=?" + (" AND event_type=?" if event_type else ""),
            [username, event_type] if event_type else [username]
        ).fetchone()[0]
        return jsonify({
            "total": total,
            "logs": [dict(r) for r in rows]
        })
    finally:
        conn.close()


@app.route("/api/admin/users/<username>/file-logs", methods=["DELETE"])
@require_admin
def admin_clear_file_logs(username):
    """管理员清空用户文件操作日志"""
    conn = get_db()
    try:
        # 分批删除：单条 DELETE 在行数巨大时会长期持有写锁，阻塞心跳等写入
        while True:
            cur = conn.execute(
                "DELETE FROM file_logs WHERE rowid IN "
                "(SELECT rowid FROM file_logs WHERE username=? LIMIT 500)",
                (username,))
            if cur.rowcount == 0:
                break
            conn.commit()  # 每批提交，释放写锁
        return jsonify({"success": True, "message": "日志已清空"})
    finally:
        conn.close()


@app.route("/api/admin/users/<username>/file-logs/dedup", methods=["POST"])
@require_admin
def admin_dedup_file_logs(username):
    """维护接口：清理该用户文件日志中“因客户端重复上报而产生的重复行”。
    重复判定：同用户、同事件类型、同路径、同目标、同类型、同大小的记录视为同一操作的重复上报，
    每组仅保留 id 最小（即最早）的一条。对历史数据不使用时间桶，以便清理跨小时 / 跨天的残留。
    该接口为一次性维护工具，幂等；不会删除真正独立的操作记录（独立操作在路径/类型/大小上必然不同）。"""
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, event_type, path, dest_path, is_dir, file_size "
            "FROM file_logs WHERE username=?", (username,)
        ).fetchall()
        seen = {}
        to_delete = []
        for r in rows:
            # 历史/新数据统一用纯内容键去重，把跨天重复也清掉
            key = hashlib.md5("|".join([
                username, r["event_type"], r["path"], r["dest_path"],
                str(r["is_dir"]), str(r["file_size"])
            ]).encode("utf-8")).hexdigest()
            if key in seen:
                to_delete.append(r["id"])
            else:
                seen[key] = r["id"]
        if to_delete:
            # 分批删除：防止 to_delete 巨大时长期持有写锁
            for i in range(0, len(to_delete), 500):
                chunk = to_delete[i:i + 500]
                conn.executemany("DELETE FROM file_logs WHERE id=?", [(j,) for j in chunk])
                conn.commit()
        return jsonify({"success": True, "removed": len(to_delete), "kept": len(seen)})
    finally:
        conn.close()


# ---------- Remote Commands ----------

@app.route("/api/admin/users/<username>/command", methods=["POST"])
@require_admin
def admin_send_command(username):
    """管理员向用户发送远程命令"""
    data = request.get_json(silent=True) or {}
    command_type = data.get("command_type", "")
    if command_type not in ("hide_disks", "restore_disks"):
        return jsonify({"error": "不支持的命令类型"}), 400
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO remote_commands (username, command_type, status, created_at) VALUES (?, ?, 'pending', ?)",
            (username, command_type, datetime.now().isoformat())
        )
        conn.commit()
        return jsonify({"success": True, "message": f"命令已下发: {command_type}"})
    finally:
        conn.close()


@app.route("/api/auth/commands", methods=["GET"])
@require_auth
def client_get_commands():
    """客户端拉取待执行的命令，拉取后立即标记为 fetching 防止重复执行"""
    username = request.user.get("sub", "")
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, command_type FROM remote_commands WHERE username=? AND status='pending' ORDER BY id",
            (username,)
        ).fetchall()
        commands = [{"id": row["id"], "command_type": row["command_type"]} for row in rows]
        if commands:
            now = datetime.now().isoformat()
            for cmd in commands:
                conn.execute(
                    "UPDATE remote_commands SET status='fetching', executed_at=? WHERE id=? AND status='pending'",
                    (now, cmd["id"])
                )
            conn.commit()
        return jsonify(commands)
    finally:
        conn.close()


@app.route("/api/auth/commands/<int:cmd_id>/result", methods=["POST"])
@require_auth
def client_report_result(cmd_id):
    """客户端上报命令执行结果"""
    username = request.user.get("sub", "")
    data = request.get_json(silent=True) or {}
    status = data.get("status", "failed")
    result = data.get("result", "")
    conn = get_db()
    try:
        row = conn.execute("SELECT id, username FROM remote_commands WHERE id=?", (cmd_id,)).fetchone()
        if not row or row["username"] != username:
            return jsonify({"error": "命令不存在"}), 404
        conn.execute(
            "UPDATE remote_commands SET status=?, result=?, executed_at=? WHERE id=?",
            (status, result, datetime.now().isoformat(), cmd_id)
        )
        conn.commit()
        return jsonify({"success": True})
    finally:
        conn.close()


@app.route("/api/auth/heartbeat", methods=["POST"])
@require_auth
def client_heartbeat():
    """客户端心跳上报（含磁盘隐藏状态）"""
    username = request.user.get("sub", "")
    body = request.get_json(silent=True) or {}
    disk_hidden = body.get("disk_hidden")
    record_heartbeat(username, disk_hidden=disk_hidden)
    # 检查是否需要客户端重新挂载（base_path 被自动修正）
    need_remount = False
    with _remount_users_lock:
        if username in _remount_users:
            _remount_users.discard(username)
            need_remount = True
    return jsonify({"success": True, "remount": need_remount})


@app.route("/api/auth/check-update", methods=["GET"])
def check_update():
    """客户端检查更新"""
    client_type = request.args.get("type", "client")
    if client_type not in ("client", "server", "setup"):
        return jsonify({"update": False, "message": "无效类型"})
    current_version = request.args.get("current_version", "")
    download_dir = os.path.join(BASE_DIR, "download")
    version_file = os.path.join(download_dir, f"{client_type}_version.txt")
    if not os.path.exists(version_file):
        return jsonify({"update": False, "message": "无可用更新"})
    try:
        with open(version_file, "r", encoding="utf-8-sig") as f:
            info = json.load(f)
        server_version = info.get("version", "")
        if not server_version:
            return jsonify({"update": False, "message": "无可用更新"})

        def _parse_ver(v):
            try:
                return tuple(int(x) for x in v.strip().split("."))
            except (ValueError, AttributeError):
                return (0,)

        if current_version and _parse_ver(current_version) >= _parse_ver(server_version):
            return jsonify({"update": False, "message": "已是最新版本"})
        sha256 = info.get("sha256", "")
        if not sha256:
            exe_name = info.get("filename", "")
            exe_path = os.path.join(download_dir, exe_name)
            if os.path.exists(exe_path):
                import hashlib
                h = hashlib.sha256()
                with open(exe_path, "rb") as ef:
                    for chunk in iter(lambda: ef.read(8192), b""):
                        h.update(chunk)
                sha256 = h.hexdigest()
        return jsonify({
            "update": True,
            "version": server_version,
            "filename": info.get("filename", ""),
            "changelog": info.get("changelog", ""),
            "download_url": f"/api/auth/download/{client_type}",
            "sha256": sha256
        })
    except Exception:
        return jsonify({"update": False, "message": "版本文件读取失败"})


@app.route("/api/auth/download/<file_type>", methods=["GET"])
def download_file(file_type):
    """客户端下载更新文件"""
    if file_type not in ("client", "server", "setup"):
        return jsonify({"error": "无效的文件类型"}), 400
    download_dir = os.path.join(BASE_DIR, "download")
    download_dir = os.path.realpath(download_dir)
    version_file = os.path.join(download_dir, f"{file_type}_version.txt")
    if not os.path.exists(version_file):
        return jsonify({"error": "版本文件不存在"}), 404
    try:
        with open(version_file, "r", encoding="utf-8-sig") as f:
            info = json.load(f)
        filename = info.get("filename", "")
        if not filename or "/" in filename or "\\" in filename:
            return jsonify({"error": "无效的文件名"}), 400
        filepath = os.path.realpath(os.path.join(download_dir, filename))
        if not filepath.lower().startswith(download_dir.lower() + os.sep):
            return jsonify({"error": "非法路径"}), 403
        if not os.path.exists(filepath):
            return jsonify({"error": "更新文件不存在"}), 404
        from flask import send_file
        return send_file(filepath, as_attachment=True, download_name=filename)
    except Exception as e:
        return jsonify({"error": "内部错误"}), 500


@app.route("/api/admin/users/<username>/commands", methods=["GET", "DELETE"])
@require_admin
def admin_get_commands(username):
    """管理员查看/清空用户的命令历史"""
    if request.method == "DELETE":
        conn = get_db()
        try:
            conn.execute("DELETE FROM remote_commands WHERE username=?", (username,))
            conn.commit()
            return jsonify({"success": True, "message": "执行日志已清空"})
        finally:
            conn.close()
    limit = request.args.get("limit", 10, type=int)
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, command_type, status, result, created_at, executed_at FROM remote_commands WHERE username=? ORDER BY id DESC LIMIT ?",
            (username, limit)
        ).fetchall()
        return jsonify([dict(row) for row in rows])
    finally:
        conn.close()


# ---------- Admin: User CRUD (with AList bidirectional sync) ----------

@app.route("/api/admin/users", methods=["GET"])
@require_admin
def admin_list():
    users = list_users()
    # 为有角色的用户补充角色实际路径（缩短为最终目录名）和生效盘符
    try:
        role_full, _ = alist_get_role_full_paths()
        if role_full:
            for u in users:
                rid = int(u.get("alist_role_id", 0) or 0)
                if rid > 0:
                    fulls = role_full.get(rid, [])
                    # 展示用：缩短为最终目录名
                    u["alist_role_paths"] = [p.rstrip("/").split("/")[-1] for p in fulls]
                    # user_drives 为空时，从角色完整路径推导显示用盘符，与登录/客户端挂载保持一致。
                    # 基准用角色公共父目录（= 登录时写入 AList 的 base_path），
                    # 而非本地缓存，确保后台显示与用户实际挂载结果一致。
                    if not u.get("drives"):
                        u["drives"] = _derive_drives_from_paths(
                            u, fulls, base_path_override=_common_parent_path(fulls))
    except Exception:
        pass
    return jsonify(users)


@app.route("/api/admin/users", methods=["POST"])
@require_admin
def admin_create():
    data = request.get_json(silent=True) or {}
    username = sanitize_string(data.get("username") or "", 32)
    password = data.get("password") or ""
    if not username or not password:
        return jsonify({"error": "用户名和密码不能为空"}), 400

    valid, err = validate_username(username)
    if not valid:
        return jsonify({"error": err}), 400
    valid, err = validate_password_length(password)
    if not valid:
        return jsonify({"error": err}), 400

    base_path = data.get("alist_base_path", "/公司文件")
    role_id = int(data.get("alist_role_id", 0))

    # 有角色时，实际 base_path 由角色的公共父目录决定
    if role_id:
        computed_bp = _role_base_path(role_id)
        if computed_bp:
            base_path = computed_bp

    # 1. 先检查 AList 是否已有同名用户，如有则更新而非创建
    alist_id = 0
    if CONFIG.get("alist_token"):
        users, _ = alist_get_users()
        existing_alist_user = None
        if users:
            for u in users:
                if u.get("username") == username:
                    existing_alist_user = u
                    alist_id = u.get("id", 0)
                    break

        if existing_alist_user and alist_id > 0:
            # AList 已有同名用户 → 更新配置（base_path, role, password）
            ok, err = alist_update_user(
                alist_id=alist_id, username=username, password=password,
                base_path=base_path, role_id=role_id
            )
            if ok:
                print(f"  [+] AList 已有用户 {username}，已更新配置")
            else:
                print(f"  [!] AList 更新失败: {err}")
        else:
            # AList 无同名用户 → 创建新用户
            ok, err = alist_create_user(username, password, base_path=base_path, role_id=role_id)
            if ok:
                # 获取 AList ID
                users, _ = alist_get_users()
                if users:
                    for u in users:
                        if u.get("username") == username:
                            alist_id = u.get("id", 0)
                            break
            else:
                print(f"  [!] AList 创建失败: {err}")

    # 2. 创建本地用户
    local_ok = create_user(
        username, password,
        data.get("webdav_url", ""), data.get("drive_letter", "Z:"),
        data.get("label", "远程磁盘"),
        alist_id=alist_id, alist_base_path=base_path, alist_role_id=role_id,
    )
    if not local_ok:
        return jsonify({"error": "用户名已存在"}), 400

    return jsonify({"success": True, "alist_id": alist_id})


@app.route("/api/admin/users/<username>", methods=["PUT"])
@require_admin
def admin_update(username):
    data = request.get_json(silent=True) or {}
    user = get_user(username)
    if not user:
        return jsonify({"error": "用户不存在"}), 404

    update_kwargs = {}
    _bump_pwd_ver = False
    if "password" in data and data["password"]:
        update_kwargs["password_hash"] = hash_password(data["password"])
        _bump_pwd_ver = True
    # 只有“改密码”或“启用/禁用翻转”才递增 pwd_ver。
    # 以前无条件 +1：管理员只改标签/盘符/路径也会吊销该用户所有已签发令牌，
    # 在线客户端下一次请求就 401 被踢下线（2026-12-09 修复）。
    if "webdav_url" in data:
        update_kwargs["webdav_url"] = sanitize_string(data["webdav_url"], 512)
    if "drive_letter" in data:
        dl = data["drive_letter"]
        if not re.match(r'^[A-Za-z]:$', dl):
            return jsonify({"error": f"无效盘符: {dl}"}), 400
        update_kwargs["drive_letter"] = dl.upper()
    if "label" in data:
        update_kwargs["label"] = sanitize_string(data["label"], 64)
    if "active" in data:
        _new_active = int(data["active"])
        if int(user.get("active", 1) or 0) != _new_active:
            _bump_pwd_ver = True
        update_kwargs["active"] = _new_active
        # 本地 alist_disabled 列随启用状态同步，避免后台一直显示“未禁用”
        update_kwargs["alist_disabled"] = 0 if _new_active else 1
    if "alist_base_path" in data:
        update_kwargs["alist_base_path"] = sanitize_string(data["alist_base_path"], 512)
    if "alist_role_id" in data:
        try:
            update_kwargs["alist_role_id"] = int(data["alist_role_id"])
        except (ValueError, TypeError):
            return jsonify({"error": "无效的角色ID"}), 400
    # 启用/禁用备注：随状态一起保存，下次打开用户管理可见（2026-12-10 用户要求）
    if "status_remark" in data:
        update_kwargs["status_remark"] = sanitize_string(data.get("status_remark") or "", 500)
        update_kwargs["status_remark_at"] = datetime.now().isoformat()
        update_kwargs["status_remark_by"] = "admin"

    # 个人角色用户改目录：先同步个人角色 scope，否则新目录会被旧角色范围静默回改
    # （2026-12-11 实测修复）。共享角色用户的目录由角色权限范围决定，
    # 显式改成不同值时明确报错，不再静默忽略。
    if "alist_base_path" in data:
        _new_bp = update_kwargs["alist_base_path"]
        _rid_cur = update_kwargs.get("alist_role_id", user.get("alist_role_id", 0))
        if _rid_cur:
            _roles, _rerr = alist_get_roles_raw()
            _role = next((r for r in (_roles or []) if r.get("id") == _rid_cur), None)
            if _role and _role.get("name") == f"alistdisk-{username}":
                _rid_new, _perr = alist_ensure_personal_role(username, _new_bp)
                if _rid_new is None:
                    return jsonify({"error": f"个人角色同步失败: {_perr}"}), 502
                update_kwargs["alist_role_id"] = _rid_new
            else:
                _computed = _role_base_path(_rid_cur)
                if _computed and _new_bp != _computed:
                    return jsonify({"error": "该用户目录由共享角色权限范围决定，请修改角色权限范围或改绑个人角色"}), 400

    # 有角色时，实际 base_path 由角色的公共父目录决定（与 alist_update_user 逻辑一致）
    rid = update_kwargs.get("alist_role_id", user.get("alist_role_id", 0))
    if rid:
        computed_bp = _role_base_path(rid)
        if computed_bp:
            update_kwargs["alist_base_path"] = computed_bp

    if _bump_pwd_ver:
        try:
            update_kwargs["pwd_ver"] = int((user.get("pwd_ver", 0) or 0)) + 1
        except (TypeError, ValueError):
            update_kwargs["pwd_ver"] = 1

    update_user(username, **update_kwargs)

    # 双向同步到 AList
    alist_id = user.get("alist_id", 0)
    if alist_id and CONFIG.get("alist_token"):
        pwd = data.get("password") or None
        bp = update_kwargs.get("alist_base_path", user.get("alist_base_path"))
        rid = update_kwargs.get("alist_role_id", user.get("alist_role_id"))
        disabled = not bool(update_kwargs.get("active", user.get("active", 1)))
        # 检查 AList 返回值：以前静默忽略失败，导致“禁用”只在本地生效、
        # AList 侧仍启用，知道 WebDAV 账号的人可以绕过登录（2026-12-09 修复）
        try:
            _ok, _err = alist_update_user(alist_id, username, password=pwd, base_path=bp,
                                          role_id=rid, disabled=disabled)
            if _ok is None:
                logging.warning(f"[AdminUpdate] AList 同步失败 {username}: {_err}")
                return jsonify({"success": True, "alist_sync": False,
                                "alist_error": str(_err or "")})
        except Exception as _e:
            logging.warning(f"[AdminUpdate] AList 同步异常 {username}: {_e}")
            return jsonify({"success": True, "alist_sync": False, "alist_error": str(_e)})

    _audit("admin", "update_user", f"修改用户 {username}: {','.join(update_kwargs.keys())}")
    return jsonify({"success": True})


@app.route("/api/admin/users/<username>", methods=["DELETE"])
@require_admin
def admin_delete(username):
    if username == "admin":
        return jsonify({"error": "不能删除管理员账号"}), 400

    user = get_user(username)
    if not user:
        return jsonify({"error": "用户不存在"}), 404

    # 双向同步：删除 AList 用户
    alist_id = user.get("alist_id", 0)
    if alist_id and CONFIG.get("alist_token"):
        alist_delete_user(alist_id, username=username)

    delete_user_db(username)
    _audit("admin", "delete_user", f"删除用户 {username}")
    return jsonify({"success": True})


@app.route("/api/admin/users/<username>/drives", methods=["GET"])
@require_admin
def admin_get_drives(username):
    user = get_user(username)
    if not user:
        return jsonify({"error": "用户不存在"}), 404
    drives = get_effective_user_drives(username, user)
    return jsonify({"drives": drives})


@app.route("/api/admin/users/<username>/drives", methods=["PUT"])
@require_admin
def admin_set_drives(username):
    user = get_user(username)
    if not user:
        return jsonify({"error": "用户不存在"}), 404
    data = request.get_json(silent=True) or {}
    drives = data.get("drives", [])
    if not isinstance(drives, list) or len(drives) == 0:
        return jsonify({"error": "至少需要一个盘符"}), 400
    if len(drives) > 26:
        return jsonify({"error": "盘符数量不能超过26个"}), 400
    seen = set()
    for d in drives:
        if not isinstance(d, dict):
            return jsonify({"error": "盘符数据格式错误"}), 400
        dl = d.get("drive_letter", "")
        if not re.match(r'^[A-Za-z]:$', dl):
            return jsonify({"error": f"无效盘符: {dl}"}), 400
        if dl.upper() in seen:
            return jsonify({"error": f"重复盘符: {dl}"}), 400
        seen.add(dl.upper())
    clean_drives = []
    for i, d in enumerate(drives):
        clean_drives.append({
            "drive_letter": d.get("drive_letter", "Z:").upper(),
            "label": sanitize_string(d.get("label", "远程磁盘"), 64),
            "webdav_path": _sanitize_webdav_path(d.get("webdav_path", "")),
            "sort_order": max(0, min(999, int(d.get("sort_order", i) or i))),
        })
    ok = set_user_drives(username, clean_drives)
    if ok:
        if len(clean_drives) >= 1:
            update_user(username, drive_letter=clean_drives[0]["drive_letter"],
                        label=clean_drives[0]["label"])
        _audit("admin", "set_drives", f"设置用户 {username} 盘符: {','.join(d['drive_letter'] for d in clean_drives)}")
        return jsonify({"success": True})
    return jsonify({"error": "保存失败"}), 500


@app.route("/api/auth/drives", methods=["GET"])
@require_auth
def user_get_drives():
    username = request.user.get("sub", "")
    user = get_user(username)
    if not user:
        return jsonify({"error": "用户不存在"}), 404
    drives = get_effective_user_drives(username, user)
    return jsonify({"drives": drives})


_cache_size_cache = {}
_cache_size_lock = threading.Lock()
_CACHE_SIZE_TTL = 60


@app.route("/api/auth/cache-config", methods=["GET"])
@require_auth
def user_cache_config():
    username = request.user.get("sub", "")
    user = get_user(username)
    if not user:
        return jsonify({"error": "用户不存在"}), 404
    cache_size_mb = 0
    now = time.time()
    with _cache_size_lock:
        if username in _cache_size_cache:
            ts, cached = _cache_size_cache[username]
            if now - ts < _CACHE_SIZE_TTL:
                cache_size_mb = cached
            else:
                del _cache_size_cache[username]
    with _cache_size_lock:
        need_scan = username not in _cache_size_cache
    if need_scan:
        cache_dir = os.path.join(BASE_DIR, "cache", username)
        if os.path.exists(cache_dir):
            try:
                total = 0
                count = 0
                for dirpath, dirnames, filenames in os.walk(cache_dir):
                    for f in filenames:
                        fp = os.path.join(dirpath, f)
                        try:
                            total += os.path.getsize(fp)
                            count += 1
                        except Exception:
                            pass
                        if count > 50000:
                            break
                    if count > 50000:
                        break
                cache_size_mb = round(total / (1024 * 1024), 2)
            except Exception:
                pass
        with _cache_size_lock:
            _cache_size_cache[username] = (now, cache_size_mb)
    return jsonify({
        "cache_mode": "full",
        "cache_max_size_mb": 10240,
        "cache_max_age_hours": 72,
        "offline_enabled": True,
        "cache_size_mb": cache_size_mb,
    })


@app.route("/api/admin/change-password", methods=["POST"])
@require_admin
def admin_change_password():
    """管理员修改自己的密码"""
    data = request.get_json(silent=True) or {}
    old_password = data.get("old_password", "")
    new_password = data.get("new_password", "")
    if not new_password or len(new_password) < 6 or len(new_password) > _MAX_PASSWORD_LEN:
        return jsonify({"error": "新密码需6-128个字符"}), 400

    admin = get_user("admin")
    if not admin or not verify_password(old_password, admin["password_hash"]):
        return jsonify({"error": "当前密码错误"}), 401

    set_user_password("admin", new_password)
    return jsonify({"success": True})


@app.route("/api/auth/change-password", methods=["POST"])
@require_auth
def user_change_password():
    """普通用户修改密码，同步到 AList"""
    username = request.user.get("sub", "")
    data = request.get_json(silent=True) or {}
    old_password = data.get("old_password", "")
    new_password = data.get("new_password", "")
    encrypted = data.get("encrypted", False)

    if encrypted:
        dec = _rsa_decrypt_password(old_password)
        if dec is None:
            return jsonify({"error": "旧密码解密失败"}), 400
        old_password = dec
        dec2 = _rsa_decrypt_password(new_password)
        if dec2 is None:
            return jsonify({"error": "新密码解密失败"}), 400
        new_password = dec2

    if not new_password or len(new_password) < 6 or len(new_password) > _MAX_PASSWORD_LEN:
        return jsonify({"error": "新密码需6-128个字符"}), 400

    if len(old_password) > _MAX_PASSWORD_LEN:
        return jsonify({"error": "当前密码错误"}), 401

    user = get_user(username)
    if not user:
        return jsonify({"error": "用户不存在"}), 404

    if not verify_password(old_password, user["password_hash"]):
        return jsonify({"error": "当前密码错误"}), 401

    alist_id = int(user.get("alist_id", 0) or 0)
    alist_role_id = int(user.get("alist_role_id", 0) or 0)
    alist_base_path = user.get("alist_base_path", "/公司文件") or "/公司文件"
    is_admin_user = (username == "admin")
    alist_synced = False

    if alist_id and CONFIG.get("alist_token") and not is_admin_user:
        ok, err = alist_update_user(alist_id, username, password=new_password,
                                     base_path=alist_base_path, role_id=alist_role_id)
        if not ok:
            logging.warning(f"[Auth] 用户 {username} 密码同步到 AList 失败: {err}")
        else:
            alist_synced = True

    set_user_password(username, new_password)

    if alist_synced:
        logging.info(f"[Auth] 用户 {username} 密码已修改并同步到 AList")
    else:
        logging.info(f"[Auth] 用户 {username} 密码已修改")

    _audit(username, "change_password", "修改密码")
    return jsonify({"success": True})


@app.route("/api/admin/alist/sync", methods=["POST"])
@require_admin
def alist_sync():
    data = request.get_json(silent=True) or {}
    token = data.get("token", "").strip()
    if not token:
        alist_ensure_token()
        token = CONFIG.get("alist_token", "")
    if not token:
        return jsonify({"error": "未配置 AList Token，请先配置管理员凭据"}), 400
    results, err = sync_from_alist(token=token)
    if err:
        return jsonify({"error": err}), 500
    return jsonify({"success": True, **results})


@app.route("/api/admin/alist/test", methods=["POST"])
@require_admin
def alist_test():
    data = request.get_json(silent=True) or {}
    token = data.get("token", "").strip()
    alist_url = data.get("alist_url", "").strip()
    old_url = CONFIG.get("alist_url", "")
    try:
        if alist_url:
            CONFIG["alist_url"] = alist_url
        if not token:
            alist_ensure_token()
            token = CONFIG.get("alist_token", "")
        if not token:
            return jsonify({"error": "未提供 Token，请先配置管理员凭据并保存"}), 400
        users, err = alist_get_users(token=token)
        if err:
            return jsonify({"error": err}), 400
        role_paths_map = {}
        try:
            rp, _ = alist_get_roles(token=token)
            if rp:
                role_paths_map = rp
        except Exception:
            pass
        result_users = []
        for u in users[:100]:
            rid_list = u.get("role", [])
            paths = []
            for rid in (rid_list if isinstance(rid_list, list) else [rid_list]):
                rp = role_paths_map.get(int(rid) if rid else 0, [])
                paths.extend(rp)
            result_users.append({
                "id": u.get("id"),
                "username": u.get("username", ""),
                "base_path": u.get("base_path", ""),
                "role_paths": paths,
                "role": u.get("role", []),
                "disabled": u.get("disabled", False)
            })
        return jsonify({
            "success": True, "message": f"连接成功，发现 {len(users)} 个用户",
            "user_count": len(users),
            "users": result_users,
        })
    finally:
        if alist_url:
            CONFIG["alist_url"] = old_url


@app.route("/api/admin/alist/config", methods=["POST"])
@require_admin
def alist_save_config():
    data = request.get_json(silent=True) or {}
    changed = False
    for k in ("alist_url", "alist_token"):
        if k in data:
            CONFIG[k] = data[k].strip()
            changed = True
    for k in ("alist_admin_user", "alist_admin_pass"):
        if k in data:
            val = data[k].strip()
            if val and val != "***":
                CONFIG[k] = val
                changed = True
    if "alist_recycle_dir" in data:
        CONFIG["alist_recycle_dir"] = data["alist_recycle_dir"].strip()
        changed = True
    for k in ("alist_admin_user", "alist_admin_pass"):
        if k in data:
            val = data[k].strip()
            # 密码字段: 前端传 "***" 表示未修改，跳过
            if val and val != "***":
                CONFIG[k] = val
                changed = True
    if "alist_sync_on_login" in data:
        CONFIG["alist_sync_on_login"] = bool(data["alist_sync_on_login"])
        changed = True
    if changed:
        save_config(CONFIG)
    # 管理员凭据变更后立即刷新 token，并返回刷新结果
    admin_user = CONFIG.get("alist_admin_user", "")
    admin_pass = CONFIG.get("alist_admin_pass", "")
    token_refreshed = False
    refresh_error = None
    if admin_user and admin_pass:
        ok, err = alist_refresh_token()
        token_refreshed = ok
        refresh_error = err
    return jsonify({
        "success": True,
        "token_refreshed": token_refreshed,
        "refresh_error": refresh_error,
    })


@app.route("/api/admin/alist/roles", methods=["GET"])
@require_admin
def alist_get_roles_api():
    """获取 AList 角色列表（用于管理后台下拉选择）"""
    roles, err = alist_get_roles_raw()
    if err:
        return jsonify({"error": str(err)}), 500
    return jsonify({"roles": roles})


@app.route("/api/admin/alist/role-sync", methods=["POST"])
@require_admin
def alist_role_sync():
    """手动触发：同步本地角色用户的 base_path 到 AList（替代自动循环）"""
    token = CONFIG.get("alist_token", "")
    if not token:
        return jsonify({"error": "AList Token 未配置"}), 400
    try:
        # 拉取角色列表
        d, rerr = _alist_request("get", "/api/admin/role/list")
        if rerr or not d:
            return jsonify({"error": f"获取角色列表失败: {rerr}"}), 500
        rcontent = d.get("data", [])
        if isinstance(rcontent, dict):
            rcontent = rcontent.get("content", [])
        if not isinstance(rcontent, list):
            rcontent = []

        role_info = {}
        for role in rcontent:
            rid = role.get("id", 0)
            if not rid:
                continue
            scopes = role.get("permission_scopes", [])
            paths = [s.get("path", "") for s in scopes if isinstance(s, dict)]
            personal = [p for p in paths if "个人盘" in p]
            role_info[rid] = {
                "base_path": _common_parent_path(paths),
                "personal_paths": personal,
                "all_paths": paths,
            }

        # 拉取 AList 用户
        alist_users, err = alist_get_users(token)
        if err or not alist_users:
            return jsonify({"error": f"获取用户列表失败: {err}"}), 500
        alist_map = {}
        for au in alist_users:
            aid = au.get("id", 0)
            if aid:
                alist_map[aid] = au

        fixed = 0
        for lu in list_users():
            role_id = int(lu.get("alist_role_id", 0) or 0)
            alist_id = int(lu.get("alist_id", 0) or 0)
            if role_id <= 0 or alist_id <= 0:
                continue
            info = role_info.get(role_id)
            if not info:
                continue
            expected_bp = info["base_path"]
            au = alist_map.get(alist_id)
            if not au:
                continue
            cur_bp = au.get("base_path", "")
            if cur_bp != expected_bp:
                ok, _err = alist_update_user(
                    alist_id=alist_id, username=lu["username"],
                    base_path=expected_bp, role_id=role_id, token=token)
                if ok:
                    fixed += 1
                    update_user(lu["username"], alist_base_path=expected_bp)
                    with _remount_users_lock:
                        _remount_users.add(lu["username"])
        return jsonify({"success": True, "fixed": fixed})
    except Exception as e:
        return jsonify({"error": "内部错误"}), 500


@app.route("/api/admin/alist/config", methods=["GET"])
@require_admin
def alist_get_config():
    expire = CONFIG.get("alist_token_expire", 0)
    token = CONFIG.get("alist_token", "")
    token_valid = bool(token and expire and expire - time.time() > 0)
    return jsonify({
        "alist_url": CONFIG.get("alist_url", ""),
        "alist_token": "***" if token else "",
        "alist_token_set": bool(token),
        "alist_token_valid": token_valid,
        "alist_token_expire": expire,
        "alist_admin_user": CONFIG.get("alist_admin_user", ""),
        "alist_admin_pass": "***" if CONFIG.get("alist_admin_pass") else "",
        "alist_admin_set": bool(CONFIG.get("alist_admin_user") and CONFIG.get("alist_admin_pass")),
        "alist_sync_on_login": CONFIG.get("alist_sync_on_login", True),
    })


# ---------- Web Management ----------

ADMIN_HTML = r"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AlistDisk远程磁盘 认证服务管理</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--pri:#2563EB;--pri-h:#1D4ED8;--pri-bg:#EFF6FF;--ok:#16A34A;--ok-bg:#F0FDF4;
      --warn:#D97706;--warn-bg:#FFFBEB;--err:#DC2626;--err-bg:#FEF2F2;
      --txt:#1E293B;--sub:#64748B;--line:#E2E8F0;--bg:#F1F5F9;--card:#FFFFFF;--radius:14px}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif;
     background:var(--bg);color:var(--txt);min-height:100vh;font-size:14px;line-height:1.6}
.wrap{width:min(1440px,98%);margin:0 auto;padding:0 20px 40px}
h1{font-size:22px;font-weight:700;letter-spacing:.2px}
.sub{color:var(--sub);font-size:13px;margin:2px 0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);
      padding:22px 24px;margin-bottom:18px;box-shadow:0 1px 3px rgba(15,23,42,.05)}
.card h2{font-size:16px;margin-bottom:14px;color:var(--txt);display:flex;align-items:center;gap:10px;font-weight:700}
.card h2::before{content:"";width:4px;height:16px;border-radius:2px;background:var(--pri);flex-shrink:0}
.desc{color:var(--sub);font-size:13px;margin:-6px 0 14px;line-height:1.65}
.row{display:flex;gap:12px;margin-bottom:12px;align-items:center;flex-wrap:wrap}
.row label{min-width:76px;font-size:13px;color:var(--sub);font-weight:600}
.row input,.row select{flex:1;min-width:110px;padding:8px 12px;border:1px solid var(--line);
     border-radius:8px;font-size:14px;outline:none;transition:border-color .2s,box-shadow .2s;background:#fff;color:var(--txt)}
.row input:focus,.row select:focus{border-color:var(--pri);box-shadow:0 0 0 3px rgba(37,99,235,.12)}
button{padding:8px 18px;border:none;border-radius:8px;font-size:14px;cursor:pointer;transition:all .18s;font-weight:600}
button:focus-visible{outline:2px solid var(--pri);outline-offset:2px}
.btn-primary{background:var(--pri);color:#fff}.btn-primary:hover{background:var(--pri-h);box-shadow:0 2px 8px rgba(37,99,235,.35)}
.btn-success{background:var(--ok);color:#fff}.btn-success:hover{background:#15803D;box-shadow:0 2px 8px rgba(22,163,74,.3)}
.btn-warning{background:var(--warn);color:#fff}.btn-warning:hover{background:#B45309}
.btn-danger{background:var(--err);color:#fff}.btn-danger:hover{background:#B91C1C;box-shadow:0 2px 8px rgba(220,38,38,.3)}
.btn-outline{background:#fff;color:var(--pri);border:1px solid var(--pri)}.btn-outline:hover{background:var(--pri-bg)}
.btn-logout{background:#fff;color:var(--err);border:1px solid var(--err)}.btn-logout:hover{background:var(--err-bg)}
.btn-sm{padding:6px 14px;font-size:13px}
.table-scroll{overflow-x:auto;border:1px solid var(--line);border-radius:10px}
.table-scroll table{min-width:960px}
#tab-users .table-scroll table{min-width:1200px}
th:nth-child(5),td:nth-child(5){white-space:nowrap}
#tab-users th:nth-child(8),#tab-users td:nth-child(8){white-space:nowrap}
#tab-users th,#tab-users td{padding:8px 8px}
#tab-users .btn{padding:4px 8px;font-size:12px;margin:2px 2px 2px 0}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th,td{padding:10px 14px;text-align:left;border-bottom:1px solid #F1F5F9}
th{background:#F8FAFC;color:var(--sub);font-weight:600;font-size:12.5px;letter-spacing:.4px}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover{background:#F8FAFC}
.badge{display:inline-block;padding:3px 12px;border-radius:999px;font-size:12px;font-weight:600}
.badge-on{background:var(--ok-bg);color:var(--ok)}
.badge-off{background:var(--err-bg);color:var(--err)}
.badge-alist{background:var(--pri-bg);color:var(--pri)}
.badge-online{background:var(--ok-bg);color:var(--ok)}
.badge-offline{background:#F1F5F9;color:#94A3B8}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:middle}
.dot-on{background:var(--ok);box-shadow:0 0 4px rgba(22,163,74,.4)}.dot-off{background:#CBD5E1}
.update-banner{background:var(--warn-bg);color:#B45309;padding:10px 16px;border-radius:10px;margin-bottom:14px;
               display:none;font-size:13px;align-items:center;gap:10px;border:1px solid #FDE68A}
.update-banner button{background:var(--warn);color:#fff;padding:6px 16px;font-size:13px}
.msg{padding:10px 16px;border-radius:8px;margin-bottom:12px;font-size:14px;display:none;font-weight:600}
.msg-ok{background:var(--ok-bg);color:var(--ok)}
.msg-err{background:var(--err-bg);color:var(--err)}
.tabs{display:flex;gap:4px;margin:0 0 18px;background:#fff;border:1px solid var(--line);border-radius:12px;
      padding:6px;position:sticky;top:60px;z-index:40;box-shadow:0 1px 3px rgba(15,23,42,.05);overflow-x:auto}
.tab{padding:8px 22px;border-radius:8px;background:transparent;cursor:pointer;
     font-size:14px;color:var(--sub);transition:all .18s;font-weight:600;white-space:nowrap}
.tab:hover{background:var(--pri-bg);color:var(--pri)}
.tab.active{background:var(--pri);color:#fff;font-weight:600;box-shadow:0 2px 6px rgba(37,99,235,.3)}
.tab-content{display:none}.tab-content.active{display:block}
.sync-log{background:#F8FAFC;border:1px solid var(--line);border-radius:8px;padding:12px 16px;font-size:13px;
          font-family:Consolas,monospace;max-height:280px;overflow-y:auto;margin-top:12px;
          white-space:pre-wrap;color:#475569;display:none}
.stat{display:inline-block;padding:4px 16px;border-radius:999px;font-size:13px;font-weight:600;margin-right:8px}
.stat-ok{background:var(--ok-bg);color:var(--ok)}
.stat-info{background:var(--pri-bg);color:var(--pri)}
.sync-arrow{display:inline-block;margin:0 6px;font-size:16px;color:var(--pri)}
.login-overlay{position:fixed;top:0;left:0;width:100%;height:100%;
               background:linear-gradient(135deg,#1E3A8A 0%,#2563EB 55%,#38BDF8 100%);
               display:flex;align-items:center;justify-content:center;z-index:999}
.login-box{background:#fff;border-radius:18px;padding:38px 40px;width:400px;box-shadow:0 24px 60px rgba(15,23,42,.35)}
.login-box h2{font-size:20px;color:var(--txt);margin-bottom:18px;text-align:center;font-weight:700}
.login-box input{width:100%;padding:11px 14px;border:1px solid var(--line);border-radius:10px;
                 font-size:14px;outline:none;margin-bottom:12px;transition:border-color .2s,box-shadow .2s}
.login-box input:focus{border-color:var(--pri);box-shadow:0 0 0 3px rgba(37,99,235,.12)}
.login-box button{width:100%;padding:11px;border:none;border-radius:10px;background:var(--pri);
                  color:#fff;font-size:15px;cursor:pointer;font-weight:700}
.login-box button:hover{background:var(--pri-h)}
.login-box .err{color:var(--err);font-size:13px;margin-bottom:10px;display:none}
.hw-section{margin-bottom:14px;border:1px solid var(--line);border-radius:10px;padding:12px 16px}
.hw-title{font-size:14px;font-weight:700;color:var(--pri);margin-bottom:8px;padding-bottom:6px;border-bottom:1px solid #F1F5F9}
.hw-row{display:flex;padding:3px 0;font-size:13px}
.hw-label{min-width:100px;color:var(--sub);flex-shrink:0}
.header-bar{display:flex;justify-content:space-between;align-items:center;gap:12px;position:sticky;top:0;z-index:50;
            background:rgba(241,245,249,.92);backdrop-filter:blur(8px);padding:14px 0 10px}
.brand{display:flex;align-items:center;gap:10px}
.ver{font-size:12px;color:var(--pri);background:var(--pri-bg);border:1px solid #BFDBFE;padding:2px 10px;border-radius:999px;font-weight:600}
.header-actions{display:flex;gap:8px}
.header-actions button{margin-left:0}
.action-btn{padding:5px 12px !important;font-size:12.5px !important;border-radius:6px !important;white-space:nowrap;display:inline-block;margin:2px 3px}
.search-box{display:flex;align-items:center;gap:8px;margin-bottom:14px}
.search-box input{flex:1;max-width:320px;padding:8px 12px;border:1px solid var(--line);border-radius:8px;font-size:13px;outline:none;transition:border-color .2s,box-shadow .2s}
.search-box input:focus{border-color:var(--pri);box-shadow:0 0 0 3px rgba(37,99,235,.12)}
.pagination{display:flex;align-items:center;justify-content:center;gap:12px;margin-top:14px;padding:8px 0}
.pagination button{padding:6px 16px;font-size:13px;border-radius:6px;cursor:pointer;border:1px solid var(--line);background:#fff;color:var(--txt)}
.pagination button:disabled{opacity:0.4;cursor:not-allowed}
.pagination span{font-size:13px;color:var(--sub)}
/* ===== 控制台风格统一覆盖层（参考火山引擎控制台布局） ===== */
html,body{overflow-x:hidden}
body{background:#F2F3F5;color:#1D2129}
.wrap{max-width:none;width:100%;margin:0;padding:0}
.header-bar,.tabs,.sub{display:none}
.topbar{position:fixed;top:0;left:0;right:0;height:56px;background:#fff;border-bottom:1px solid #E5E6EB;display:flex;align-items:center;justify-content:space-between;padding:0 20px;z-index:60}
.topbar .brand h1{font-size:16px;font-weight:700;margin:0;color:#1D2129}
.topbar .brand{display:flex;align-items:center;gap:10px}
.topbar .logo{width:26px;height:26px;border-radius:6px;background:linear-gradient(135deg,#2563EB,#60A5FA);display:flex;align-items:center;justify-content:center;color:#fff;font-size:14px;font-weight:800}
.ver{font-size:12px;color:#2563EB;background:#EFF4FF;border:1px solid #BFDBFE;padding:1px 9px;border-radius:999px;font-weight:600}
.header-actions{display:flex;gap:8px}
.side{position:fixed;top:56px;left:0;bottom:0;width:216px;background:#fff;border-right:1px solid #E5E6EB;padding:10px 8px;overflow-y:auto;z-index:50}
.side-group{font-size:12px;color:#86909C;margin:14px 12px 6px}
.nav-item{display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:6px;color:#4E5969;font-size:14px;cursor:pointer;margin-bottom:2px;user-select:none}
.nav-item:hover{background:#F7F8FA}
.nav-item.active{background:#F2F3F5;color:#1D2129;font-weight:600}
.nav-item .ico{width:16px;height:16px;flex:none;stroke:#86909C;fill:none;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.nav-item.active .ico{stroke:#2563EB}
.main{margin-left:216px;padding:72px 24px 28px}
.card{background:#fff;border:1px solid #E5E6EB;border-radius:8px;padding:18px 20px;margin-bottom:16px;box-shadow:none}
.card h2{font-size:15px;font-weight:600;margin:0 0 4px;color:#1D2129}
.card h2::before{display:none}
.desc{font-size:12.5px;color:#86909C;margin:0 0 14px;line-height:1.7}
.table-scroll{overflow:visible;border:1px solid #E5E6EB;border-radius:6px}
.table-scroll table,#tab-users .table-scroll table{min-width:0;width:100%}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#F7F8FA;color:#4E5969;font-weight:600;font-size:12.5px;padding:9px 10px;text-align:left;border-bottom:1px solid #E5E6EB;white-space:nowrap;letter-spacing:0}
td{padding:9px 10px;border-bottom:1px solid #F2F3F5;vertical-align:middle;word-break:break-all}
th:nth-child(5),td:nth-child(5){white-space:normal}
#tab-users th,#tab-users td{padding:8px 8px}
#tab-users td:nth-child(9){white-space:normal}
.btn{padding:5px 10px;font-size:12.5px;border-radius:5px;margin:2px 3px 2px 0}
#tab-users .btn{padding:4px 8px;font-size:12px;margin:2px 2px 2px 0}
.btn-primary{background:#2563EB}
.row label{min-width:70px;font-size:13px;color:#4E5969}
.row input,.row select{border:1px solid #E5E6EB;border-radius:6px;padding:7px 10px;font-size:13px}
.search-box input{border:1px solid #E5E6EB;border-radius:6px}
.pagination button{border-radius:5px;border:1px solid #E5E6EB}
.modal-ov{position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(29,33,41,.45);z-index:1000;display:flex;justify-content:center;align-items:center}
.modal-box{background:#fff;border-radius:10px;padding:22px 26px;position:relative;box-shadow:0 8px 30px rgba(0,0,0,.12);max-height:85vh;overflow-y:auto;width:90%;box-sizing:border-box}
.modal-x{position:absolute;top:12px;right:14px;width:32px;height:32px;border:none;background:#F2F3F5;border-radius:6px;font-size:18px;color:#4E5969;cursor:pointer;display:flex;align-items:center;justify-content:center;transition:background .15s}
.modal-x:hover{background:#E5E6EB;color:#1D2129}
.modal-box h3{font-size:16px;font-weight:600;margin:0 0 16px;color:#1D2129}
#filelog-content table,#recycle-delete-log-box table,#hw-content table,#cmd-content table{width:100%;border-collapse:collapse;font-size:13px}
#filelog-content th,#recycle-delete-log-box th,#hw-content th,#cmd-content th{background:#F7F8FA !important;color:#4E5969 !important;font-weight:600;font-size:12.5px;padding:8px 10px !important;text-align:left;border-bottom:1px solid #E5E6EB;white-space:nowrap}
#filelog-content td,#recycle-delete-log-box td,#hw-content td,#cmd-content td{padding:8px 10px !important;border-bottom:1px solid #F2F3F5;word-break:break-all;max-width:none !important}
#filelog-content thead tr,#recycle-delete-log-box thead tr{background:#F7F8FA !important}
#cp-modal input{border:1px solid #E5E6EB !important;border-radius:6px !important;padding:8px 12px !important;font-size:13px !important}
#cp-modal label{font-size:13px !important;color:#4E5969 !important}
#cp-modal button[onclick="doChangePassword()"]{background:#2563EB !important;border-radius:6px !important;font-size:14px !important;padding:10px !important}
#hw-copy-btn{top:14px !important;right:56px !important;background:#EFF4FF !important;color:#2563EB !important;border:1px solid #BFDBFE !important;border-radius:5px !important;font-size:12px !important;padding:5px 12px !important}
.login-overlay{background:#F2F3F5}
.login-box{border-radius:10px;border:1px solid #E5E6EB;box-shadow:0 8px 30px rgba(0,0,0,.08)}
#tab-users td:last-child{white-space:normal !important;line-height:1.9 !important}
#recycle-delete-log-box{max-width:1240px !important;width:94% !important}
#recycle-delete-log-box table{font-size:12.5px !important}
#recycle-delete-log-box th,#recycle-delete-log-box td{padding:6px 6px !important}
#recycle-delete-log-box td,#recycle-delete-log-box td span{white-space:nowrap}
#tab-users td:first-child{white-space:nowrap !important;min-width:64px}
#tab-users .action-btn{padding:4px 9px !important;font-size:12px !important;margin:2px 2px !important}
.main{overflow-x:hidden}
@media (max-width:900px){.side{position:static;width:auto;display:flex;flex-wrap:wrap;gap:4px;border-right:none;border-bottom:1px solid #E5E6EB;padding:8px}.side-group{display:none}.main{margin-left:0;padding:16px}.topbar{position:static;flex-wrap:wrap;height:auto;padding:10px 16px}}
</style>
</head>
<body>

<!-- 管理员登录弹层 -->
<div id="login-overlay" class="login-overlay">
<div class="login-box">
  <!-- 登录表单 -->
  <div id="login-form">
    <h2>AlistDisk远程磁盘 管理后台</h2>
    <p style="font-size:14px;color:#888;margin-bottom:16px;text-align:center">请输入管理员密码</p>
    <div id="login-err" class="err"></div>
    <input id="login-pwd" type="password" placeholder="管理员密码" autofocus>
    <button onclick="doAdminLogin()">登 录</button>
    <p style="text-align:center;margin-top:12px"><a href="javascript:void(0)" onclick="toggleLoginMode(true)" style="font-size:14px;color:#1a73e8;text-decoration:none">修改密码</a></p>
  </div>
  <!-- 修改密码表单 -->
  <div id="chpwd-form" style="display:none">
    <h2>修改管理员密码</h2>
    <div id="chpwd-err" class="err"></div>
    <input id="chpwd-old" type="password" placeholder="当前密码" style="margin-bottom:8px">
    <input id="chpwd-new" type="password" placeholder="新密码（至少6位）" style="margin-bottom:8px">
    <input id="chpwd-confirm" type="password" placeholder="确认新密码" style="margin-bottom:12px"
      onkeydown="if(event.key==='Enter')doLoginChangePassword()">
    <button onclick="doLoginChangePassword()">确认修改</button>
    <p style="text-align:center;margin-top:12px"><a href="javascript:void(0)" onclick="toggleLoginMode(false)" style="font-size:14px;color:#1a73e8;text-decoration:none">返回登录</a></p>
  </div>
</div>
</div>

<div class="wrap" id="main-wrap" style="display:none">
<div class="topbar">
  <div class="brand">
    <span class="logo">A</span>
    <h1>AlistDisk远程磁盘 认证服务</h1><span class="ver">v1.17.0</span>
  </div>
  <div class="header-actions">
    <button class="btn-outline btn-sm" onclick="showChangePassword()">修改密码</button>
    <button class="btn-logout btn-sm" onclick="doLogout()">退出登录</button>
  </div>
</div>
<div class="side">
  <div class="side-group">账号与同步</div>
  <div class="nav-item active" onclick="switchTab('users',this)"><svg class="ico" viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>用户管理</div>
  <div class="nav-item" onclick="switchTab('alist',this)"><svg class="ico" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-9-9"/><path d="M21 3v6h-6"/></svg>AList 同步</div>
  <div class="side-group">审计与运营</div>
  <div class="nav-item" onclick="switchTab('audit',this)"><svg class="ico" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M16 13H8"/><path d="M16 17H8"/></svg>登录日志</div>
  <div class="nav-item" onclick="switchTab('notify',this)"><svg class="ico" viewBox="0 0 24 24"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>通知推送</div>
  <div class="side-group">运维</div>
  <div class="nav-item" onclick="switchTab('tools',this)"><svg class="ico" viewBox="0 0 24 24"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>工具</div>
</div>
<div class="main">
<div id="msg" class="msg"></div>

<!-- ============ 用户管理 ============ -->
<div id="tab-users" class="tab-content active">
<div class="card">
<h2>添加用户 <span class="sync-arrow">&#8644;</span> <span style="font-size:16px;color:#27ae60;font-weight:normal">自动同步到 AList</span></h2>
<p class="desc">创建本地账号并自动在 AList 建立同名用户与目录权限；盘符与卷标决定客户端挂载位置与显示名称。</p>
<div class="row">
  <label>用户名</label><input id="nu" placeholder="用户名">
  <label>密码</label><input id="np" type="password" placeholder="密码">
</div>
<div class="row">
  <label>AList路径</label><input id="npath" value="/公司文件" placeholder="/公司文件">
  <label>角色</label><select id="nrole" style="max-width:200px"><option value="0">无角色</option></select>
  <label>盘符</label><input id="ndrv" value="Z:" style="max-width:50px">
  <button class="btn-primary" onclick="addUser()">添加</button>
</div>
</div>

<div class="card">
<h2>用户列表 <span id="user-count" style="font-size:13px;color:#64748B;font-weight:normal"></span>
  <span style="margin-left:auto">
    <button class="btn-sm btn-success" onclick="quickSync()" id="quick-sync-btn">从 AList 一键同步</button>
  </span>
</h2>
<p class="desc">查看与编辑全部账号：修改 AList 路径、盘符与卷标，启用/禁用（可留备注备查）；“文件日志”按用户查操作记录，“从 AList 一键同步”导入 AList 侧用户。</p>
<div id="quick-sync-msg" style="display:none;padding:12px 16px;border-radius:8px;margin-bottom:14px;font-size:16px"></div>
<div class="search-box">
  <label style="min-width:auto;font-size:15px;color:#555;font-weight:500">搜索用户</label>
  <input id="user-search" type="text" placeholder="输入用户名搜索..." oninput="filterUsers()">
</div>
<div class="table-scroll">
<table>
<thead><tr><th>用户名</th><th style="white-space:nowrap">AList ID</th><th>AList 路径</th><th>角色</th><th style="white-space:nowrap">盘符</th><th style="white-space:nowrap">磁盘状态</th><th style="white-space:nowrap">账号状态</th><th>最后登录</th><th>操作</th></tr></thead>
<tbody id="tb"></tbody>
</table>
</div>
<div id="user-pages" style="text-align:center;margin-top:8px"></div>
</div>
</div>

<!-- ============ AList 同步 ============ -->
<div id="tab-alist" class="tab-content">
<div class="card">
<h2>AList 连接配置</h2>
<p class="desc">配置 AList 地址与管理员账号；服务端自动获取并刷新 Token，作为双向同步与回收站操作的凭据基础。</p>
<div class="row">
  <label>AList 地址</label><input id="alist-url" placeholder="http://YOUR_SERVER_IP:5244">
</div>
<div class="row">
  <label>管理员账号</label><input id="alist-admin-user" placeholder="AList 管理员用户名 (用于自动刷新 Token)">
</div>
<div class="row">
  <label>管理员密码</label><input id="alist-admin-pass" type="password" placeholder="AList 管理员密码">
</div>
<div class="row">
  <label>管理员Token</label><input id="alist-token" type="password" placeholder="自动获取，无需手动填写" readonly style="background:#f5f5f5">
  <span id="alist-token-status" style="font-size:13px;color:#64748B;margin-left:10px;white-space:nowrap"></span>
</div>
<div class="row" style="gap:8px">
  <button class="btn-outline" onclick="testAList()">测试连接</button>
  <button class="btn-success" onclick="syncFromAList()">AList → AuthServer</button>
  <button class="btn-outline" onclick="syncRoleBasePaths()" style="color:#e67e22;border-color:#e67e22">同步角色</button>
  <button class="btn-primary" onclick="saveAListConfig()">保存配置</button>
</div>
<div class="row" style="margin-top:6px">
  <label style="min-width:auto;font-size:13px;color:#64748B">
    <input type="checkbox" id="alist-sync-login" checked style="width:auto;margin-right:6px">
    登录时代理验证 AList 凭据（本地未匹配时自动尝试 AList 认证）
  </label>
</div>
</div>

<div class="card">
<h2>同步结果</h2>
<p class="desc">最近一次同步的逐条结果：成功、跳过与失败原因，便于核对两侧账号差异。</p>
<div id="sync-stats" style="margin-bottom:8px"></div>
<div id="sync-log" class="sync-log"></div>
<p id="sync-placeholder" style="color:#999;font-size:17px;line-height:1.8">
  点击上方「AList → AuthServer」从 AList 拉取全部用户<br>
  添加/修改/删除用户时会自动双向同步到 AList
</p>
</div>

<div class="card">
<h2>AList 用户预览</h2>
<p class="desc">导入前预览 AList 侧现有用户与权限，避免重复创建或权限错配。</p>
<div id="alist-preview-info" style="font-size:13px;color:#888;margin-bottom:6px"></div>
<table>
<thead><tr><th>ID</th><th>用户名</th><th>路径</th><th>角色</th><th>状态</th></tr></thead>
<tbody id="alist-preview"><tr><td colspan="5" style="color:#999;font-size:17px;padding:20px">点击「测试连接」查看</td></tr></tbody>
</table>
<div id="alist-preview-pages" style="text-align:center;margin-top:8px"></div>
</div>
</div>

<!-- ============ 登录日志 ============ -->
<div id="tab-audit" class="tab-content">
<div class="card">
<h2>登录日志</h2>
<p class="desc">记录客户端登录事件（用户、时间、来源），支持按用户查询与清空，用于审计账号使用情况。</p>
<div class="row" style="gap:8px;align-items:center">
  <label style="min-width:auto">用户</label><input id="audit-user" placeholder="留空查全部" style="max-width:150px">
  <button class="btn-primary" onclick="loadAuditLogs()">查询</button>
  <button class="btn-outline" style="color:#e74c3c;border-color:#e74c3c" onclick="clearAuditLogs()">清空日志</button>
</div>
<div class="table-scroll">
<table>
<thead><tr><th>时间</th><th>用户</th><th>操作</th><th>详情</th><th>IP</th></tr></thead>
<tbody id="audit-tb"><tr><td colspan="5" style="color:#999;padding:20px">点击查询查看登录日志</td></tr></tbody>
</table>
</div>
<div style="margin-top:10px;display:flex;gap:8px;align-items:center">
  <span id="audit-page-info" style="font-size:14px;color:#999"></span>
  <button class="btn-outline" onclick="auditPage(-1)" id="audit-prev">上一页</button>
  <button class="btn-outline" onclick="auditPage(1)" id="audit-next">下一页</button>
</div>
</div>
</div>

<!-- ============ 通知推送 ============ -->
<div id="tab-notify" class="tab-content">
<div class="card">
<h2>推送通知</h2>
<p class="desc">向指定用户或全体在线客户端推送公告，自定义标题、内容与显示时长，客户端以托盘弹窗展示。</p>
<div class="row">
  <label>目标用户</label><input id="notify-user" placeholder="留空则全员推送">
  <label>标题</label><input id="notify-title" placeholder="通知标题">
  <label>显示时长</label><input id="notify-duration" type="number" min="1" max="3600" value="5" placeholder="秒" style="max-width:80px"> 秒
</div>
<div class="row">
  <label style="min-width:auto">内容</label>
  <textarea id="notify-content" placeholder="通知内容" style="flex:1;min-height:60px;padding:10px 14px;border:1px solid #ddd;border-radius:8px;font-size:15px;resize:vertical"></textarea>
</div>
<div class="row" style="gap:8px">
  <button class="btn-primary" onclick="sendNotification()">发送通知</button>
</div>
</div>
<div class="card">
<h2>通知历史</h2>
<p class="desc">回溯已推送通知的内容、目标用户与发送时间。</p>
<div class="row" style="gap:8px;align-items:center">
  <label style="min-width:auto">标题</label><input id="notify-search" placeholder="搜索标题" style="max-width:200px">
  <button class="btn-primary" onclick="searchNotifyHistory()">查询</button>
  <button class="btn-outline" style="color:#e74c3c;border-color:#e74c3c" onclick="clearNotifyHistory()">清空推送</button>
</div>
<div class="table-scroll">
<table>
<thead><tr><th>ID</th><th>用户</th><th>标题</th><th>内容</th><th>已读</th><th>时间</th></tr></thead>
<tbody id="notify-tb"><tr><td colspan="6" style="color:#999;padding:20px">加载中...</td></tr></tbody>
</table>
</div>
<div id="notify-pages" style="text-align:center;margin-top:8px"></div>
</div>
</div>

<!-- ============ 工具 ============ -->
<div id="tab-tools" class="tab-content">
<div class="card">
<h2>批量导入用户</h2>
<p style="color:#666;font-size:15px;margin-bottom:12px">每行一个用户，格式：用户名,密码,AList路径,盘符（逗号分隔）</p>
<textarea id="batch-users" placeholder="zhangsan,pass123,/公司文件/张三,Z:&#10;lisi,pass456,/公司文件/李四,Y:" style="width:100%;min-height:120px;padding:10px 14px;border:1px solid #ddd;border-radius:8px;font-size:14px;resize:vertical;box-sizing:border-box"></textarea>
<div style="margin-top:10px;display:flex;gap:8px">
  <button class="btn-primary" onclick="batchImport()">批量导入</button>
  <span id="batch-result" style="font-size:15px;color:#666;align-self:center"></span>
</div>
</div>
<div style="display:flex;gap:20px;align-items:flex-start;flex-wrap:wrap">
<div class="card" style="flex:1 1 100%;margin-bottom:0">
<div style="display:flex;align-items:flex-start;gap:20px;flex-wrap:wrap;border-bottom:1px solid #eee;padding-bottom:14px;margin-bottom:16px">
  <!-- 用户配额管理 -->
  <div style="flex:0 1 auto;min-width:320px">
    <h2 style="margin:0 0 10px 0;font-size:18px">用户配额管理</h2>
    <p class="desc">按用户设置网盘容量上限（MB，0=不限）并查询当前已用容量。</p>
    <div class="row" style="flex-wrap:nowrap;gap:10px 12px;align-items:center">
      <label style="min-width:auto">用户名</label><input id="quota-user" placeholder="用户名" style="max-width:120px">
      <label style="min-width:auto">配额(MB)</label><input id="quota-mb" type="number" placeholder="0=不限" style="max-width:100px">
      <button class="btn-primary" onclick="setUserQuota()">设置</button>
      <button class="btn-outline" onclick="getUserQuota()">查询</button>
    </div>
    <div id="quota-info" style="margin-top:8px;font-size:15px;color:#666"></div>
  </div>
  <!-- 回收站管理 -->
  <div style="flex:1 1 0;min-width:0">
    <h2 style="margin:0 0 10px 0;font-size:18px">回收站管理</h2>
    <p class="desc">按用户（留空=全部）浏览已删除项，可还原或彻底删除；每次还原/彻底删除均写入删除台账，点“删除日志”可查；支持定时自动清理与一键清空。</p>
    <div class="row" style="flex-wrap:wrap;gap:8px 12px;align-items:center">
      <label style="min-width:auto">用户名</label><input id="recycle-user" placeholder="留空=全部" style="flex:1;max-width:180px;min-width:90px">
      <label style="min-width:auto">自动清理(天)</label><input id="recycle-auto-days" type="number" placeholder="0=不清理" style="max-width:80px">
      <button class="btn-outline" onclick="setRecycleAutoCleanup()">设置</button>
      <button class="btn-primary" onclick="loadRecycleBin()">查看</button>
      <button class="btn-outline" onclick="clearRecycleBin()" style="color:#e74c3c;border-color:#e74c3c">清空</button>
      <button class="btn-outline" onclick="showRecycleDeleteLogs()">删除日志</button>
    </div>
  </div>
</div>

<div id="recycle-progress" style="display:none;margin:4px 0 12px;padding:12px 14px;background:#fafafa;border-radius:8px;border:1px solid #eee">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
    <span id="recycle-progress-file" style="font-size:14px;color:#333;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:78%">准备删除...</span>
    <span id="recycle-progress-text" style="font-size:13px;color:#666;font-weight:600">0%</span>
  </div>
  <div style="width:100%;height:10px;background:#ececec;border-radius:5px;overflow:hidden">
    <div id="recycle-progress-bar" style="width:0%;height:100%;background:#e74c3c;transition:width .2s"></div>
  </div>
  <div id="recycle-progress-count" style="font-size:12px;color:#999;margin-top:6px">0 / 0</div>
</div>

<div class="table-scroll">
<table>
<thead><tr><th>原路径</th><th>文件名</th><th style="color:#e74c3c">归属用户</th><th style="color:#e74c3c">备注说明</th><th>大小</th><th>删除时间</th><th>操作</th></tr></thead>
<tbody id="recycle-tb"><tr><td colspan="7" style="color:#999;padding:20px">输入用户名或留空查看全部</td></tr></tbody>
</table>
</div>
<div id="recycle-msg" class="msg" style="margin-top:12px"></div>
</div>
</div>
</div>
</div>

<!-- 硬件信息弹窗 -->
<div id="hw-modal" onclick="if(event.target===this)closeHardware()" class="modal-ov" style="display:none">
<div class="modal-box" style="max-width:640px;width:90%;max-height:85vh;overflow-y:auto;position:relative;box-shadow:0 12px 40px rgba(0,0,0,.2)">
<button onclick="closeHardware()" class="modal-x">&times;</button>
<button id="hw-copy-btn" onclick="copyHardwareInfo()" style="position:absolute;top:20px;right:64px;background:#e8f0fe;color:#1a73e8;border:1px solid #1a73e8;border-radius:6px;padding:5px 14px;font-size:13px;cursor:pointer;display:none">复制到剪贴板</button>
<div id="hw-content"></div>
</div>
</div>

<!-- 执行日志弹窗 -->
<div id="cmd-modal" onclick="if(event.target===this)closeCommands()" class="modal-ov" style="display:none">
<div class="modal-box" style="max-width:800px;width:90%;max-height:85vh;overflow-y:auto;position:relative;box-shadow:0 12px 40px rgba(0,0,0,.2)">
<button onclick="closeCommands()" class="modal-x">&times;</button>
<div id="cmd-content"></div>
</div>
</div>

<!-- 文件日志弹窗 -->
<div id="filelog-modal" onclick="if(event.target===this)closeFileLogs()" class="modal-ov" style="display:none">
<div class="modal-box" style="max-width:900px;width:90%;max-height:85vh;overflow-y:auto;position:relative;box-shadow:0 12px 40px rgba(0,0,0,.2)">
<button onclick="closeFileLogs()" class="modal-x">&times;</button>
<div id="filelog-content"></div>
</div>
</div>

<!-- 修改密码弹窗 -->
<div id="cp-modal" onclick="if(event.target===this)closeChangePassword()" class="modal-ov" style="display:none">
<div class="modal-box" style="max-width:460px;width:90%;position:relative;box-shadow:0 12px 40px rgba(0,0,0,.2)">
<button onclick="closeChangePassword()" class="modal-x">&times;</button>
<h3 style="margin:0 0 20px 0;font-size:20px">修改管理员密码</h3>
<div id="cp-err" class="err" style="display:none"></div>
<label style="display:block;margin-bottom:6px;font-size:15px;color:#555">当前密码</label>
<input id="cp-old-pwd" type="password" placeholder="当前密码" style="width:100%;margin-bottom:14px;padding:10px 14px;border:1px solid #ddd;border-radius:8px;box-sizing:border-box;font-size:15px">
<label style="display:block;margin-bottom:6px;font-size:15px;color:#555">新密码</label>
<input id="cp-new-pwd" type="password" placeholder="新密码（至少6位）" style="width:100%;margin-bottom:14px;padding:10px 14px;border:1px solid #ddd;border-radius:8px;box-sizing:border-box;font-size:15px">
<label style="display:block;margin-bottom:6px;font-size:15px;color:#555">确认新密码</label>
<input id="cp-confirm-pwd" type="password" placeholder="再次输入新密码" style="width:100%;margin-bottom:18px;padding:10px 14px;border:1px solid #ddd;border-radius:8px;box-sizing:border-box;font-size:15px"
  onkeydown="if(event.key==='Enter')doChangePassword()">
<button onclick="doChangePassword()" style="width:100%;padding:12px;background:#1a73e8;color:#fff;border:none;border-radius:8px;cursor:pointer;font-size:16px;font-weight:600">确认修改</button>
</div>
</div>

<!-- 编辑用户弹窗 -->
<div id="edit-user-modal" onclick="if(event.target===this)closeEditUser()" class="modal-ov" style="display:none">
<div class="modal-box" style="max-width:500px;width:90%;position:relative;box-shadow:0 12px 40px rgba(0,0,0,.2)">
<button onclick="closeEditUser()" class="modal-x">&times;</button>
<h3 style="margin:0 0 20px 0;font-size:20px">编辑用户 - <span id="edit-user-title"></span></h3>
<div id="edit-user-err" class="err" style="display:none"></div>
<input type="hidden" id="edit-username">
<div class="row">
  <label>盘符</label><input id="edit-drive-letter" placeholder="Z:" style="max-width:80px">
  <label>标签</label><input id="edit-label" placeholder="远程磁盘">
</div>
<div style="margin:12px 0">
  <label style="display:block;margin-bottom:8px;font-size:15px;color:#555;font-weight:600">多盘符配置</label>
  <div id="edit-drives-list" style="display:flex;flex-direction:column;gap:8px"></div>
  <button type="button" onclick="addEditDriveRow()" style="margin-top:8px;padding:6px 14px;background:#f0f4ff;color:#1a73e8;border:1px dashed #1a73e8;border-radius:6px;cursor:pointer;font-size:14px">+ 添加盘符</button>
</div>
<div class="row">
  <label>角色</label><select id="edit-role" style="max-width:200px"><option value="0">无角色</option></select>
</div>
<div class="row">
  <label>账号状态</label>
  <select id="edit-active" style="max-width:120px">
    <option value="1">启用</option>
    <option value="0">禁用</option>
  </select>
  <label>备注</label><input id="edit-status-remark" placeholder="启用/禁用原因说明，保存后下次可见" style="flex:1;min-width:160px">
</div>
<div id="edit-remark-meta" style="margin:-4px 0 8px 0;font-size:12px;color:#999"></div>
<div style="margin-top:18px;text-align:right">
  <button class="btn-outline" onclick="closeEditUser()" style="margin-right:8px">取消</button>
  <button class="btn-primary" onclick="saveEditUser()">保存</button>
</div>
</div>
</div>

<!-- 启用/禁用备注弹窗 -->
<div id="toggle-remark-modal" onclick="if(event.target===this)closeToggleRemark()" style="display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,.45);z-index:1001;justify-content:center;align-items:center">
<div style="background:#fff;border-radius:14px;padding:28px;max-width:460px;width:90%;position:relative;box-shadow:0 12px 40px rgba(0,0,0,.2)">
<h3 style="margin:0 0 14px 0;font-size:18px" id="toggle-remark-title"></h3>
<label style="display:block;margin-bottom:6px;font-size:14px;color:#555;font-weight:600">备注说明（可选，保存后下次打开可见）</label>
<textarea id="toggle-remark-input" rows="3" placeholder="例如：离职暂停 / 违规临时禁用 / 恢复使用" style="width:100%;box-sizing:border-box;padding:8px 10px;border:1px solid #ddd;border-radius:8px;font-size:14px;resize:vertical"></textarea>
<div style="margin-top:16px;text-align:right">
  <button class="btn-outline" onclick="closeToggleRemark()" style="margin-right:8px">取消</button>
  <button class="btn-primary" onclick="confirmToggleRemark()">确认</button>
</div>
</div>
</div>

<script>
const $ = id => document.getElementById(id);
const esc = s => String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');

let adminToken = localStorage.getItem('admin_token') || '';
let adminTokenExpires = 0;
let _tokenRefreshTimer = null;

if (localStorage.getItem('admin_token_expires')) {
  adminTokenExpires = parseInt(localStorage.getItem('admin_token_expires')) || 0;
}

(async function autoLogin() {
  if (!adminToken) return;
  if (adminTokenExpires && Date.now() / 1000 > adminTokenExpires) {
    localStorage.removeItem('admin_token');
    localStorage.removeItem('admin_token_expires');
    adminToken = '';
    adminTokenExpires = 0;
    return;
  }
  try {
    const r = await fetch('/api/admin/users', {headers:{'X-Admin-Auth': adminToken}});
    if (r.status === 200) {
      $('login-overlay').style.display = 'none';
      $('main-wrap').style.display = '';
      scheduleTokenRefresh();
      loadUsers();
      loadAListConfig();
      loadNotifyHistory();
    } else {
      localStorage.removeItem('admin_token');
      localStorage.removeItem('admin_token_expires');
      adminToken = '';
      adminTokenExpires = 0;
    }
  } catch(e) {}
})();

async function doAdminLogin() {
  const pwd = $('login-pwd').value;
  if (!pwd) return;
  try {
    const r = await fetch('/api/admin/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: pwd})
    });
    const d = await r.json();
    if (r.status === 200 && d.token) {
      adminToken = d.token;
      adminTokenExpires = d.expires_at || 0;
      localStorage.setItem('admin_token', adminToken);
      localStorage.setItem('admin_token_expires', String(adminTokenExpires));
      $('login-overlay').style.display = 'none';
      $('main-wrap').style.display = '';
      scheduleTokenRefresh();
      loadUsers();
      loadAListConfig();
      loadNotifyHistory();
    } else {
      const err = $('login-err');
      err.textContent = d.error || '密码错误';
      err.style.display = 'block';
      $('login-pwd').select();
    }
  } catch(e) {
    const err = $('login-err');
    err.textContent = '网络错误: ' + e.message;
    err.style.display = 'block';
  }
}
$('login-pwd').addEventListener('keydown', e => { if (e.key === 'Enter') doAdminLogin(); });

function scheduleTokenRefresh() {
  if (_tokenRefreshTimer) clearTimeout(_tokenRefreshTimer);
  if (!adminTokenExpires) return;
  const now = Date.now() / 1000;
  const refreshAt = adminTokenExpires - 300;
  const delay = Math.max((refreshAt - now) * 1000, 60000);
  _tokenRefreshTimer = setTimeout(async () => {
    try {
      const r = await fetch('/api/admin/refresh-token', {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-Admin-Auth': adminToken}
      });
      if (r.status === 200) {
        const d = await r.json();
        adminToken = d.token;
        adminTokenExpires = d.expires_at || 0;
        localStorage.setItem('admin_token', adminToken);
        localStorage.setItem('admin_token_expires', String(adminTokenExpires));
        scheduleTokenRefresh();
      } else {
        doLogout();
      }
    } catch(e) {
      scheduleTokenRefresh();
    }
  }, delay);
}

function toggleLoginMode(toChangePwd) {
  $('login-form').style.display = toChangePwd ? 'none' : '';
  $('chpwd-form').style.display = toChangePwd ? '' : 'none';
  $('login-err').style.display = 'none';
  $('chpwd-err').style.display = 'none';
}
async function doLoginChangePassword() {
  const oldPwd = $('chpwd-old').value;
  const newPwd = $('chpwd-new').value;
  const confirmPwd = $('chpwd-confirm').value;
  const errEl = $('chpwd-err');
  errEl.style.display = 'none';
  if (!oldPwd || !newPwd || !confirmPwd) { errEl.textContent = '请填写所有字段'; errEl.style.display = 'block'; return; }
  if (newPwd !== confirmPwd) { errEl.textContent = '两次输入的新密码不一致'; errEl.style.display = 'block'; return; }
  if (newPwd.length < 6) { errEl.textContent = '新密码至少6个字符'; errEl.style.display = 'block'; return; }
  try {
    const r = await fetch('/api/admin/change-password', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Admin-Auth': oldPwd},
      body: JSON.stringify({old_password: oldPwd, new_password: newPwd})
    });
    const d = await r.json();
    if (d.success) {
      try {
        const lr = await fetch('/api/admin/login', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({password: newPwd})
        });
        const ld = await lr.json();
        if (lr.status === 200 && ld.token) {
          adminToken = ld.token;
          adminTokenExpires = ld.expires_at || 0;
          localStorage.setItem('admin_token', adminToken);
          localStorage.setItem('admin_token_expires', String(adminTokenExpires));
          scheduleTokenRefresh();
        }
      } catch(e) {}
      $('login-overlay').style.display = 'none';
      $('main-wrap').style.display = '';
      loadUsers();
      loadAListConfig();
      showMsg('密码修改成功', true);
    } else {
      errEl.textContent = d.error || '修改失败，请检查当前密码是否正确';
      errEl.style.display = 'block';
    }
  } catch(e) {
    errEl.textContent = '网络错误: ' + e.message;
    errEl.style.display = 'block';
  }
}

async function doChangePassword() {
  const oldPwd = $('cp-old-pwd').value;
  const newPwd = $('cp-new-pwd').value;
  const confirmPwd = $('cp-confirm-pwd').value;
  const errEl = $('cp-err');
  errEl.style.display = 'none';
  if (!oldPwd || !newPwd || !confirmPwd) { errEl.textContent = '请填写所有字段'; errEl.style.display = 'block'; return; }
  if (newPwd !== confirmPwd) { errEl.textContent = '两次输入的新密码不一致'; errEl.style.display = 'block'; return; }
  if (newPwd.length < 6) { errEl.textContent = '新密码至少6个字符'; errEl.style.display = 'block'; return; }
  try {
    const r = await api('/api/admin/change-password', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({old_password: oldPwd, new_password: newPwd})
    });
    const d = await r.json();
    if (d.success) {
      try {
        const lr = await fetch('/api/admin/login', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({password: newPwd})
        });
        const ld = await lr.json();
        if (lr.status === 200 && ld.token) {
          adminToken = ld.token;
          adminTokenExpires = ld.expires_at || 0;
          localStorage.setItem('admin_token', adminToken);
          localStorage.setItem('admin_token_expires', String(adminTokenExpires));
          scheduleTokenRefresh();
        }
      } catch(e) {}
      $('cp-modal').style.display = 'none';
      showMsg('密码修改成功', true);
    } else {
      errEl.textContent = d.error || '修改失败';
      errEl.style.display = 'block';
    }
  } catch(e) {
    errEl.textContent = '网络错误: ' + e.message;
    errEl.style.display = 'block';
  }
}
function showChangePassword() {
  $('cp-old-pwd').value = '';
  $('cp-new-pwd').value = '';
  $('cp-confirm-pwd').value = '';
  $('cp-err').style.display = 'none';
  $('cp-modal').style.display = 'flex';
}
function closeChangePassword() {
  $('cp-modal').style.display = 'none';
}
function doLogout() {
  adminToken = '';
  adminTokenExpires = 0;
  localStorage.removeItem('admin_token');
  localStorage.removeItem('admin_token_expires');
  if (_tokenRefreshTimer) { clearTimeout(_tokenRefreshTimer); _tokenRefreshTimer = null; }
  $('login-overlay').style.display = '';
  $('main-wrap').style.display = 'none';
  $('login-pwd').value = '';
}

function api(url, opts) {
  opts = opts || {};
  opts.headers = opts.headers || {};
  if (adminToken) opts.headers['X-Admin-Auth'] = adminToken;
  return fetch(url, opts);
}

function showMsg(text, ok) {
  const el = $('msg');
  el.textContent = text;
  el.className = 'msg ' + (ok ? 'msg-ok' : 'msg-err');
  el.style.display = 'block';
  setTimeout(() => el.style.display = 'none', 4000);
}

function showRecycleMsg(text, ok) {
  const el = $('recycle-msg');
  if (!el) { showMsg(text, ok); return; }
  el.textContent = text;
  el.className = 'msg ' + (ok ? 'msg-ok' : 'msg-err');
  el.style.display = 'block';
  setTimeout(() => el.style.display = 'none', 4000);
}

function recycleScopeLabelFor(username) {
  return (username === 'all' || !username) ? '全部用户' : '用户 "' + username + '"';
}
function recycleScopeLabel() {
  return recycleScopeLabelFor(getRecycleUsername());
}
function getRecycleUsername() {
  return $('recycle-user').value.trim() || 'all';
}
function switchTab(name, el) {
  document.querySelectorAll('.nav-item').forEach(t => t.classList.remove('active'));
  const _m = document.querySelector('.main'); if (_m) _m.scrollLeft = 0;
  document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
  el.classList.add('active');
  $('tab-' + name).classList.add('active');
}

// --- 用户管理 ---
let _allUsers = [];

function isOnline(hbTime) {
  if (!hbTime) return false;
  const diff = (Date.now() - new Date(hbTime).getTime()) / 1000;
  return diff < 120;
}
function formatHbTime(hbTime) {
  if (!hbTime) return '-';
  const d = new Date(hbTime);
  const diff = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diff < 60) return diff + '秒前';
  if (diff < 3600) return Math.floor(diff/60) + '分钟前';
  if (diff < 86400) return Math.floor(diff/3600) + '小时前';
  return d.toLocaleString();
}
function formatLoginTime(s) {
  if (!s) return '-';
  const days = ['周日','周一','周二','周三','周四','周五','周六'];
  const d = new Date(s);
  if (isNaN(d.getTime())) return s;
  const Y = d.getFullYear();
  const M = String(d.getMonth()+1).padStart(2,'0');
  const D = String(d.getDate()).padStart(2,'0');
  const h = String(d.getHours()).padStart(2,'0');
  const m = String(d.getMinutes()).padStart(2,'0');
  const sec = String(d.getSeconds()).padStart(2,'0');
  return Y+'-'+M+'-'+D+' '+days[d.getDay()]+' '+h+':'+m+':'+sec;
}
let _userPage = 0;
const _userPageSize = 20;
let _filteredUsers = [];

function renderUsers(users) {
  _filteredUsers = users;
  const totalPages = Math.max(1, Math.ceil(users.length / _userPageSize));
  if (_userPage >= totalPages) _userPage = totalPages - 1;
  _renderUserPage();
}

function _renderUserPage() {
  const users = _filteredUsers;
  const page = _userPage;
  const size = _userPageSize;
  const total = users.length;
  const totalPages = Math.max(1, Math.ceil(total / size));
  const start = page * size;
  const slice = users.slice(start, start + size);
  $('user-count').textContent = '(' + total + ' 人，第 ' + (page+1) + '/' + totalPages + ' 页)';
  $('tb').innerHTML = slice.map(u => {
    const online = isOnline(u.last_heartbeat);
    const un = esc(u.username);
    return `<tr>
    <td><b style="font-size:16px">${un}</b></td>
    <td style="color:#888;font-size:15px">${u.alist_id || '-'}</td>
    <td style="color:#888;font-size:15px;white-space:nowrap">${u.alist_role_paths && u.alist_role_paths.length ? u.alist_role_paths.map(p=>'<span style="display:inline-block;background:#eef2ff;color:#4a5eb5;padding:1px 8px;border-radius:4px;margin:0 3px;font-size:13px">'+esc(p)+'</span>').join('') : (esc(u.alist_base_path) || '-')}</td>
    <td><span class="badge badge-alist">${u.alist_role_id || 0}</span></td>
    <td style="font-size:15px">${u.drives&&u.drives.length>0?u.drives.map(d=>'<span style="display:inline-block;background:#eef2ff;color:#4a5eb5;padding:2px 8px;border-radius:4px;margin:0 2px 3px 2px;font-size:14px">'+esc(d.label||d.drive_letter)+' <span style="color:#666;font-size:12px">('+esc(d.drive_letter)+')</span></span>').join(''):esc(u.drive_letter)}</td>
    <td style="white-space:nowrap">${u.disk_hidden==='1'||u.disk_hidden===1?'<span class="badge" style="background:#fdebd0;color:#e67e22;font-size:13px">已脱机</span>':'<span class="badge" style="background:#e6f7e6;color:#27ae60;font-size:13px">正常</span>'}</td>
    <td style="white-space:nowrap"><span class="badge ${u.active?'badge-on':'badge-off'}">${u.active?'启用':'禁用'}</span>
        ${u.status_remark?'<div style="font-size:12px;color:#888;max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="'+esc(u.status_remark)+'">'+esc(u.status_remark)+'</div>':''}
        <span style="margin-left:8px;white-space:nowrap"><span class="dot ${online?'dot-on':'dot-off'}"></span><span style="font-size:14px;color:${online?'#27ae60':'#999'}">${online?'在线':'离线'}</span> <span style="font-size:12px;color:#bbb">${formatHbTime(u.last_heartbeat)}</span></span>
    </td>
    <td style="font-size:15px;white-space:nowrap">${formatLoginTime(u.last_login)}</td>
    <td style="white-space:nowrap;line-height:2.2">
      <button class="action-btn btn-warning" data-username="${un}" onclick="openEditUser(this.dataset.username)" title="编辑用户">编辑</button>
      <button class="action-btn btn-outline" data-username="${un}" onclick="showHardware(this.dataset.username)" title="查看硬件信息">硬件</button>
      <button class="action-btn btn-outline" data-username="${un}" onclick="sendCommand(this.dataset.username,'hide_disks')" title="磁盘脱机" style="color:#e67e22;border-color:#e67e22">脱机</button>
      <button class="action-btn btn-outline" data-username="${un}" onclick="sendCommand(this.dataset.username,'restore_disks')" title="磁盘联机" style="color:#27ae60;border-color:#27ae60">联机</button>
      <button class="action-btn btn-outline" data-username="${un}" onclick="showCommands(this.dataset.username)" title="查看命令执行历史">执行日志</button>
      <button class="action-btn btn-outline" data-username="${un}" onclick="showFileLogs(this.dataset.username)" title="查看文件操作日志" style="color:#3498db;border-color:#3498db">文件日志</button>
      <button class="action-btn btn-primary" data-username="${un}" onclick="toggleUser(this.dataset.username,${u.active})">
        ${u.active?'禁用':'启用'}</button>
      ${u.username!=='admin'?`<button class="action-btn btn-danger" data-username="${un}" onclick="delUser(this.dataset.username)">删除</button>`:''}
    </td></tr>`;
  }).join('');
  let ph = '';
  const totalAll = _filteredUsers.length;
  const totalPagesAll = Math.max(1, Math.ceil(totalAll / _userPageSize));
  if (totalPagesAll > 1) {
    ph += `<button onclick="_userPage=Math.max(0,_userPage-1);_renderUserPage()" style="padding:2px 10px;margin:0 4px;cursor:pointer" ${_userPage===0?'disabled':''}>上一页</button>`;
    for (let i = 0; i < totalPagesAll && i < 10; i++) {
      ph += `<button onclick="_userPage=${i};_renderUserPage()" style="padding:2px 8px;margin:0 2px;cursor:pointer;${i===_userPage?'background:#1a73e8;color:#fff':''}">${i+1}</button>`;
    }
    if (totalPagesAll > 10) ph += `<span style="margin:0 4px">...</span>`;
    ph += `<button onclick="_userPage=Math.min(${totalPagesAll-1},_userPage+1);_renderUserPage()" style="padding:2px 10px;margin:0 4px;cursor:pointer" ${_userPage>=totalPagesAll-1?'disabled':''}>下一页</button>`;
  }
  $('user-pages').innerHTML = ph;
}

function filterUsers() {
  const q = $('user-search').value.trim().toLowerCase();
  if (!q) { renderUsers(_allUsers); return; }
  renderUsers(_allUsers.filter(u => u.username.toLowerCase().includes(q)));
}

async function loadUsers() {
  const r = await api('/api/admin/users');
  const users = await r.json();
  _allUsers = users;
  filterUsers();
}

// --- 编辑用户 ---
let _editDrives = [];
function addEditDriveRow(drive_letter, label, webdav_path) {
  const idx = _editDrives.length;
  _editDrives.push({drive_letter: drive_letter||'Z:', label: label||'远程磁盘', webdav_path: webdav_path||''});
  renderEditDrives();
}
function removeEditDriveRow(idx) {
  _editDrives.splice(idx, 1);
  renderEditDrives();
}
function renderEditDrives() {
  const container = $('edit-drives-list');
  if (!container) return;
  container.innerHTML = _editDrives.map((d, i) =>
    `<div style="display:flex;gap:6px;align-items:center">
      <input placeholder="盘符" value="${esc(d.drive_letter)}" style="width:55px;padding:6px 8px;border:1px solid #ddd;border-radius:6px;font-size:14px" onchange="_editDrives[${i}].drive_letter=this.value">
      <input placeholder="标签" value="${esc(d.label)}" title="${esc(d.label)}" style="min-width:120px;width:140px;padding:6px 8px;border:1px solid #ddd;border-radius:6px;font-size:14px" onchange="_editDrives[${i}].label=this.value">
      <input placeholder="WebDAV子路径(留空用默认)" value="${esc(d.webdav_path)}" style="flex:1;padding:6px 8px;border:1px solid #ddd;border-radius:6px;font-size:14px" onchange="_editDrives[${i}].webdav_path=this.value">
      <button type="button" onclick="removeEditDriveRow(${i})" style="background:#fee;color:#c0392b;border:1px solid #fcc;border-radius:6px;cursor:pointer;padding:4px 10px;font-size:16px">&times;</button>
    </div>`
  ).join('');
}
function openEditUser(username) {
  const u = _allUsers.find(x => x.username === username);
  if (!u) return;
  $('edit-username').value = u.username;
  $('edit-user-title').textContent = u.username;
  $('edit-drive-letter').value = u.drive_letter || 'Z:';
  $('edit-label').value = u.label || '';
  $('edit-active').value = u.active ? '1' : '0';
  $('edit-status-remark').value = u.status_remark || '';
  $('edit-remark-meta').textContent = u.status_remark
    ? ('上次备注：' + (u.status_remark_at || '').replace('T', ' ').substring(0, 19) + ' 由 ' + (u.status_remark_by || 'admin'))
    : '';
  $('edit-user-err').style.display = 'none';
  const roleSelect = $('edit-role');
  roleSelect.innerHTML = $('nrole').innerHTML;
  roleSelect.value = u.alist_role_id || 0;
  $('edit-user-modal').style.display = 'flex';
  // 加载多盘符
  _editDrives = (u.drives && u.drives.length) ? u.drives.map(d => ({
    drive_letter: d.drive_letter||'Z:', label: d.label||'远程磁盘', webdav_path: d.webdav_path||''
  })) : [{drive_letter: u.drive_letter||'Z:', label: u.label||'远程磁盘', webdav_path: ''}];
  renderEditDrives();
}
function closeEditUser() {
  $('edit-user-modal').style.display = 'none';
}
async function saveEditUser() {
  const username = $('edit-username').value;
  const errEl = $('edit-user-err');
  errEl.style.display = 'none';
  const body = {
    drive_letter: $('edit-drive-letter').value.trim(),
    label: $('edit-label').value.trim(),
    alist_role_id: parseInt($('edit-role').value) || 0,
    active: parseInt($('edit-active').value),
    status_remark: $('edit-status-remark').value.trim()
  };
  try {
    const r = await api('/api/admin/users/' + encodeURIComponent(username), {
      method: 'PUT',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body)
    });
    const d = await r.json();
    if (d.success) {
      // 保存多盘符
      if (_editDrives.length > 0) {
        await api('/api/admin/users/' + encodeURIComponent(username) + '/drives', {
          method: 'PUT',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({drives: _editDrives})
        });
      }
      $('edit-user-modal').style.display = 'none';
      showMsg('用户 ' + username + ' 已更新 (已同步到AList)', true);
      loadUsers();
    } else {
      errEl.textContent = d.error || '更新失败';
      errEl.style.display = 'block';
    }
  } catch(e) {
    errEl.textContent = '网络错误: ' + e.message;
    errEl.style.display = 'block';
  }
}

async function addUser() {
  const username = $('nu').value.trim();
  const password = $('np').value;
  if (!username || !password) { showMsg('用户名和密码不能为空', false); return; }
  const r = await api('/api/admin/users', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({username, password,
      alist_base_path: $('npath').value, alist_role_id: parseInt($('nrole').value)||0,
      drive_letter: $('ndrv').value})
  });
  const d = await r.json();
  if (d.success) {
    showMsg('用户添加成功' + (d.alist_id ? ' (已同步到AList, ID='+d.alist_id+')' : ''), true);
    $('nu').value=''; $('np').value=''; loadUsers();
  } else showMsg(d.error, false);
}

async function toggleUser(name, current) {
  // 启用/禁用前弹备注框：可输入原因说明，随状态一起保存，下次打开可见
  const u = _allUsers.find(x => x.username === name) || {};
  _togglePending = {name: name, current: current};
  $('toggle-remark-title').textContent = (current ? '禁用' : '启用') + '用户 - ' + name;
  $('toggle-remark-input').value = u.status_remark || '';
  $('toggle-remark-modal').style.display = 'flex';
}
let _togglePending = null;
function closeToggleRemark() {
  $('toggle-remark-modal').style.display = 'none';
  _togglePending = null;
}
async function confirmToggleRemark() {
  if (!_togglePending) return;
  const name = _togglePending.name, current = _togglePending.current;
  const remark = $('toggle-remark-input').value.trim();
  closeToggleRemark();
  await api('/api/admin/users/'+encodeURIComponent(name), {
    method:'PUT', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({active: current?0:1, status_remark: remark})
  });
  showMsg((current?'已禁用':'已启用')+' '+name+' (已同步到AList)', true);
  loadUsers();
}

async function delUser(name) {
  if (!confirm('确认删除用户 "'+name+'" ?\n将同时从 AList 删除！')) return;
  await api('/api/admin/users/'+name, {method:'DELETE'});
  showMsg('已删除 ' + name + ' (已从AList删除)', true);
  loadUsers();
}

// --- 一键同步 (用户管理标签页内) ---
async function quickSync() {
  const btn = $('quick-sync-btn');
  const msg = $('quick-sync-msg');
  btn.disabled = true;
  btn.textContent = '同步中...';
  msg.style.display = 'block';
  msg.style.background = '#e8f0fe';
  msg.style.color = '#1a73e8';
  msg.textContent = '正在从 AList 拉取用户列表...';

  const r = await api('/api/admin/alist/sync', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({})
  });
  const d = await r.json();
  if (d.success) {
    msg.style.background = '#e6f7e6';
    msg.style.color = '#27ae60';
    msg.textContent = '同步完成! 新增 ' + d.created + ' 人, 更新 ' + d.updated + ' 人, 跳过 ' + d.skipped + ' 人' + (d.disabled ? ', 禁用 ' + d.disabled + ' 人' : '');
    showMsg('AList 用户同步完成: 新增' + d.created + ' 更新' + d.updated, true);
    loadUsers();
  } else {
    msg.style.background = '#fde8e8';
    msg.style.color = '#e74c3c';
    msg.textContent = '同步失败: ' + d.error;
  }
  btn.disabled = false;
  btn.textContent = '从 AList 一键同步';
}

// --- AList 同步 ---
async function loadAListConfig() {
  const r = await api('/api/admin/alist/config');
  const c = await r.json();
  $('alist-url').value = c.alist_url || '';
  $('alist-admin-user').value = c.alist_admin_user || '';
  if (c.alist_admin_set) $('alist-admin-pass').placeholder = '已配置 (留空保持不变)';
  $('alist-sync-login').checked = c.alist_sync_on_login;
  const st = $('alist-token-status');
  if (c.alist_token_valid) {
    const exp = new Date(c.alist_token_expire * 1000);
    st.innerHTML = '<span style="color:#16a34a">✓ 有效</span> 到期: ' + exp.toLocaleString();
  } else if (c.alist_token_set) {
    st.innerHTML = '<span style="color:#dc2626">✗ 已过期</span> 保存配置后将自动刷新';
  } else {
    st.textContent = '保存管理员凭据后将自动获取';
  }
  loadAListRoles();
}

async function loadAListRoles() {
  const select = $('nrole');
  select.innerHTML = '<option value="0">无角色</option>';
  try {
    const r = await api('/api/admin/alist/roles');
    const d = await r.json();
    if (d.roles && d.roles.length) {
      d.roles.forEach(role => {
        const opt = document.createElement('option');
        opt.value = role.id;
        opt.textContent = role.name + ' (ID=' + role.id + ')';
        select.appendChild(opt);
      });
    }
  } catch(e) {
    console.log('获取角色列表失败:', e);
  }
}

async function syncRoleBasePaths() {
  showMsg('正在同步角色 base_path...', true);
  const r = await api('/api/admin/alist/role-sync', {method:'POST'});
  const d = await r.json();
  if (d.success) {
    showMsg('同步完成: 修正 ' + d.fixed + ' 个用户的 base_path', true);
  } else {
    showMsg(d.error, false);
  }
}

async function testAList() {
  const token = $('alist-token').value.trim();
  const url = $('alist-url').value.trim();
  showMsg('正在测试 AList 连接...', true);
  const r = await api('/api/admin/alist/test', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({token, alist_url: url})
  });
  const d = await r.json();
  if (d.success) {
    showMsg(d.message, true);
    window._alistUsers = d.users || [];
    window._alistPage = 0;
    renderAlistPreview();
  } else showMsg(d.error, false);
}

function renderAlistPreview() {
  const users = window._alistUsers || [];
  const page = window._alistPage || 0;
  const size = 20;
  const total = users.length;
  const totalPages = Math.max(1, Math.ceil(total / size));
  const start = page * size;
  const slice = users.slice(start, start + size);
  $('alist-preview').innerHTML = slice.map(u =>
    `<tr><td>${u.id}</td><td><b>${esc(u.username)}</b></td>
     <td>${u.role_paths && u.role_paths.length ? u.role_paths.map(p=>'<span style="display:inline-block;background:#eef2ff;color:#4a5eb5;padding:1px 8px;border-radius:4px;margin:0 3px;font-size:13px">'+esc(p)+'</span>').join('') : (esc(u.base_path)||'/')}</td>
     <td>${esc((u.role||[]).join(','))}</td>
     <td><span class="badge ${u.disabled?'badge-off':'badge-on'}">${u.disabled?'禁用':'启用'}</span></td></tr>`
  ).join('') || '<tr><td colspan="5" style="color:#999;padding:10px">无用户</td></tr>';
  $('alist-preview-info').textContent = `共 ${total} 个用户，第 ${page+1}/${totalPages} 页`;
  let ph = '';
  if (totalPages > 1) {
    ph += `<button onclick="window._alistPage=Math.max(0,window._alistPage-1);renderAlistPreview()" style="padding:2px 10px;margin:0 4px;cursor:pointer" ${page===0?'disabled':''}>上一页</button>`;
    for (let i = 0; i < totalPages && i < 10; i++) {
      ph += `<button onclick="window._alistPage=${i};renderAlistPreview()" style="padding:2px 8px;margin:0 2px;cursor:pointer;${i===page?'background:#1a73e8;color:#fff':''}">${i+1}</button>`;
    }
    if (totalPages > 10) ph += `<span style="margin:0 4px">...</span>`;
    ph += `<button onclick="window._alistPage=Math.min(${totalPages-1},window._alistPage+1);renderAlistPreview()" style="padding:2px 10px;margin:0 4px;cursor:pointer" ${page>=totalPages-1?'disabled':''}>下一页</button>`;
  }
  $('alist-preview-pages').innerHTML = ph;
}

async function syncFromAList() {
  const token = $('alist-token').value.trim();
  showMsg('正在从 AList 同步用户...', true);
  const r = await api('/api/admin/alist/sync', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({token})
  });
  const d = await r.json();
  if (d.success) {
    $('sync-stats').innerHTML =
      `<span class="stat stat-ok">新增 ${d.created}</span>`+
      `<span class="stat stat-info">更新 ${d.updated}</span>`+
      `<span class="stat" style="background:#f0f0f0;color:#888">跳过 ${d.skipped}</span>`;
    const log = $('sync-log');
    log.style.display = 'block';
    log.textContent = (d.details||[]).join('\n');
    $('sync-placeholder').style.display = 'none';
    showMsg(`同步完成: 新增${d.created} 更新${d.updated}`, true);
    loadUsers();
  } else showMsg(d.error, false);
}

async function saveAListConfig() {
  const body = {
    alist_url: $('alist-url').value.trim(),
    alist_sync_on_login: $('alist-sync-login').checked,
    alist_admin_user: $('alist-admin-user').value.trim(),
  };
  const adminPass = $('alist-admin-pass').value.trim();
  if (adminPass) body.alist_admin_pass = adminPass;
  const token = $('alist-token').value.trim();
  if (token) body.alist_token = token;
  const r = await api('/api/admin/alist/config', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
  const d = await r.json();
  if (d.token_refreshed) {
    showMsg('配置已保存，Token 刷新成功', true);
  } else if (d.refresh_error) {
    showMsg('配置已保存，但 Token 刷新失败: ' + d.refresh_error, false);
  } else if (!$('alist-admin-user').value.trim() || !adminPass) {
    showMsg('配置已保存 (请填写管理员账号密码以自动刷新 Token)', false);
  } else {
    showMsg('配置已保存', true);
  }
  loadAListConfig();
}

// --- 硬件信息 ---
let _hwUsername = '';
async function showHardware(username) {
  _hwUsername = username;
  const modal = document.getElementById('hw-modal');
  const content = document.getElementById('hw-content');
  const copyBtn = document.getElementById('hw-copy-btn');
  copyBtn.style.display = 'none';
  content.innerHTML = '<p style="color:#888;text-align:center;padding:40px;font-size:15px">加载中...</p>';
  modal.style.display = 'flex';
  try {
    const r = await api('/api/admin/users/' + encodeURIComponent(username) + '/hardware');
    if (r.status === 404) {
      content.innerHTML = '<p style="color:#999;text-align:center;padding:40px;font-size:15px">该用户尚未上报硬件信息<br><small style="font-size:13px">用户登录后会自动上报</small></p>';
      return;
    }
    const d = await r.json();
    copyBtn.style.display = '';
    const updated = d.updated_at ? new Date(d.updated_at).toLocaleString() : '未知';
    let ramHtml = '';
    if (d.ram_details) {
      ramHtml = d.ram_details.split('\n').map(s => '<div style="padding-left:16px;color:#555">' + esc(s) + '</div>').join('');
    }
    let gpuHtml = '';
    if (d.gpu_info) {
      gpuHtml = d.gpu_info.split('\n').map(s => '<div style="padding-left:16px;color:#555">' + esc(s) + '</div>').join('');
    }
    let diskHtml = '';
    if (d.disk_info) {
      diskHtml = d.disk_info.split('\n').map(s => '<div style="padding-left:16px;color:#555">' + esc(s) + '</div>').join('');
    }
    let netHtml = '';
    if (d.network_info) {
      netHtml = d.network_info.split('\n').map(s => {
        let color = '#555';
        let html = esc(s);
        if (s.startsWith('[使用中]')) {
          html = '<span style="color:#27ae60;font-weight:bold">[使用中]</span>' + esc(s.substring(5));
        } else if (s.startsWith('[闲置]')) {
          html = '<span style="color:#e67e22;font-weight:bold">[闲置]</span>' + esc(s.substring(4));
        }
        return '<div style="padding-left:16px;color:#555">' + html + '</div>';
      }).join('');
    }
    let monHtml = '';
    if (d.monitor_info) {
      monHtml = d.monitor_info.split('\n').map(s => '<div style="padding-left:16px;color:#555">' + esc(s) + '</div>').join('');
    }
    content.innerHTML = `
      <div style="text-align:center;margin-bottom:20px">
        <h3 style="margin:0;color:#1a73e8;font-size:20px">${esc(username)}</h3>
        <small style="color:#999;font-size:13px">更新于 ${updated}</small>
      </div>
      <div class="hw-section">
        <div class="hw-title">系统信息</div>
        <div class="hw-row"><span class="hw-label">主机名</span><span>${esc(d.hostname)}</span></div>
        <div class="hw-row"><span class="hw-label">操作系统</span><span>${esc(d.os_info)}</span></div>
        <div class="hw-row"><span class="hw-label">SN码</span><span>${esc(d.bios_sn)}</span></div>
        <div class="hw-row"><span class="hw-label">BIOS</span><span>${esc(d.bios_vendor)}</span></div>
      </div>
      <div class="hw-section">
        <div class="hw-title">处理器</div>
        <div class="hw-row"><span class="hw-label">CPU</span><span>${esc(d.cpu_model)}</span></div>
        <div class="hw-row"><span class="hw-label">核心/线程</span><span>${d.cpu_cores}核 ${d.cpu_threads}线程</span></div>
        <div class="hw-row"><span class="hw-label">频率</span><span>${esc(d.cpu_speed)}</span></div>
        ${d.cpu_cache ? `<div class="hw-row"><span class="hw-label">缓存</span><span>${esc(d.cpu_cache)}</span></div>` : ''}
      </div>
      <div class="hw-section">
        <div class="hw-title">内存 (${d.ram_total_gb}GB)</div>
        ${ramHtml || '<div style="color:#999;padding-left:16px">无详细信息</div>'}
      </div>
      <div class="hw-section">
        <div class="hw-title">显卡</div>
        ${gpuHtml || '<div style="color:#999;padding-left:16px">无详细信息</div>'}
      </div>
      <div class="hw-section">
        <div class="hw-title">硬盘</div>
        ${diskHtml || '<div style="color:#999;padding-left:16px">无详细信息</div>'}
      </div>
      <div class="hw-section">
        <div class="hw-title">网卡</div>
        ${netHtml || '<div style="color:#999;padding-left:16px">无详细信息</div>'}
      </div>
      <div class="hw-section">
        <div class="hw-title">显示器</div>
        ${monHtml || '<div style="color:#999;padding-left:16px">无详细信息</div>'}
      </div>
    `;
  } catch (e) {
    content.innerHTML = '<p style="color:red;text-align:center;padding:40px;font-size:15px">获取失败: ' + esc(e.message) + '</p>';
  }
}
function closeHardware() {
  document.getElementById('hw-modal').style.display = 'none';
}
function copyHardwareInfo() {
  const content = document.getElementById('hw-content');
  const text = content.innerText;
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => {
      const btn = document.getElementById('hw-copy-btn');
      btn.textContent = '已复制';
      btn.style.background = '#e6f7e6';
      btn.style.color = '#27ae60';
      btn.style.borderColor = '#27ae60';
      setTimeout(() => {
        btn.textContent = '复制到剪贴板';
        btn.style.background = '#e8f0fe';
        btn.style.color = '#1a73e8';
        btn.style.borderColor = '#1a73e8';
      }, 2000);
    }).catch(() => { _fallbackCopy(text); });
  } else {
    _fallbackCopy(text);
  }
}
function _fallbackCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.left = '-9999px';
  ta.style.top = '-9999px';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.focus();
  ta.setSelectionRange(0, ta.value.length);
  try {
    document.execCommand('copy');
    const btn = document.getElementById('hw-copy-btn');
    btn.textContent = '已复制';
    btn.style.background = '#e6f7e6';
    btn.style.color = '#27ae60';
    btn.style.borderColor = '#27ae60';
    setTimeout(() => {
      btn.textContent = '复制到剪贴板';
      btn.style.background = '#e8f0fe';
      btn.style.color = '#1a73e8';
      btn.style.borderColor = '#1a73e8';
    }, 2000);
  } catch(e) {
    alert('复制失败，请手动选择文本复制');
  }
  document.body.removeChild(ta);
}

// 自动刷新用户列表（更新在线状态）
setInterval(() => {
  if (document.getElementById('main-wrap').style.display !== 'none') {
    loadUsers();
  }
}, 15000);

// --- 远程磁盘操作 ---
async function sendCommand(username, cmdType) {
  const label = cmdType === 'hide_disks' ? '脱机' : '联机';
  if (!confirm(`确定要对用户 ${username} 执行【${label}】操作吗？\n\n客户端每60秒自动同步一次指令，将在下一轮同步时执行。`)) return;
  try {
    const r = await api('/api/admin/users/' + encodeURIComponent(username) + '/command', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({command_type: cmdType})
    });
    const d = await r.json();
    if (d.success) {
      showMsg(`命令已下发: ${label}，客户端将在60秒内自动同步执行`, true);
    } else {
      showMsg('命令下发失败: ' + (d.error || '未知错误'), false);
    }
  } catch(e) {
    showMsg('命令下发失败: ' + e.message, false);
  }
}

async function showCommands(username) {
  const modal = document.getElementById('cmd-modal');
  const content = document.getElementById('cmd-content');
  content.innerHTML = '<p style="color:#888;text-align:center;padding:40px;font-size:15px">加载中...</p>';
  modal.style.display = 'flex';
  try {
    const r = await api('/api/admin/users/' + encodeURIComponent(username) + '/commands?limit=10');
    if (r.status === 404) {
      content.innerHTML = '<p style="color:#999;text-align:center;padding:40px;font-size:15px">暂无命令记录</p>';
      return;
    }
    const cmds = await r.json();
    if (!cmds.length) {
      content.innerHTML = '<p style="color:#999;text-align:center;padding:40px;font-size:15px">暂无命令记录</p>';
      return;
    }
    const typeMap = {hide_disks: '脱机', restore_disks: '联机'};
    const statusMap = {pending: '待执行', executing: '执行中', done: '成功', failed: '失败'};
    const statusColor = {pending: '#e67e22', executing: '#3498db', done: '#27ae60', failed: '#e74c3c'};
    content.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:20px">
        <h3 style="margin:0;color:#1a73e8;font-size:20px">${esc(username)} - 执行日志</h3>
        <button onclick="clearCommands('${esc(username)}')" style="background:#e74c3c;color:#fff;border:none;padding:6px 16px;border-radius:6px;cursor:pointer;font-size:13px">清空日志</button>
      </div>
      <table style="width:100%;font-size:14px">
        <thead><tr><th style="padding:12px 14px">ID</th><th style="padding:12px 14px">执行日志</th><th style="padding:12px 14px">状态</th><th style="padding:12px 14px">下发时间</th><th style="padding:12px 14px">执行时间</th></tr></thead>
        <tbody>
          ${cmds.map(c => `<tr>
            <td style="padding:12px 14px">${c.id}</td>
            <td style="padding:12px 14px">${typeMap[c.command_type] || c.command_type}</td>
            <td style="padding:12px 14px"><span style="color:${statusColor[c.status]||'#888'};font-weight:500">${statusMap[c.status]||c.status}</span></td>
            <td style="padding:12px 14px;font-size:13px">${esc((c.created_at||'-').replace('T',' ').split('.')[0])}</td>
            <td style="padding:12px 14px;font-size:13px">${esc((c.executed_at||'-').replace('T',' ').split('.')[0])}</td>
          </tr>
          ${c.result ? `<tr><td colspan="5" style="padding:8px 16px;font-size:13px;color:#555;white-space:pre-wrap;background:#f9f9f9">${esc(c.result)}</td></tr>` : ''}`).join('')}
        </tbody>
      </table>
    `;
  } catch(e) {
    content.innerHTML = '<p style="color:red;text-align:center;padding:40px;font-size:15px">获取失败: ' + esc(e.message) + '</p>';
  }
}
function closeCommands() {
  document.getElementById('cmd-modal').style.display = 'none';
}
async function clearCommands(username) {
  if (!confirm('确定要清空用户 '+username+' 的执行日志吗？此操作不可恢复！')) return;
  const r = await api('/api/admin/users/' + encodeURIComponent(username) + '/commands', {method:'DELETE'});
  const d = await r.json();
  if (d.success) { showMsg('执行日志已清空', true); document.getElementById('cmd-modal').style.display = 'none'; }
  else { showMsg('清空失败', false); }
}

const FILELOG_PAGE_SIZE = 50;
let showFileLogsUser = '';
let showFileLogsFilter = '';
let showFileLogsOffset = 0;
let showFileLogsTotal = 0;

async function showFileLogs(username) {
  const modal = document.getElementById('filelog-modal');
  const content = document.getElementById('filelog-content');
  content.innerHTML = '<p style="color:#888;text-align:center;padding:40px;font-size:15px">加载中...</p>';
  modal.style.display = 'flex';
  showFileLogsUser = username;
  showFileLogsFilter = '';
  showFileLogsOffset = 0;
  await loadFileLogs(content, username, '', 0);
}

async function loadFileLogs(content, username, filter, offset) {
  try {
    let url = '/api/admin/users/' + encodeURIComponent(username) + '/file-logs?limit=' + FILELOG_PAGE_SIZE + '&offset=' + offset;
    if (filter) url += '&event_type=' + encodeURIComponent(filter);
    const r = await api(url);
    const d = await r.json();
    showFileLogsTotal = d.total || 0;
    const currentPage = Math.floor(offset / FILELOG_PAGE_SIZE) + 1;
    const totalPages = Math.max(1, Math.ceil(showFileLogsTotal / FILELOG_PAGE_SIZE));

    if (!d.logs || d.logs.length === 0) {
      const filters = ['','新建','修改','删除','重命名','移动出','还原','永久删除','打开','复制'];
      const filterBtns = filters.map(f => `<button onclick="filterFileLogs('${f}')" style="padding:4px 12px;border:1px solid ${f===showFileLogsFilter?'#1a73e8':'#ddd'};border-radius:14px;background:${f===showFileLogsFilter?'#1a73e8':'#fff'};color:${f===showFileLogsFilter?'#fff':'#666'};cursor:pointer;font-size:12px;margin:2px">${f||'全部'}</button>`).join('');
      content.innerHTML = `
        <div style="text-align:center;margin-bottom:12px">
          <h3 style="margin:0;color:#1a73e8;font-size:20px">${esc(username)} - 文件操作日志</h3>
          <p style="color:#666;font-size:13px;margin:4px 0 10px;line-height:1.6">记录该用户对网盘的创建/修改/删除/重命名操作；删除整个文件夹仅记一条目录记录；后台还原/彻底删除动作同样入账。</p>
        </div>
        <div style="margin-bottom:10px;text-align:center">${filterBtns}</div>
        <div style="text-align:center;padding:40px 20px">
          <div style="font-size:48px;margin-bottom:12px;opacity:0.3">📋</div>
          <p style="color:#999;font-size:15px;margin:0">暂无文件操作记录</p>
          <small style="color:#bbb;font-size:13px">用户登录并操作Z盘文件后会自动记录</small>
        </div>
      `;
      return;
    }
    const typeColor = {'新建':'#27ae60','修改':'#e67e22','删除':'#e74c3c','重命名':'#9b59b6','移动出':'#e74c3c','还原':'#16a085','永久删除':'#7f1d1d','打开':'#3498db','复制':'#f39c12'};
    const typeBg = {'新建':'#e8f8e8','修改':'#fef0e0','删除':'#fde8e8','重命名':'#f0e8f8','移动出':'#fde8e8','还原':'#e5f7f4','永久删除':'#f4e4e4','打开':'#e8f0fc','复制':'#fef5e0'};
    const typeIcon = {'新建':'+','修改':'✎','删除':'✕','重命名':'⇄','移动出':'↗','还原':'↩','永久删除':'🗑','打开':'👁','复制':'📋'};
    const filters = ['','新建','修改','删除','重命名','移动出','还原','永久删除','打开','复制'];
    const filterBtns = filters.map(f => `<button onclick="filterFileLogs('${f}')" style="padding:4px 12px;border:1px solid ${f===showFileLogsFilter?'#1a73e8':'#ddd'};border-radius:14px;background:${f===showFileLogsFilter?'#1a73e8':'#fff'};color:${f===showFileLogsFilter?'#fff':'#666'};cursor:pointer;font-size:12px;margin:2px">${f||'全部'}</button>`).join('');

    const stats = {};
    d.logs.forEach(l => { stats[l.event_type] = (stats[l.event_type]||0)+1; });
    const statHtml = Object.entries(stats).map(([t,c]) => `<span style="display:inline-block;margin:0 6px 6px 0;padding:3px 10px;border-radius:10px;background:${typeBg[t]};color:${typeColor[t]};font-size:12px;font-weight:500">${typeIcon[t]} ${t} ${c}</span>`).join('');

    function fmtSize(b, isDir) {
      if (isDir) return '-';
      if (!b || b < 0) return '0 B';
      if (b === 0) return '0 B';
      if (b < 1024) return b + ' B';
      if (b < 1048576) return (b/1024).toFixed(1) + ' KB';
      if (b < 1073741824) return (b/1048576).toFixed(1) + ' MB';
      return (b/1073741824).toFixed(2) + ' GB';
    }
    function fmtTime(s) {
      if (!s) return '-';
      const parts = s.split('T');
      if (parts.length >= 2) {
        const datePart = parts[0];
        const timePart = parts[1].split('.')[0].substring(0,8);
        return datePart + ' ' + timePart;
      }
      return s.substring(0,19).replace('T', ' ');
    }
    function getFileIcon(path) {
      const p = path.toLowerCase();
      if (p.endsWith('.lnk') || p.endsWith('.exe') || p.endsWith('.msi')) return '📦';
      if (/\.(jpg|jpeg|png|gif|bmp|webp|svg|ico)$/.test(p)) return '🖼';
      if (/\.(mp4|avi|mkv|mov|wmv|flv)$/.test(p)) return '🎬';
      if (/\.(mp3|wav|flac|aac|ogg|wma)$/.test(p)) return '🎵';
      if (/\.(doc|docx|txt|pdf|xls|xlsx|ppt|pptx|csv|md)$/.test(p)) return '📄';
      if (/\.(zip|rar|7z|tar|gz|bz2)$/.test(p)) return '📦';
      if (/\.(py|js|ts|java|c|cpp|h|go|rs|php|html|css|sql|json|xml|yaml|yml)$/.test(p)) return '💻';
      return '📎';
    }

    let tableHtml = '';
    d.logs.forEach(l => {
      const icon = l.is_dir ? '📁' : getFileIcon(l.path);
      const size = fmtSize(l.file_size, l.is_dir);
      const time = fmtTime(l.created_at);
      const label = esc(l.event_type);
      const tagHtml = `<span style="display:inline-flex;align-items:center;padding:2px 8px;border-radius:10px;background:${typeBg[l.event_type]||'#f5f5f5'};color:${typeColor[l.event_type]||'#888'};font-size:11px;font-weight:500;white-space:nowrap">${esc(typeIcon[l.event_type]||'●')} ${label}</span>`;
      tableHtml += `<tr style="border-bottom:1px solid #f5f5f5">
        <td style="padding:8px 10px;width:70px">${tagHtml}</td>
        <td style="padding:8px 10px;word-break:break-all;font-size:13px"><span style="margin-right:4px;font-size:14px">${icon}</span>${esc(l.path)}${l.dest_path ? '<span style="color:#3498db;margin:0 4px">→</span>' + esc(l.dest_path) : ''}</td>
        <td style="padding:8px 10px;white-space:nowrap;font-size:11px;color:#888;width:80px">${size}</td>
        <td style="padding:8px 10px;white-space:nowrap;font-size:11px;color:#1a73e8;font-weight:500;width:50px;text-align:center">${esc(l.drive_letter||'')}</td>
        <td style="padding:8px 10px;white-space:nowrap;font-size:11px;color:#666;width:140px">${time}</td>
      </tr>`;
    });

    const paginationHtml = `<div class="pagination">
      <button onclick="fileLogPrev()" ${offset===0?'disabled':''}>上一页</button>
      <span>第 ${currentPage} / ${totalPages} 页 (共 ${showFileLogsTotal} 条)</span>
      <button onclick="fileLogNext()" ${offset+FILELOG_PAGE_SIZE>=showFileLogsTotal?'disabled':''}>下一页</button>
    </div>`;

    content.innerHTML = `
      <div style="text-align:center;margin-bottom:12px">
        <h3 style="margin:0;color:#1a73e8;font-size:20px">${esc(username)} - 文件操作日志</h3>
        <p style="color:#666;font-size:13px;margin:4px 0 10px;line-height:1.6">记录该用户对网盘的创建/修改/删除/重命名操作；删除整个文件夹仅记一条目录记录；后台还原/彻底删除动作同样入账。</p>
        <small style="color:#999">总计 ${d.total} 条，第 ${currentPage}/${totalPages} 页</small>
        <button onclick="clearFileLogs('${esc(username)}')" style="margin-left:12px;padding:2px 10px;font-size:12px;background:#e74c3c;color:#fff;border:none;border-radius:4px;cursor:pointer">清空日志</button>
      </div>
      <div style="margin-bottom:10px;text-align:center;flex-wrap:wrap">${statHtml}</div>
      <div style="margin-bottom:10px;text-align:center">${filterBtns}</div>
      <table style="width:100%;font-size:13px;border-collapse:collapse">
        <thead><tr style="border-bottom:2px solid #eee">
          <th style="padding:6px 10px;text-align:left;width:70px">类型</th>
          <th style="padding:6px 10px;text-align:left">路径</th>
          <th style="padding:6px 10px;text-align:left;width:80px">大小</th>
          <th style="padding:6px 10px;text-align:center;width:50px">盘符</th>
          <th style="padding:6px 10px;text-align:left;width:140px">时间</th>
        </tr></thead>
        <tbody>${tableHtml}</tbody>
      </table>
      ${paginationHtml}
    `;
  } catch(e) {
    content.innerHTML = '<p style="color:red;text-align:center;padding:40px;font-size:15px">获取失败: ' + esc(e.message) + '</p>';
  }
}

function filterFileLogs(filter) {
  showFileLogsFilter = filter;
  showFileLogsOffset = 0;
  const content = document.getElementById('filelog-content');
  loadFileLogs(content, showFileLogsUser, filter, 0);
}

function fileLogPrev() {
  if (showFileLogsOffset >= FILELOG_PAGE_SIZE) {
    showFileLogsOffset -= FILELOG_PAGE_SIZE;
    const content = document.getElementById('filelog-content');
    loadFileLogs(content, showFileLogsUser, showFileLogsFilter, showFileLogsOffset);
  }
}

function fileLogNext() {
  if (showFileLogsOffset + FILELOG_PAGE_SIZE < showFileLogsTotal) {
    showFileLogsOffset += FILELOG_PAGE_SIZE;
    const content = document.getElementById('filelog-content');
    loadFileLogs(content, showFileLogsUser, showFileLogsFilter, showFileLogsOffset);
  }
}

function closeFileLogs() {
  document.getElementById('filelog-modal').style.display = 'none';
}

async function clearFileLogs(username) {
  if (!confirm('确定要清空 ' + username + ' 的所有文件操作日志吗？此操作不可恢复！')) return;
  try {
    const r = await api('/api/admin/users/' + encodeURIComponent(username) + '/file-logs', {method: 'DELETE'});
    const d = await r.json();
    if (d.success) {
      showFileLogsOffset = 0;
      const content = document.getElementById('filelog-content');
      loadFileLogs(content, username, showFileLogsFilter, 0);
    } else {
      alert('清空失败: ' + (d.message || '未知错误'));
    }
  } catch(e) {
    alert('清空失败: ' + e.message);
  }
}

// 初始化由登录成功后触发

// === 审计日志 ===
let _auditPage = 0;
const _auditLimit = 20;
async function loadAuditLogs() {
  _auditPage = 0;
  await _fetchAuditLogs();
}
async function _fetchAuditLogs() {
  const user = $('audit-user').value.trim();
  const offset = _auditPage * _auditLimit;
  let url = `/api/admin/audit-logs?limit=${_auditLimit}&offset=${offset}`;
  if (user) url += `&username=${encodeURIComponent(user)}`;
  const r = await api(url);
  const d = await r.json();
  if (d.logs) {
    $('audit-tb').innerHTML = d.logs.map(l => `<tr>
      <td style="white-space:nowrap;font-size:14px">${formatLoginTime(l.created_at)}</td>
      <td style="font-size:15px">${esc(l.username)}</td>
      <td><span class="badge badge-alist">${esc(l.action)}</span></td>
      <td style="font-size:14px;color:#666;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(l.detail)}</td>
      <td style="font-size:14px;color:#999">${esc(l.ip)}</td>
    </tr>`).join('') || '<tr><td colspan="5" style="color:#999;padding:20px">无记录</td></tr>';
    $('audit-page-info').textContent = `第 ${_auditPage+1} 页`;
  }
}
function auditPage(delta) {
  _auditPage = Math.max(0, _auditPage + delta);
  _fetchAuditLogs();
}
async function clearAuditLogs() {
  if (!confirm('确定要清空所有登录日志吗？此操作不可恢复！')) return;
  const r = await api('/api/admin/audit-logs', {method: 'DELETE'});
  const d = await r.json();
  if (d.success) { showMsg('日志已清空', true); loadAuditLogs(); }
  else { showMsg('清空失败', false); }
}

// === 通知推送 ===
async function sendNotification() {
  const username = $('notify-user').value.trim();
  const title = $('notify-title').value.trim();
  const content = $('notify-content').value.trim();
  const duration = parseInt($('notify-duration').value) || 5;
  if (!title) { showMsg('标题不能为空', false); return; }
  const body = {title, content, duration};
  if (username) body.username = username;
  const r = await api('/api/admin/notifications', {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)
  });
  const d = await r.json();
  if (d.success) { showMsg('通知已发送', true); $('notify-title').value=''; $('notify-content').value=''; loadNotifyHistory(); }
  else showMsg(d.error || '发送失败', false);
}
async function loadNotifyHistory() {
  const r = await api('/api/admin/notifications?limit=500');
  const d = await r.json();
  renderNotifyTable(d.notifications || []);
}
async function searchNotifyHistory() {
  const title = $('notify-search').value.trim();
  let url = '/api/admin/notifications?limit=500';
  if (title) url += '&title=' + encodeURIComponent(title);
  const r = await api(url);
  const d = await r.json();
  renderNotifyTable(d.notifications || []);
}
let _notifyPage = 0;
const _notifyPageSize = 20;
let _filteredNotifies = [];

function renderNotifyTable(notifications) {
  _filteredNotifies = notifications;
  _notifyPage = 0;
  _renderNotifyPage();
}

function _renderNotifyPage() {
  const all = _filteredNotifies;
  const page = _notifyPage;
  const size = _notifyPageSize;
  const total = all.length;
  const totalPages = Math.max(1, Math.ceil(total / size));
  const start = page * size;
  const slice = all.slice(start, start + size);
  $('notify-tb').innerHTML = slice.map(n => `<tr>
      <td>${n.id}</td><td>${esc(n.username||'全员')}</td>
      <td style="font-size:15px">${esc(n.title)}</td>
      <td style="font-size:14px;color:#666;max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(n.content)}</td>
      <td>${n.is_read?'<span class="badge badge-on">已读</span>':'<span class="badge badge-off">未读</span>'}</td>
      <td style="font-size:14px;color:#999;white-space:nowrap">${formatLoginTime(n.created_at)}</td>
    </tr>`).join('') || '<tr><td colspan="6" style="color:#999;padding:20px">无记录</td></tr>';
  let ph = '';
  if (totalPages > 1) {
    ph += `<button onclick="_notifyPage=Math.max(0,_notifyPage-1);_renderNotifyPage()" style="padding:2px 10px;margin:0 4px;cursor:pointer" ${_notifyPage===0?'disabled':''}>上一页</button>`;
    for (let i = 0; i < totalPages && i < 10; i++) {
      ph += `<button onclick="_notifyPage=${i};_renderNotifyPage()" style="padding:2px 8px;margin:0 2px;cursor:pointer;${i===_notifyPage?'background:#1a73e8;color:#fff':''}">${i+1}</button>`;
    }
    if (totalPages > 10) ph += `<span style="margin:0 4px">...</span>`;
    ph += `<button onclick="_notifyPage=Math.min(${totalPages-1},_notifyPage+1);_renderNotifyPage()" style="padding:2px 10px;margin:0 4px;cursor:pointer" ${_notifyPage>=totalPages-1?'disabled':''}>下一页</button>`;
  }
  $('notify-pages').innerHTML = ph;
}
async function clearNotifyHistory() {
  if (!confirm('确定要清空所有通知吗？此操作不可恢复！')) return;
  const r = await api('/api/admin/notifications', {method: 'DELETE'});
  const d = await r.json();
  if (d.success) { showMsg('通知已清空', true); loadNotifyHistory(); }
  else showMsg('清空失败', false);
}

// === 批量导入 ===
async function batchImport() {
  const text = $('batch-users').value.trim();
  if (!text) { showMsg('请输入用户数据', false); return; }
  const users = text.split('\n').filter(l=>l.trim()).map(l => {
    const parts = l.split(',').map(s=>s.trim());
    return {username:parts[0]||'', password:parts[1]||'', alist_base_path:parts[2]||'/公司文件', drive_letter:parts[3]||'Z:'};
  }).filter(u=>u.username&&u.password);
  if (!users.length) { showMsg('无有效数据', false); return; }
  const r = await api('/api/admin/users/batch-import', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({users})
  });
  const d = await r.json();
  $('batch-result').textContent = d.message || JSON.stringify(d);
  $('batch-result').style.color = d.success ? '#27ae60' : '#e74c3c';
  if (d.success) loadUsers();
}

// === 配额管理 ===
async function setUserQuota() {
  const username = $('quota-user').value.trim();
  const quota_mb = parseInt($('quota-mb').value) || 0;
  if (!username) { showMsg('请输入用户名', false); return; }
  const r = await api('/api/admin/quota/' + encodeURIComponent(username), {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({quota_mb})
  });
  const d = await r.json();
  showMsg(d.success ? '配额已设置' : (d.error||'设置失败'), d.success);
}
async function getUserQuota() {
  const username = $('quota-user').value.trim();
  if (!username) { showMsg('请输入用户名', false); return; }
  const r = await api('/api/admin/quota/' + encodeURIComponent(username));
  const d = await r.json();
  if (d.quota_mb !== undefined) {
    $('quota-info').textContent = `配额: ${d.quota_mb||'不限'} MB | 已用: ${Math.round(d.used_mb||0)} MB`;
  } else {
    $('quota-info').textContent = d.error || '查询失败';
  }
}

// === 回收站 ===
async function loadRecycleBin(username) {
  username = username || getRecycleUsername();
  const q = username;
  showRecycleMsg('正在查询 ' + recycleScopeLabelFor(username) + ' 的回收站...', true);
  const r = await api('/api/admin/alist-recycle/' + encodeURIComponent(q));
  const d = await r.json();
  if (d.files) {
    $('recycle-tb').innerHTML = d.files.map(f => {
      const canManage = f.in_folder;
      const ownerHtml = esc(f.owner || '未知') + (f.deleted_by && f.deleted_by !== f.owner ? ' <span style="color:#999;font-size:12px">(由'+esc(f.deleted_by)+'删除)</span>' : '');
      const rowOwner = f.owner || username || 'all';
      const ops = canManage
        ? (f.is_dir
            ? '<button class="action-btn btn-primary btn-restore" data-name="'+esc(f.name)+'" data-path="'+esc(f.original_path || '')+'" data-rpath="'+esc(f.recycle_path || '')+'" data-owner="'+esc(rowOwner)+'" style="margin-right:4px">还原</button><button class="action-btn btn-danger btn-delete" data-name="'+esc(f.name)+'" data-rpath="'+esc(f.recycle_path || '')+'" data-owner="'+esc(rowOwner)+'">永久删除</button>'
            : '<button class="action-btn btn-primary btn-restore" data-name="'+esc(f.name)+'" data-path="'+esc(f.original_path || '')+'" data-rpath="'+esc(f.recycle_path || '')+'" data-owner="'+esc(rowOwner)+'" style="margin-right:4px">还原</button><button class="action-btn btn-danger btn-delete" data-name="'+esc(f.name)+'" data-rpath="'+esc(f.recycle_path || '')+'" data-owner="'+esc(rowOwner)+'">永久删除</button>')
        : '<span style="color:#e67e22;font-size:12px" title="文件已被 AList 永久删除（盘内删除未进入回收站），无法在此还原">文件不在回收站目录</span>';
      return `<tr>
      <td style="font-size:14px;max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(f.original_path || '-')}</td>
      <td style="font-size:15px">${esc(f.name)}</td>
      <td style="font-size:14px;color:#e74c3c">${ownerHtml}</td>
      <td style="font-size:14px;color:#e74c3c;max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(f.remark || '')}">${esc(f.remark || '-')}${(f.owner && f.owner !== '未记录') ? '<button class="btn-edit-remark" data-name="'+esc(f.name)+'" data-remark="'+esc(f.remark || '')+'" data-owner="'+esc(rowOwner)+'" data-rpath="'+esc(f.recycle_path || '')+'" style="margin-left:4px;font-size:11px;color:#1a73e8;background:none;border:none;cursor:pointer;padding:0">编辑</button>' : ''}</td>
      <td style="font-size:14px">${f.is_dir ? (f.size>0 ? (f.size>1073741824?(f.size/1073741824).toFixed(2)+'GB':f.size>1048576?(f.size/1048576).toFixed(1)+'MB':(f.size/1024).toFixed(1)+'KB') : '目录') : (f.size>1048576?(f.size/1048576).toFixed(1)+'MB':f.size>1024?(f.size/1024).toFixed(1)+'KB':f.size+'B')}</td>
      <td style="font-size:14px;color:#999;white-space:nowrap">${formatLoginTime(f.modified)}</td>
      <td style="white-space:nowrap">${ops}</td>
    </tr>`;
    }).join('') || '<tr><td colspan="7" style="color:#999;padding:20px">回收站为空</td></tr>';
    $('recycle-tb').querySelectorAll('.btn-restore').forEach(b => b.onclick = () => restoreAlistFile(b.dataset.owner || username || 'all', b.dataset.name, b.dataset.path, b.dataset.rpath));
    $('recycle-tb').querySelectorAll('.btn-delete').forEach(b => b.onclick = () => deleteAlistFile(b.dataset.owner || username || 'all', b.dataset.name, b.dataset.path, b.dataset.rpath));
    $('recycle-tb').querySelectorAll('.btn-edit-remark').forEach(b => b.onclick = () => editRecycleRemark(b.dataset.owner || username || 'all', b.dataset.name, b.dataset.remark, b.dataset.rpath));
    showRecycleMsg('已加载 ' + recycleScopeLabelFor(username) + ' 的 ' + d.files.length + ' 条记录', true);
  } else {
    showRecycleMsg(d.error || '查询失败', false);
  }
  const ar = await api('/api/admin/recycle-auto-cleanup/' + encodeURIComponent(q));
  const ad = await ar.json();
  if (ad.days !== undefined) $('recycle-auto-days').value = ad.days;
}
let _recycleClearing = false;
let _recycleEs = null;

async function clearRecycleBin(username) {
  if (_recycleClearing) { showRecycleMsg('已有清空任务在进行，请稍候...', false); return; }
  username = username || getRecycleUsername();
  const scope = recycleScopeLabelFor(username);
  const remark = prompt('清空备注说明（可选）:');
  if (remark === null) return;
  if (!confirm('确认清空 ' + scope + ' 的 AList 回收站？此操作不可恢复！')) return;
  _recycleClearing = true;
  showRecycleClearOverlay(true, '正在准备清空 ' + scope + ' 的回收站...');
  const start = Date.now();
  const url = '/api/admin/alist-recycle/' + encodeURIComponent(username) + '/clear-stream?remark=' + encodeURIComponent(remark) + '&token=' + encodeURIComponent(adminToken);
  if (_recycleEs) { try { _recycleEs.close(); } catch (e) {} }
  const es = new EventSource(url);
  _recycleEs = es;
  let total = 0, done = 0, failed = 0, lastPhase = '正在处理...';
  const tick = () => updateRecycleClearOverlay(done, total, lastPhase, failed, Date.now() - start, false);
  es.addEventListener('total', (e) => { const d = JSON.parse(e.data); total = d.count || 0; tick(); });
  es.addEventListener('phase', (e) => { const d = JSON.parse(e.data); lastPhase = d.text || lastPhase; tick(); });
  es.addEventListener('progress', (e) => {
    const d = JSON.parse(e.data);
    done = d.done || 0; total = (d.total || total);
    lastPhase = '正在删除：' + (d.current || '');
    tick();
  });
  es.addEventListener('done', (e) => {
    const d = JSON.parse(e.data);
    done = d.count || 0; failed = d.failed || 0;
    updateRecycleClearOverlay(done, total, '清空完成', failed, Date.now() - start, true);
    showRecycleMsg((d.success ? '回收站已清空' : '操作完成') + '（删除 ' + done + ' 项' + (failed ? '，失败 ' + failed + ' 项' : '') + '）', d.success && failed === 0);
    cleanup();
  });
  es.addEventListener('error', (e) => {
    let msg = '操作失败';
    try { msg = JSON.parse(e.data).message || msg; } catch (_) {}
    updateRecycleClearOverlay(done, total, '出错：' + msg, failed, Date.now() - start, true);
    showRecycleMsg(msg, false);
    cleanup();
  });
  es.onerror = () => {
    if (!_recycleClearing) return;
    updateRecycleClearOverlay(done, total, '连接中断（可能已完成或网络异常）', failed, Date.now() - start, true);
    showRecycleMsg('清空连接中断（可能已完成或网络异常）', false);
    cleanup();
  };
  function cleanup() {
    _recycleClearing = false;
    if (_recycleEs) { try { _recycleEs.close(); } catch (e) {} _recycleEs = null; }
    loadRecycleBin(username);
    setTimeout(() => showRecycleClearOverlay(false), 1800);
  }
}
function showRecycleClearOverlay(show, msg) {
  let ov = document.getElementById('recycle-clear-overlay');
  if (!ov) {
    ov = document.createElement('div');
    ov.id = 'recycle-clear-overlay';
    ov.className = 'modal-ov';
    ov.style.cssText = 'display:none;z-index:2000';
    ov.innerHTML = '<div class="modal-box" style="max-width:480px;text-align:center">'
      + '<div class="rc-spinner" style="width:42px;height:42px;margin:0 auto 16px;border:4px solid #eee;border-top-color:#e74c3c;border-radius:50%;animation:rcspin 1s linear infinite"></div>'
      + '<div id="rc-phase" style="font-size:15px;color:#333;margin-bottom:12px;word-break:break-all">正在处理...</div>'
      + '<div style="height:10px;background:#f0f0f0;border-radius:6px;overflow:hidden;margin-bottom:8px"><div id="rc-bar" style="height:100%;width:0%;background:#e74c3c;transition:width .2s"></div></div>'
      + '<div style="display:flex;justify-content:space-between;font-size:13px;color:#666"><span id="rc-count">0 / 0</span><span id="rc-pct">0%</span></div>'
      + '<div id="rc-file" style="font-size:12px;color:#999;margin-top:8px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%"></div>'
      + '<div id="rc-elapsed" style="font-size:12px;color:#999;margin-top:4px"></div>'
      + '<div id="rc-failed" style="font-size:13px;color:#e67e22;margin-top:8px;display:none"></div>'
      + '</div>';
    document.body.appendChild(ov);
    const st = document.createElement('style');
    st.textContent = '@keyframes rcspin{to{transform:rotate(360deg)}}';
    document.head.appendChild(st);
  }
  ov.style.display = show ? 'flex' : 'none';
  if (show && msg) { const p = document.getElementById('rc-phase'); if (p) p.textContent = msg; }
}
function updateRecycleClearOverlay(done, total, phase, failed, elapsedMs, finished) {
  const ov = document.getElementById('recycle-clear-overlay'); if (!ov) return;
  const pct = total > 0 ? Math.min(100, Math.round(done * 100 / total)) : (finished ? 100 : 0);
  const ph = document.getElementById('rc-phase'); if (ph) ph.textContent = phase || '正在处理...';
  const bar = document.getElementById('rc-bar'); if (bar) bar.style.width = pct + '%';
  const cnt = document.getElementById('rc-count'); if (cnt) cnt.textContent = done + ' / ' + total;
  const pc = document.getElementById('rc-pct'); if (pc) pc.textContent = pct + '%';
  const el = document.getElementById('rc-elapsed'); if (el) el.textContent = '耗时 ' + Math.max(1, Math.round(elapsedMs / 1000)) + ' 秒';
  const fl = document.getElementById('rc-failed');
  if (fl) { if (failed > 0) { fl.style.display = 'block'; fl.textContent = '⚠ 失败 ' + failed + ' 项（详见服务端日志）'; } else { fl.style.display = 'none'; } }
  const sp = ov.querySelector('.rc-spinner'); if (sp) sp.style.animationPlayState = finished ? 'paused' : 'running';
}
async function restoreAlistFile(username, fileName, originalPath, recyclePath) {
  if (!confirm('确认将 "'+fileName+'" 还原回原位置？')) return;
  const r = await api('/api/admin/alist-recycle/' + encodeURIComponent(username) + '/restore', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({file_name: fileName, original_path: originalPath, recycle_path: recyclePath})
  });
  const d = await r.json();
  showRecycleMsg(d.success ? ('还原成功：' + (d.target_dir || '')) : (d.error||'还原失败'), d.success);
  if (d.success) loadRecycleBin();
}
async function deleteAlistFile(username, fileName, originalPath, recyclePath) {
  const remark = prompt('永久删除 "'+fileName+'"\n请输入备注说明（可选）:');
  if (remark === null) return;
  if (!confirm('确认永久删除 "'+fileName+'"？此操作不可恢复！')) return;
  const r = await api('/api/admin/alist-recycle/' + encodeURIComponent(username) + '/delete', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({file_name: fileName, original_path: originalPath, recycle_path: recyclePath, remark: remark})
  });
  const d = await r.json();
  showRecycleMsg(d.success ? '已永久删除' : (d.error||'删除失败'), d.success);
  if (d.success) loadRecycleBin();
}
async function editRecycleRemark(username, fileName, currentRemark, recyclePath) {
  const remark = prompt('编辑备注说明:', currentRemark);
  if (remark === null) return;
  const r = await api('/api/admin/alist-recycle/' + encodeURIComponent(username) + '/remark', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({file_name: fileName, remark: remark, recycle_path: recyclePath})
  });
  const d = await r.json();
  if (d.success) { showRecycleMsg('备注已更新', true); loadRecycleBin(); }
  else { showRecycleMsg('备注更新失败', false); }
}
async function setRecycleAutoCleanup(username) {
  username = username || getRecycleUsername();
  const scope = recycleScopeLabelFor(username);
  const days = $('recycle-auto-days').value;
  const r = await api('/api/admin/recycle-auto-cleanup/' + encodeURIComponent(username), {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({days: parseInt(days) || 0})
  });
  const d = await r.json();
  showRecycleMsg(d.success ? ('自动清理已设置 ' + scope + ': ' + (d.days||0) + '天') : '设置失败', d.success);
}
async function showRecycleDeleteLogs(username) {
  username = username || getRecycleUsername();
  const scope = recycleScopeLabelFor(username);
  const r = await api('/api/admin/alist-recycle-delete-logs/' + encodeURIComponent(username));
  const d = await r.json();
  if (!d.logs || !d.logs.length) { showRecycleMsg(scope + ' 无删除日志', true); return; }
  let html = '<div style="display:flex;justify-content:space-between;align-items:center;margin:0 0 16px;padding-right:52px"><h3 style="margin:0">回收站删除日志 - '+esc(scope)+'</h3><button onclick="clearRecycleDeleteLogs(\''+esc(username)+'\')" style="background:#e74c3c;color:#fff;border:none;padding:6px 16px;border-radius:6px;cursor:pointer;font-size:13px">清空日志</button></div><table style="width:100%;border-collapse:collapse;font-size:14px"><thead><tr style="background:#f5f5f5"><th style="padding:8px;white-space:nowrap">操作</th><th style="padding:8px;text-align:left;white-space:nowrap">文件名</th><th style="padding:8px;text-align:left;white-space:nowrap">原路径</th><th style="padding:8px;white-space:nowrap">大小</th><th style="padding:8px;white-space:nowrap">删除者</th><th style="padding:8px;white-space:nowrap">备注</th><th style="padding:8px;white-space:nowrap">删除时间</th><th style="padding:8px;white-space:nowrap">永久删除时间</th><th style="padding:8px;white-space:nowrap">还原时间</th></tr></thead><tbody>';
  d.logs.forEach(l => {
    html += '<tr style="border-bottom:1px solid #eee"><td style="padding:6px 8px;text-align:center"><span style="display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;background:'+((l.action==='还原')?'#e8f8f5':((l.action==='删除')?'#fff3cd':'#fdecea'))+';color:'+((l.action==='还原')?'#16a085':((l.action==='删除')?'#8a6d3b':'#c0392b'))+'">'+esc(l.action||'永久删除')+'</span></td><td style="padding:6px 8px;white-space:nowrap">'+esc(l.file_name)+'</td><td style="padding:6px 8px;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+esc(l.original_path||'-')+'</td><td style="padding:6px 8px;text-align:center">'+(l.file_size>1048576?(l.file_size/1048576).toFixed(1)+'MB':l.file_size>1024?(l.file_size/1024).toFixed(1)+'KB':l.file_size+'B')+'</td><td style="padding:6px 8px;text-align:center">'+esc(l.deleted_by||'-')+'</td><td style="padding:6px 8px;max-width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+esc(l.remark||'-')+'</td><td style="padding:6px 8px;white-space:nowrap">'+formatLoginTime(l.deleted_at)+'</td><td style="padding:6px 8px;white-space:nowrap">'+(l.permanent_deleted_at?formatLoginTime(l.permanent_deleted_at):'-')+'</td><td style="padding:6px 8px;white-space:nowrap">'+(l.restored_at?formatLoginTime(l.restored_at):'-')+'</td></tr>';
  });
  html += '</tbody></table>';
  const modal = document.createElement('div');
  modal.id = 'recycle-delete-log-modal';
  modal.className = 'modal-ov';
  modal.style.cssText = 'display:flex';
  modal.onclick = e => { if(e.target===modal) modal.remove(); };
  const box = document.createElement('div');
  box.id = 'recycle-delete-log-box';
  box.className = 'modal-box';
  box.style.cssText = 'max-width:900px';
  box.innerHTML = '<button onclick="document.getElementById(\'recycle-delete-log-modal\').remove()" class="modal-x">&times;</button>' + html;
  modal.appendChild(box);
  document.body.appendChild(modal);
}
function setRecycleDeleteLogContent(html) {
  const box = document.getElementById('recycle-delete-log-box');
  if (!box) return;
  box.innerHTML = '<button onclick="document.getElementById(\'recycle-delete-log-modal\').remove()" class="modal-x">&times;</button>' + html;
}
function showRecycleConfirmDialog(opts) {
  const {title, message, okText, cancelText, onOk, danger} = opts;
  const modal = document.createElement('div');
  modal.id = 'recycle-confirm-dialog';
  modal.className = 'modal-ov';
  modal.style.cssText = 'display:flex;z-index:2000';
  modal.innerHTML = '<div class="modal-box" style="max-width:420px">'
    + '<h4 style="margin:0 0 12px;color:' + (danger ? '#e74c3c' : '#1a73e8') + ';font-size:18px">' + esc(title) + '</h4>'
    + '<div style="color:#444;font-size:14px;line-height:1.6;margin-bottom:20px;white-space:pre-wrap">' + esc(message) + '</div>'
    + '<div style="display:flex;justify-content:flex-end;gap:10px">'
    + '<button id="rcd-cancel" class="btn-outline" style="padding:8px 18px;border-radius:6px;cursor:pointer;font-size:14px;background:#fff;border:1px solid #ddd;color:#555">' + esc(cancelText || '取消') + '</button>'
    + '<button id="rcd-ok" style="padding:8px 18px;border-radius:6px;cursor:pointer;font-size:14px;border:none;' + (danger ? 'background:#e74c3c;color:#fff' : 'background:#1a73e8;color:#fff') + '">' + esc(okText || '确定') + '</button>'
    + '</div></div>';
  document.body.appendChild(modal);
  const close = () => modal.remove();
  document.getElementById('rcd-cancel').onclick = close;
  document.getElementById('rcd-ok').onclick = () => { close(); onOk && onOk(); };
  modal.onclick = e => { if (e.target === modal) close(); };
}
async function clearRecycleDeleteLogs(username) {
  username = username || getRecycleUsername();
  const scope = recycleScopeLabelFor(username);
  const modal = document.getElementById('recycle-delete-log-modal');
  const rows = modal ? modal.querySelectorAll('tbody tr').length : 0;
  const countText = rows > 0 ? '（当前共 ' + rows + ' 条记录）' : '';
  showRecycleConfirmDialog({
    title: '确认清空删除日志',
    message: '确定要清空 ' + scope + ' 的回收站删除日志吗？' + countText + '\n此操作不可恢复，清空后可重新查询。',
    okText: '确定清空',
    cancelText: '取消',
    danger: true,
    onOk: async () => {
      setRecycleDeleteLogContent('<div style="display:flex;flex-direction:column;align-items:center;justify-content:center;padding:60px 20px;color:#666"><div class="rc-spinner" style="width:42px;height:42px;margin:0 auto 16px;border:4px solid #eee;border-top-color:#e74c3c;border-radius:50%;animation:rcspin 1s linear infinite"></div><div style="font-size:15px">正在清空删除日志...</div></div>');
      try {
        const r = await api('/api/admin/alist-recycle-delete-logs/' + encodeURIComponent(username), {method:'DELETE'});
        const d = await r.json();
        if (d.success) {
          setRecycleDeleteLogContent('<div style="text-align:center;padding:50px 20px"><div style="width:56px;height:56px;background:#27ae60;color:#fff;border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;font-size:28px">✓</div><h3 style="margin:0 0 8px;color:#219a52">清空成功</h3><p style="color:#666;margin:0 0 24px;font-size:14px">已清空 ' + scope + ' 的回收站删除日志</p><button onclick="document.getElementById(\'recycle-delete-log-modal\').remove()" style="padding:9px 24px;border:none;border-radius:8px;background:#1a73e8;color:#fff;font-size:14px;cursor:pointer">关闭</button></div>');
          showRecycleMsg('删除日志已清空', true);
        } else {
          setRecycleDeleteLogContent('<div style="text-align:center;padding:50px 20px"><div style="width:56px;height:56px;background:#e74c3c;color:#fff;border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;font-size:28px">✗</div><h3 style="margin:0 0 8px;color:#c0392b">清空失败</h3><p style="color:#666;margin:0 0 24px;font-size:14px">' + esc(d.message || '请稍后重试') + '</p><button onclick="showRecycleDeleteLogs(\'' + esc(username) + '\')" style="padding:9px 24px;border:none;border-radius:8px;background:#1a73e8;color:#fff;font-size:14px;cursor:pointer">重新加载</button></div>');
          showRecycleMsg('清空失败：' + (d.message || ''), false);
        }
      } catch (e) {
        setRecycleDeleteLogContent('<div style="text-align:center;padding:50px 20px"><div style="width:56px;height:56px;background:#e74c3c;color:#fff;border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;font-size:28px">✗</div><h3 style="margin:0 0 8px;color:#c0392b">请求失败</h3><p style="color:#666;margin:0 0 24px;font-size:14px">' + esc(e.message || '网络或服务器异常') + '</p><button onclick="showRecycleDeleteLogs(\'' + esc(username) + '\')" style="padding:9px 24px;border:none;border-radius:8px;background:#1a73e8;color:#fff;font-size:14px;cursor:pointer">重新加载</button></div>');
        showRecycleMsg('清空请求失败', false);
      }
    }
  });
}
</script>
</body>
</html>
"""


@app.route("/")
def web_admin():
    resp = make_response(render_template_string(ADMIN_HTML))
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp


# ============================================================
# Main / CLI
# ============================================================

def main():
    parser = argparse.ArgumentParser(description=f"AlistDisk Auth Server v{SERVER_VERSION}")
    parser.add_argument("--port", type=int, default=CONFIG.get("port", 9800))
    parser.add_argument("--host", default=CONFIG.get("host", "0.0.0.0"))
    parser.add_argument("--add-user", nargs=2, metavar=("USER", "PASS"), help="添加用户")
    parser.add_argument("--del-user", metavar="USER", help="删除用户")
    parser.add_argument("--list-users", action="store_true", help="列出所有用户")
    parser.add_argument("--set-password", nargs=2, metavar=("USER", "PASS"), help="修改密码")
    parser.add_argument("--sync-alist", action="store_true", help="从 AList 同步用户")
    parser.add_argument("--alist-token", metavar="TOKEN", help="指定 AList Token")
    args = parser.parse_args()

    init_db()

    if args.add_user:
        ok = create_user(args.add_user[0], args.add_user[1])
        if ok and CONFIG.get("alist_token"):
            push_to_alist(args.add_user[0], args.add_user[1])
        print(f"  {'OK' if ok else 'FAIL'}: 用户 '{args.add_user[0]}'")
        return
    if args.del_user:
        u = get_user(args.del_user)
        if u and u.get("alist_id"):
            alist_delete_user(u["alist_id"], username=args.del_user)
        delete_user_db(args.del_user)
        print(f"  OK: 已删除用户 '{args.del_user}'")
        return
    if args.set_password:
        set_user_password(args.set_password[0], args.set_password[1])
        u = get_user(args.set_password[0])
        if u and u.get("alist_id") and CONFIG.get("alist_token"):
            alist_update_user(u["alist_id"], args.set_password[0], password=args.set_password[1])
        print(f"  OK: 已更新用户 '{args.set_password[0]}' 的密码")
        return
    if args.list_users:
        for u in list_users():
            st = "启用" if u["active"] else "禁用"
            aid = f"alist_id={u['alist_id']}" if u.get("alist_id") else "无AList"
            print(f"  [{st}] {u['username']:15s}  {aid:15s}  path={u.get('alist_base_path','')}  最后登录={u['last_login'] or '-'}")
        return
    if args.sync_alist:
        token = args.alist_token or CONFIG.get("alist_token", "")
        if not token:
            print("  [!] 请先配置 AList Token: AuthServer.exe --sync-alist --alist-token TOKEN")
            return
        print("  [*] 正在从 AList 同步用户...")
        results, err = sync_from_alist(token=token)
        if err:
            print(f"  [!] 同步失败: {err}")
            return
        print(f"  [OK] 新增: {results['created']}  更新: {results['updated']}  跳过: {results['skipped']}")
        for d in results.get("details", []):
            print(f"       {d}")
        return

    alist_status = "已配置" if CONFIG.get("alist_token") else "未配置"
    admin_set = bool(CONFIG.get("alist_admin_user") and CONFIG.get("alist_admin_pass"))
    auto_refresh = "已启用 (管理员凭据已配置)" if admin_set else "未配置管理员凭据"

    print(f"""
  ╔══════════════════════════════════════╗
  ║   AlistDisk Auth Server v1.17.0       ║
  ║   AList 双向同步已启用              ║
  ╚══════════════════════════════════════╝

  监听地址 : http://{args.host}:{args.port}
  管理面板 : http://{args.host}:{args.port}/
  WebDAV   : {CONFIG['default_webdav_url']}
  AList    : {CONFIG.get('alist_url', '未配置')}  (Token: {alist_status})
  自动刷新 : {auto_refresh}
  数据库   : {DB_PATH}

  双向同步: 添加/修改/删除用户自动同步到 AList
  代理验证: 登录时本地密码不匹配自动尝试 AList 认证

  命令行:
    AuthServer.exe --add-user user pass
    AuthServer.exe --del-user user
    AuthServer.exe --set-password user newpass
    AuthServer.exe --list-users
    AuthServer.exe --sync-alist --alist-token TOKEN
""")
    # 启动 AList token 自动刷新
    alist_auto_init()
    # 启动回收站自动清理线程
    t_cleanup = threading.Thread(target=_recycle_auto_cleanup_loop, daemon=True, name="recycle-auto-cleanup")
    t_cleanup.start()
    logging.info("[回收站自动清理] 后台线程已启动 (每小时检查一次)")

    # 设置 ZoneMap 和 Attachments 策略（解决Z盘安全警告）
    try:
        import winreg as _winreg
        for dl in ["Z", "Y", "X", "W", "V"]:
            try:
                zone_key = _winreg.CreateKey(_winreg.HKEY_LOCAL_MACHINE,
                    rf"Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Ranges\AlistDisk_{dl}")
                _winreg.SetValueEx(zone_key, ":Range", 0, _winreg.REG_SZ, f"{dl}:")
                _winreg.SetValueEx(zone_key, "file", 0, _winreg.REG_DWORD, 2)
                _winreg.CloseKey(zone_key)
            except Exception:
                pass
        try:
            am_key = _winreg.CreateKey(_winreg.HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Policies\Attachments")
            _winreg.SetValueEx(am_key, "SaveZoneInformation", 0, _winreg.REG_DWORD, 1)
            _winreg.SetValueEx(am_key, "ScanWithAntiVirus", 0, _winreg.REG_DWORD, 1)
            _winreg.CloseKey(am_key)
        except Exception:
            pass
        try:
            assoc_key = _winreg.CreateKey(_winreg.HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Policies\Associations")
            _winreg.SetValueEx(assoc_key, "LowRiskFileTypes", 0, _winreg.REG_SZ,
                ".avi;.bat;.cmd;.com;.doc;.docx;.exe;.htm;.html;.jpg;.jpeg;.mp3;.mp4;.pdf;.png;.ppt;.pptx;.rar;.rtf;.txt;.wav;.xls;.xlsx;.zip;.7z;.csv;.gif;.bmp;.tif;.tiff;.wmv;.mov;.flv;.mkv;.psd;.dwg;.mpp;.vsd;.pub;.wps;.et;.dps")
            _winreg.CloseKey(assoc_key)
        except Exception:
            pass
        logging.info("[安全策略] ZoneMap 和 Attachments 已设置到 HKLM")
    except Exception as e:
        logging.warning(f"[安全策略] 设置失败: {e}")

    app.run(host=args.host, port=args.port, debug=False, threaded=True)


# ============================================================
# New Feature APIs
# ============================================================

# --- 审计日志 ---
def _audit(username, action, detail="", ip=""):
    try:
        conn = get_db()
        try:
            conn.execute("INSERT INTO audit_logs (username, action, detail, ip, created_at) VALUES (?,?,?,?,?)",
                          (username, action, detail, ip, datetime.now().isoformat()))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass

@app.route("/api/admin/audit-logs", methods=["GET"])
@require_admin
def admin_audit_logs():
    limit = min(int(request.args.get("limit", 100)), 500)
    offset = int(request.args.get("offset", 0))
    username = request.args.get("username", "").strip()
    action = request.args.get("action", "").strip()
    conn = get_db()
    try:
        where, params = [], []
        if username:
            where.append("username=?")
            params.append(username)
        if action:
            where.append("action=?")
            params.append(action)
        where_clause = (" WHERE " + " AND ".join(where)) if where else ""
        rows = conn.execute(
            f"SELECT * FROM audit_logs{where_clause} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [limit, offset]).fetchall()
        total = conn.execute(f"SELECT COUNT(*) FROM audit_logs{where_clause}", params).fetchone()[0]
        return jsonify({"logs": [dict(r) for r in rows], "total": total})
    finally:
        conn.close()

@app.route("/api/admin/audit-logs", methods=["DELETE"])
@require_admin
def admin_audit_logs_clear():
    conn = get_db()
    try:
        conn.execute("DELETE FROM audit_logs")
        conn.commit()
        return jsonify({"success": True, "deleted": "all"})
    finally:
        conn.close()

# --- 回收站 ---
@app.route("/api/auth/recycle-bin", methods=["GET"])
@require_auth
def client_recycle_bin_list():
    username = request.user.get("sub", "")
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM recycle_bin WHERE username=? ORDER BY deleted_at DESC LIMIT 100", (username,)).fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()

@app.route("/api/auth/recycle-bin", methods=["POST"])
@require_auth
def client_recycle_bin_add():
    username = request.user.get("sub", "")
    data = request.get_json(silent=True) or {}
    original_path = data.get("original_path", "")[:512]
    file_name = data.get("file_name", "")[:256]
    try:
        file_size = int(data.get("file_size", 0) or 0)
    except (ValueError, TypeError):
        file_size = 0
    is_dir = 1 if data.get("is_dir") else 0
    if not original_path or not file_name:
        return jsonify({"error": "缺少参数"}), 400
    conn = get_db()
    try:
        conn.execute("INSERT INTO recycle_bin (username,original_path,file_name,file_size,is_dir,deleted_at,deleted_by) VALUES (?,?,?,?,?,?,?)",
                      (username, original_path, file_name, file_size, is_dir, datetime.now().isoformat(), username))
        conn.commit()
        return jsonify({"success": True})
    finally:
        conn.close()

@app.route("/api/auth/recycle-bin/<int:item_id>", methods=["DELETE"])
@require_auth
def client_recycle_bin_delete(item_id):
    username = request.user.get("sub", "")
    conn = get_db()
    try:
        conn.execute("DELETE FROM recycle_bin WHERE id=? AND username=?", (item_id, username))
        conn.commit()
        return jsonify({"success": True})
    finally:
        conn.close()

def _get_recycle_dir(username):
    recycle_dir = CONFIG.get("alist_recycle_dir", "")
    if recycle_dir:
        return recycle_dir
    return "/公司文件/回收站"


def _scan_recycle_tree(base, token, recycle_dir):
    """递归遍历回收站目录树，返回 {完整路径: {name, path, size, modified, is_dir}}。
    以【完整路径】为 key（而非文件名），避免同名文件 / 嵌套目录互相覆盖导致
    recycle_path 串味、列表漏文件。AList 删除文件时保留原目录结构，需递归搜索。
    每个目录都要翻完所有分页，否则大量平铺文件会把子目录挤到分页深处而漏扫。"""
    result = {}
    stack = [recycle_dir]
    while stack:
        cur = stack.pop()
        page = 1
        while True:
            try:
                r = http_requests.post(f"{base}/api/fs/list",
                    json={"path": cur, "page": page, "per_page": 500, "refresh": True},
                    headers=_alist_headers(token), timeout=15)
                d = r.json()
            except Exception:
                break
            if d.get("code") != 200:
                break
            content = d.get("data", {}).get("content") or []
            for f in content:
                n = f.get("name", "")
                if not n or _is_temp_file(n):
                    continue
                vp = f.get("virtual_path") or f.get("path") or (cur + "/" + n)
                # 规范化：去掉可能的 trailing slash
                vp = vp.rstrip("/")
                if vp not in result:
                    result[vp] = {"name": n, "path": vp, "size": f.get("size", 0),
                                  "modified": f.get("modified", ""), "is_dir": f.get("is_dir", False)}
                if f.get("is_dir"):
                    stack.append(vp)
            if not d.get("data", {}).get("has_more"):
                break
            page += 1
            if page > 50:
                break

    # 汇总目录真实大小：把每个文件的大小累加到其所有已枚举的祖先目录，
    # 修复回收站里目录一律显示 0B 的问题（2026-10-28）
    for vp, info in result.items():
        if info.get("is_dir"):
            continue
        sz = info.get("size", 0) or 0
        if not sz:
            continue
        parent = vp.rsplit("/", 1)[0] if "/" in vp else ""
        while parent in result and parent.startswith(recycle_dir):
            result[parent]["size"] = (result[parent].get("size", 0) or 0) + sz
            if "/" not in parent:
                break
            parent = parent.rsplit("/", 1)[0]
    return result


def _original_path_to_alist_dir(username, original_path):
    """把客户端原始路径（如 Z:\\a\\b.txt）反推为 AList 父目录路径，用于还原回原位置。"""
    if not original_path:
        return ""
    if ":" in original_path and len(original_path) >= 2 and original_path[1] == ":":
        dl = original_path[0].upper()
        rest = original_path[3:].replace("\\", "/")
        try:
            user = get_user(username)
        except Exception:
            user = None
        # 优先用 user_drives 表，空则从 AList 角色路径推导生效盘符（与登录一致）
        try:
            user_drives = get_user_drives(username) or get_effective_user_drives(username, user)
        except Exception:
            user_drives = []
        drive_map = {sanitize_drive_letter(d.get("drive_letter", "")).rstrip(":").upper(): d for d in user_drives}
        di = drive_map.get(dl)
        if di:
            wp = di.get("webdav_path", "")
            alist_base = (user or {}).get("alist_base_path", "/公司文件") or "/公司文件"
            base_path = alist_base.rstrip("/") + ("/" + wp.lstrip("/") if wp else "")
            return base_path + (("/" + rest[:rest.rfind("/")]) if "/" in rest else "")
        # 回退：用户只有单个盘（users 表的 drive_letter + alist_base_path 即整盘根）
        if user:
            alist_base = user.get("alist_base_path", "") or ""
            if alist_base:
                return alist_base.rstrip("/") + (("/" + rest[:rest.rfind("/")]) if "/" in rest else "")
        return original_path
    if original_path.startswith("/"):
        if "/" in original_path[1:]:
            return original_path.rsplit("/", 1)[0]
        return "/"
    return original_path


_RB_SEG_HINT = {"k": None}


def _find_recycle_entity(alist_dir, file_name, max_try=5):
    """在 AList 回收站里定位被删文件的真实位置，找不到返回空串。

    回收站条目只有对应实体真实存在时才可还原；代理令牌失效回退“真实删除”时文件
    并不在回收站，若仍写索引，后台就会出现“有条目但还原 object not found”的假记录
    （2026-12-09 实测）。因此这里只认实体。
    """
    try:
        alist_ensure_token()
        token = CONFIG.get("alist_token", "")
        base = _alist_base()
        if not base or not token:
            return ""
        root = (CONFIG.get("alist_recycle_dir", "") or "/公司文件/回收站").rstrip("/")
        segs = [s for s in (alist_dir or "").strip("/").split("/") if s]
        if not segs:
            return ""
        # 回收站目标结构 = 回收站 / 盘根目录名 / 原相对路径 / 文件名。
        # 盘根目录名在 alist_dir 的哪一段未知，逐段试；命中后记住位置，后续优先复用。
        ks = []
        if _RB_SEG_HINT["k"] is not None and _RB_SEG_HINT["k"] < len(segs):
            ks.append(_RB_SEG_HINT["k"])
        for k in range(1, len(segs)):
            if k not in ks:
                ks.append(k)
        for k in ks[:max_try]:
            cand = root + "/" + "/".join(segs[k:] + [file_name])
            try:
                r = http_requests.post(f"{base}/api/fs/get", json={"path": cand},
                                       headers=_alist_headers(token), timeout=8)
                if r.json().get("code") == 200:
                    _RB_SEG_HINT["k"] = k
                    return cand
            except Exception:
                continue
        return ""
    except Exception:
        return ""


def _cleanup_stale_recycle_dirs(base, token, dir_path, depth=2):
    """目录还原后，清掉随父目录一起搬过来的“物理回收名”空目录（形如 name_20261210005849）。

    回收时目录重名会加时间戳后缀，这些空壳会跟着父目录一起回到个人盘，
    不清理就会在盘里留下莫名其妙的 xxx_20261210005849 目录（2026-12-10）。
    """
    try:
        d = http_requests.post(f"{base}/api/fs/list",
            json={"path": dir_path, "page": 1, "per_page": 0, "refresh": True},
            headers=_alist_headers(token), timeout=20).json()
        items = (d.get("data") or {}).get("content") or []
    except Exception:
        return
    for it in items:
        nm = it.get("name") or ""
        if not it.get("is_dir"):
            continue
        if re.search(r"_(\d{14})$", nm) and not it.get("size"):
            try:
                http_requests.post(f"{base}/api/fs/remove",
                    json={"dir": dir_path, "names": [nm]},
                    headers=_alist_headers(token), timeout=20)
            except Exception:
                pass
        elif depth > 1:
            _cleanup_stale_recycle_dirs(base, token, f"{dir_path.rstrip('/')}/{nm}", depth - 1)


def _alist_ensure_dir_tree(base, token, dir_path):
    """逐级确保目录存在（AList mkdir 只建一层，目录还原到多层子目录时需要）。"""
    if not dir_path or dir_path == "/":
        return
    parts = [p for p in dir_path.strip("/").split("/") if p]
    cur = ""
    for p in parts:
        cur = cur + "/" + p
        try:
            http_requests.post(f"{base}/api/fs/mkdir",
                json={"path": cur},
                headers=_alist_headers(token), timeout=15)
        except Exception:
            pass


def _alist_ensure_dir(base, token, dir_path):
    """确保 AList 目录存在（不存在则创建），幂等。"""
    if not dir_path or dir_path == "/":
        return
    try:
        http_requests.post(f"{base}/api/fs/mkdir",
            json={"path": dir_path},
            headers=_alist_headers(token), timeout=15)
    except Exception:
        pass


def _purge_old_file_logs(days=90, batch=500):
    """按保留天数分批清理 file_logs（默认保留 90 天），防止表无限膨胀拖慢查询。
    每批 commit + 短暂 sleep 让出写锁，避免清理本身再引发 database is locked。"""
    try:
        from datetime import timedelta as _td
        cutoff = (datetime.now() - _td(days=days)).isoformat(timespec="seconds")
    except Exception:
        return 0
    conn = get_db()
    removed = 0
    try:
        while True:
            cur = conn.execute(
                "DELETE FROM file_logs WHERE rowid IN "
                "(SELECT rowid FROM file_logs WHERE created_at < ? LIMIT ?)",
                (cutoff, batch))
            if cur.rowcount == 0:
                break
            conn.commit()
            removed += cur.rowcount
            time.sleep(0.05)
    except sqlite3.OperationalError as e:
        if "locked" in str(e):
            _note_db_lock("purge-file-logs")
        logging.warning(f"[FileLog] 保留期清理中断(已删{removed}条): {e}")
    finally:
        conn.close()
    if removed:
        logging.info(f"[FileLog] 保留期清理: 删除 {removed} 条 {days} 天前的日志")
    return removed


def _recycle_auto_cleanup_loop():
    import time as _time
    while True:
        _time.sleep(3600)
        try:
            _purge_old_file_logs()
        except Exception:
            pass
        try:
            alist_ensure_token()
            token = CONFIG.get("alist_token", "")
            base = _alist_base()
            if base and token:
                for _uname in list_users():
                    _udir = _get_recycle_dir(_uname.get("username", ""))
                    try:
                        r = http_requests.post(f"{base}/api/fs/list",
                            json={"path": _udir, "page": 1, "per_page": 200},
                            headers=_alist_headers(token), timeout=15)
                        d = r.json()
                        if d.get("code") != 200:
                            continue
                        content = d.get("data", {}).get("content") or []
                        tmp_names = [f["name"] for f in content if _is_temp_file(f["name"])]
                        if tmp_names:
                            _alist_temp_disable_recycle(base, token)
                            try:
                                http_requests.post(f"{base}/api/fs/remove",
                                    json={"dir": _udir, "names": tmp_names},
                                    headers=_alist_headers(token), timeout=30)
                                logging.info(f"[回收站自动清理] 清理临时文件: {tmp_names}")
                            finally:
                                _alist_temp_disable_recycle(base, token, restore=True)
                    except Exception:
                        pass
        except Exception:
            pass
        try:
            conn = get_db()
            try:
                rows = conn.execute("SELECT DISTINCT username FROM recycle_bin WHERE file_name='__auto_cleanup__' AND remark LIKE '%days%'").fetchall()
            finally:
                conn.close()
            for (username,) in rows:
                try:
                    conn = get_db()
                    try:
                        cfg_row = conn.execute("SELECT remark FROM recycle_bin WHERE username=? AND file_name='__auto_cleanup__'", (username,)).fetchone()
                    finally:
                        conn.close()
                    if not cfg_row:
                        continue
                    import json as _json
                    cfg = _json.loads(cfg_row[0])
                    days = cfg.get("days", 0)
                    if days <= 0:
                        continue
                    alist_ensure_token()
                    token = CONFIG.get("alist_token", "")
                    base = _alist_base()
                    if not base or not token:
                        continue
                    recycle_dir = _get_recycle_dir(username)
                    now = datetime.now()
                    cutoff = now - __import__("datetime").timedelta(days=days)
                    conn = get_db()
                    try:
                        expired_rows = conn.execute(
                            "SELECT id, file_name, original_path, file_size, deleted_by, deleted_at FROM recycle_bin "
                            "WHERE username=? AND file_name != '__auto_cleanup__' AND deleted_at < ?",
                            (username, cutoff.isoformat())).fetchall()
                    finally:
                        conn.close()
                    if not expired_rows:
                        continue
                    expired_names = []
                    conn = get_db()
                    try:
                        for row in expired_rows:
                            rb_id, fn, orig_path, fsize, deleted_by, deleted_at = row
                            expired_names.append(fn)
                            conn.execute("INSERT INTO recycle_delete_logs (username,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                (username, fn, orig_path, fsize, deleted_by or username, f"自动清理(超过{days}天)", deleted_at or "", datetime.now().isoformat(), "自动清理", ""))
                            conn.execute("DELETE FROM recycle_bin WHERE id=?", (rb_id,))
                        conn.commit()
                    finally:
                        conn.close()
                    _alist_temp_disable_recycle(base, token)
                    try:
                        http_requests.post(f"{base}/api/fs/remove",
                            json={"dir": recycle_dir, "names": expired_names},
                            headers=_alist_headers(token), timeout=30)
                    finally:
                        _alist_temp_disable_recycle(base, token, restore=True)
                    logging.info(f"[回收站自动清理] 用户 {username} 清理了 {len(expired_names)} 个过期文件 (>{days}天)")
                except Exception as e:
                    logging.warning(f"[回收站自动清理] 用户 {username} 清理失败: {e}")
        except Exception as e:
            logging.warning(f"[回收站自动清理] 循环异常: {e}")


def _alist_temp_disable_recycle(base, token, restore=False):
    if not hasattr(_alist_temp_disable_recycle, '_orig_rbps'):
        _alist_temp_disable_recycle._orig_rbps = {}
    try:
        r = http_requests.get(f"{base}/api/admin/storage/list", headers=_alist_headers(token), timeout=10)
        storages = r.json().get("data", {}).get("content", [])
        for s in storages:
            sid = s.get("id")
            addition = json.loads(s.get("addition", "{}"))
            rbp = addition.get("recycle_bin_path", "")
            if restore:
                if rbp == "delete permanently" and sid in _alist_temp_disable_recycle._orig_rbps:
                    addition["recycle_bin_path"] = _alist_temp_disable_recycle._orig_rbps.pop(sid)
                else:
                    continue
            else:
                if rbp and rbp != "delete permanently":
                    _alist_temp_disable_recycle._orig_rbps[sid] = rbp
                    addition["recycle_bin_path"] = "delete permanently"
                else:
                    continue
            s["addition"] = json.dumps(addition, ensure_ascii=False)
            http_requests.post(f"{base}/api/admin/storage/update", json=s, headers=_alist_headers(token), timeout=10)
    except Exception:
        pass


def _drive_root_belongs_to_user(root, user_drives):
    """判断回收路径中的「盘根名」是否属于该用户的某个盘。"""
    if not root or not user_drives:
        return False
    for d in user_drives:
        wp = (d.get("webdav_path", "") or "").rstrip("/")
        last = wp.split("/")[-1] if wp else ""
        if last == root or (d.get("label", "") or "") == root:
            return True
    return False


def _recycle_path_to_alist_dir(recycle_path, username):
    """从回收站【物理路径】反推原 AList 父目录（当 recycle_bin.alist_dir 缺失时兜底）。

    组织删除的路径结构：<recycle_dir>/<盘根名>/<相对路径>
    其中 <盘根名> = 该盘 mount_alist_path 的最后一段。通过匹配用户的盘，
    还原出 <该盘 mount 路径>/<相对路径> 的父目录，确保还原回到正确位置。
    """
    if not recycle_path:
        return ""
    recycle_dir = (CONFIG.get("alist_recycle_dir", "") or "/公司文件/回收站").rstrip("/")
    if not recycle_path.startswith(recycle_dir + "/"):
        return ""
    rel = recycle_path[len(recycle_dir):].lstrip("/")
    parts = rel.split("/")
    if len(parts) < 2:
        return ""
    root = parts[0]
    rest = "/".join(parts[1:-1])  # 相对路径的目录部分
    try:
        u = get_user(username)
        drives = get_user_drives(username) or get_effective_user_drives(username, u)
    except Exception:
        drives = []
    for d in drives:
        wp = (d.get("webdav_path", "") or "").rstrip("/")
        last = wp.split("/")[-1] if wp else ""
        if last == root or (d.get("label", "") or "") == root:
            mount = (u or {}).get("alist_base_path", "").rstrip("/") + (wp if wp else "")
            return (mount + "/" + rest).rstrip("/") if rest else mount
    return ""


@app.route("/api/admin/alist-recycle/<username>", methods=["GET"])
@require_admin
def admin_alist_recycle_list(username):
    # 空用户名 / all / * 表示查看全部用户
    if not username or username in ("all", "*"):
        username = ""
    alist_ensure_token()
    token = CONFIG.get("alist_token", "")
    base = _alist_base()
    conn = get_db()
    try:
        recycle_dir = (CONFIG.get("alist_recycle_dir", "") or "/公司文件/回收站").rstrip("/")

        # 1) 物理回收站目录树（按完整路径索引）—— 以真实存在为准
        folder_map = {}
        if base and token:
            try:
                folder_map = _scan_recycle_tree(base, token, recycle_dir)
            except Exception:
                folder_map = {}

        # 2) DB 归属记录（回收路径优先）
        if username:
            db_rows = conn.execute(
                "SELECT username, original_path, file_name, file_size, is_dir, deleted_at, deleted_by, remark, alist_dir, recycle_path, id "
                "FROM recycle_bin WHERE username=? AND file_name != ? ORDER BY deleted_at DESC",
                (username, "__auto_cleanup__")
            ).fetchall()
        else:
            db_rows = conn.execute(
                "SELECT username, original_path, file_name, file_size, is_dir, deleted_at, deleted_by, remark, alist_dir, recycle_path, id "
                "FROM recycle_bin WHERE file_name != ? ORDER BY deleted_at DESC LIMIT 2000",
                ("__auto_cleanup__",)
            ).fetchall()

        # 过滤已有 DB 记录中的缓存文件（兼容修复前已写入的噪音数据）
        db_rows = [r for r in db_rows if not _is_temp_file(r[2])]

        # 自愈：登记了 recycle_path 但回收站里物理已经不存在的行，直接销账。
        # 否则列表会挂着点不动的幽灵条目（删除/还原都报 400），账和实物对不上（2026-12-10）
        if folder_map and db_rows:
            _dead_ids = []
            for r in db_rows:
                _rp = (r[9] or "").rstrip("/")
                if _rp and _rp not in folder_map:
                    _dead_ids.append(r[10])
            if _dead_ids:
                try:
                    conn.executemany("DELETE FROM recycle_bin WHERE id=?", [(i,) for i in _dead_ids])
                    conn.commit()
                except Exception:
                    pass
                db_rows = [r for r in db_rows if r[10] not in set(_dead_ids)]

        # 索引：recycle_path 精确匹配 > (alist_dir,file_name) > file_name 兜底
        db_by_recycle_path = {}
        db_by_path = {}
        db_by_name = {}
        for r in db_rows:
            fn = r[2]
            ad = (r[8] or "").rstrip("/")
            rp = (r[9] or "").rstrip("/")
            if rp:
                db_by_recycle_path[rp] = r
            if ad:
                db_by_path[ad + "/" + fn] = r
            # 同名取信息最完整的一条：有 recycle_path > 有 alist_dir > 有 remark > 最新
            if fn not in db_by_name:
                db_by_name[fn] = r
            else:
                cur = db_by_name[fn]
                def _score(row):
                    return (
                        bool(row[9] and row[9].strip()),
                        bool(row[8] and row[8].strip()),
                        bool(row[7] and row[7].strip()),
                        row[5] or "",
                    )
                if _score(r) > _score(cur):
                    db_by_name[fn] = r

        # 记录已被物理文件消耗的 DB 行，避免 DB-only 再重复输出
        consumed_db_ids = set()

        # 特定用户视图：准备其盘根名集合，用于归属无 DB 记录的物理文件
        user_drives = []
        if username:
            try:
                u = get_user(username)
                user_drives = get_user_drives(username) or get_effective_user_drives(username, u)
            except Exception:
                user_drives = []

        files = []
        seen_paths = set()

        # 3) 物理文件优先（真实存在的才可靠）
        for vp, finfo in folder_map.items():
            if vp in seen_paths:
                continue
            seen_paths.add(vp)
            fn = finfo["name"]
            # 跳过回收站组织目录：/回收站/<盘根名> 这种第一层中间目录不是用户删除的
            if finfo.get("is_dir"):
                seg = vp[len(recycle_dir):].lstrip("/")
                if seg and "/" not in seg:
                    continue
            # 先用 recycle_path 精确匹配
            db = db_by_recycle_path.get(vp)
            if not db and fn:
                db = db_by_path.get(vp)
            if not db and fn:
                db = db_by_name.get(fn)
            if db:
                consumed_db_ids.add(id(db))
            if username:
                owner = db[0] if db else None
                if owner and owner != username:
                    continue  # 属于其他用户，特定视图跳过
                if not db:
                    # 无 DB 记录时，先用 file_logs 反查是否确实由该用户删除
                    owner = _resolve_recycle_owner(username, fn, conn)
                    if not owner:
                        # file_logs 也无记录，再兜底按盘根目录归属判断
                        seg = vp[len(recycle_dir):].lstrip("/")
                        root = seg.split("/")[0] if seg else ""
                        if not _drive_root_belongs_to_user(root, user_drives):
                            continue
                        owner = username
            else:
                # 全部视图：优先 DB，再 file_logs 兜底，仍无则标记“未记录”
                owner = db[0] if db else (_resolve_recycle_owner("", fn, conn) or "未记录")
            files.append({
                "name": fn,
                "size": finfo.get("size", 0),
                "is_dir": finfo.get("is_dir", False),
                "modified": (db[5] if db else "") or finfo.get("modified", ""),
                "original_path": (db[1] if db else recycle_dir),
                "owner": owner or "未记录",
                "deleted_by": (db[6] if db else (owner or "")),
                "remark": (db[7] if db else ""),
                "in_folder": True,
                "recycle_path": vp,
            })

        # 4) 仅 DB 记录但物理文件已不在回收树（被外部还原/删除）——仍展示，in_folder=False
        for r in db_rows:
            if id(r) in consumed_db_ids:
                continue
            fn = r[2]
            ad = (r[8] or "").rstrip("/")
            rp = (r[9] or "").rstrip("/")
            vp = rp or (ad + "/" + fn if ad else None)
            if vp and vp in seen_paths:
                continue
            if not vp and any(f["name"] == fn for f in files):
                continue
            files.append({
                "name": fn,
                "size": (r[3] or 0),
                "is_dir": bool(r[4]),
                "modified": r[5] or "",
                "original_path": r[1] or recycle_dir,
                "owner": r[0] or "未记录",
                "deleted_by": r[6] or (r[0] or ""),
                "remark": r[7] or "",
                "in_folder": False,
                "recycle_path": rp or "",
            })

        # 按时间倒序（物理用 modified，DB-only 用 deleted_at 已填进 modified）
        def _ts(f):
            m = f.get("modified") or ""
            return m
        files.sort(key=_ts, reverse=True)

        return jsonify({"files": files})
    except Exception as e:
        return jsonify({"files": [], "error": str(e)})
    finally:
        conn.close()


def _resolve_recycle_owner(username, file_name, conn=None):
    """根据文件名反查真实归属用户。
    - username 为空/all：取任意用户最近一条 recycle_bin/file_logs 记录。
    - username 为具体用户：只在该用户记录中查找；命中返回 username，未命中返回 None。
    优先 recycle_bin 已有归属，缺失时 fallback 到 file_logs 删除日志。"""
    local_conn = False
    if conn is None:
        conn = get_db()
        local_conn = True
    try:
        if username and username not in ("all", "*"):
            row = conn.execute(
                "SELECT username FROM recycle_bin WHERE username=? AND file_name=? ORDER BY deleted_at DESC LIMIT 1",
                (username, file_name)
            ).fetchone()
            if row:
                return row[0]
            row = conn.execute(
                "SELECT username FROM file_logs WHERE username=? AND event_type='删除' "
                "AND (path LIKE ? OR path LIKE ?) AND julianday(created_at) >= julianday('now','localtime','-30 days') "
                "ORDER BY created_at DESC LIMIT 1",
                (username, "%/" + file_name, "%\\" + file_name)
            ).fetchone()
            return row[0] if row else None
        # 全部视图：优先 recycle_bin，再 file_logs
        row = conn.execute(
            "SELECT username FROM recycle_bin WHERE file_name=? ORDER BY deleted_at DESC LIMIT 1",
            (file_name,)
        ).fetchone()
        if row:
            return row[0]
        row = conn.execute(
            "SELECT username FROM file_logs WHERE event_type='删除' "
            "AND (path LIKE ? OR path LIKE ?) AND julianday(created_at) >= julianday('now','localtime','-30 days') "
            "ORDER BY created_at DESC LIMIT 1",
            ("%/" + file_name, "%\\" + file_name)
        ).fetchone()
        return row[0] if row else None
    finally:
        if local_conn:
            conn.close()


def _log_admin_file_event(username, event_type, path, is_dir=0, file_size=0):
    """后台动作（还原 / 永久删除）也写入文件操作日志。

    否则文件操作日志只有客户端行为，“这个文件怎么又回来了/怎么彻底没了”查不到人，
    日志与回收站两边对不上（2026-12-09）。
    """
    if not username or not path:
        return
    try:
        conn = get_db()
        raw = "|".join([username, event_type, path, "", str(int(is_dir)),
                        str(int(file_size or 0)), str(int(time.time()))])
        eid = hashlib.md5(raw.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO file_logs (username,event_type,path,dest_path,is_dir,file_size,drive_letter,created_at,event_id) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (username, event_type, path, "", int(is_dir), int(file_size or 0), "",
             datetime.now().isoformat(), eid))
        conn.commit()
        conn.close()
    except Exception as e:
        logging.warning(f"[FileLog] {event_type} 记录失败: {e}")


@app.route("/api/admin/alist-recycle/<username>/restore", methods=["POST"])
@require_admin
def admin_alist_recycle_restore(username):
    data = request.get_json(silent=True) or {}
    file_name = data.get("file_name", "").strip()
    recycle_path = data.get("recycle_path", "").strip()
    original_path = data.get("original_path", "").strip()
    if not file_name:
        return jsonify({"error": "缺少文件名"}), 400
    username = _resolve_recycle_owner(username, file_name)
    alist_ensure_token()
    token = CONFIG.get("alist_token", "")
    base = _alist_base()
    if not base or not token:
        return jsonify({"error": "AList 未配置"}), 400
    recycle_dir = CONFIG.get("alist_recycle_dir", "") or "/公司文件/回收站"
    try:
        # 回收站源位置（可能嵌套）
        if recycle_path:
            src_dir = recycle_path.rsplit("/", 1)[0] if "/" in recycle_path else recycle_dir
            src_name = recycle_path.rsplit("/", 1)[-1]
        else:
            src_dir = recycle_dir
            src_name = file_name
        # 还原目标：尽量回到原位置
        target_dir = (data.get("target_dir", "") or "").strip()
        _rb_is_dir = 0
        _rb_size = 0
        # 类型/大小与是否指定 target_dir 无关，先单独查一次：
        # 目录还原要靠它决定是否把子项一起还回去（2026-12-10）
        try:
            rc0 = get_db()
            if recycle_path:
                _r0 = rc0.execute(
                    "SELECT is_dir, file_size FROM recycle_bin WHERE username=? AND file_name=? AND recycle_path=? "
                    "ORDER BY deleted_at DESC LIMIT 1",
                    (username, file_name, recycle_path)).fetchone()
            else:
                _r0 = rc0.execute(
                    "SELECT is_dir, file_size FROM recycle_bin WHERE username=? AND file_name=? "
                    "ORDER BY deleted_at DESC LIMIT 1",
                    (username, file_name)).fetchone()
            rc0.close()
            if _r0:
                _rb_is_dir = int(_r0["is_dir"] or 0)
                _rb_size = int(_r0["file_size"] or 0)
        except Exception:
            pass
        if not target_dir:
            # 1) 优先用回收时记录的原 AList 父目录，避免 user_drives 未落库导致还原错位
            try:
                rc = get_db()
                if recycle_path:
                    row = rc.execute(
                        "SELECT alist_dir, is_dir, file_size FROM recycle_bin WHERE username=? AND file_name=? AND recycle_path=? "
                        "ORDER BY deleted_at DESC LIMIT 1",
                        (username, file_name, recycle_path)).fetchone()
                else:
                    row = rc.execute(
                        "SELECT alist_dir, is_dir, file_size FROM recycle_bin WHERE username=? AND file_name=? "
                        "ORDER BY deleted_at DESC LIMIT 1",
                        (username, file_name)).fetchone()
                rc.close()
                if row:
                    if row["alist_dir"]:
                        target_dir = row["alist_dir"]
                    _rb_is_dir = int(row["is_dir"] or 0)
                    _rb_size = int(row["file_size"] or 0)
            except Exception:
                pass
        if not target_dir:
            # 2) alist_dir 缺失时，从回收站物理路径反推原目录（组织删除结构可回收）
            target_dir = _recycle_path_to_alist_dir(recycle_path, username)
        if not target_dir:
            # 3) 再退一步：用原始客户端路径反推
            target_dir = _original_path_to_alist_dir(username, original_path)
        if not target_dir:
            target_dir = recycle_dir.replace("/回收站", "") or "/公司文件"
        # DB 里没有这条记录时（回收站物理目录被当作条目展示），用 AList 实际类型兜底判断目录
        if not _rb_is_dir:
            try:
                _gi0 = http_requests.post(f"{base}/api/fs/get",
                    json={"path": f"{src_dir.rstrip('/')}/{src_name}"},
                    headers=_alist_headers(token), timeout=15).json()
                if _gi0.get("code") == 200 and (_gi0.get("data") or {}).get("is_dir"):
                    _rb_is_dir = 1
            except Exception:
                pass
        _alist_ensure_dir(base, token, target_dir)
        r = http_requests.post(f"{base}/api/fs/move",
            json={"src_dir": src_dir, "dst_dir": target_dir, "names": [src_name]},
            headers=_alist_headers(token), timeout=30)
        d = r.json()
        if d.get("code") != 200:
            return jsonify({"error": f"还原失败: {d.get('message', '未知错误')}"}), 400
        # 目录回收时物理名带时间戳后缀（如 _D54_20261210002614），
        # 移动回原目录后必须改回原名，否则还回去的目录名是错的（2026-12-10）
        moved_name = src_name
        want_name = file_name or src_name
        if want_name and moved_name != want_name:
            try:
                rn = http_requests.post(f"{base}/api/fs/rename",
                    json={"path": f"{target_dir.rstrip('/')}/{moved_name}", "name": want_name},
                    headers=_alist_headers(token), timeout=20)
                if rn.json().get("code") == 200:
                    moved_name = want_name
                else:
                    logging.warning(f"[回收站还原] 改回原名失败（保留物理名 {moved_name}）: {rn.json().get('message', '')}")
            except Exception as _re:
                logging.warning(f"[回收站还原] 改回原名异常: {_re}")
        # 目录还原：rclone 删目录时子文件是一个个单独进回收站的（各自一条记录），
        # 只把目录本身搬回去会得到一个空壳，所以要把属于该目录的条目一起还回去（2026-12-10）。
        _child_restored = 0
        _child_failed = []
        if _rb_is_dir:
            _restored_dir = f"{target_dir.rstrip('/')}/{moved_name}"
            _orig_prefix = norm_win_path(original_path or "").rstrip("\\/")
            _kids = []
            if _orig_prefix:
                try:
                    cn = get_db()
                    _kids = cn.execute(
                        "SELECT id, file_name, original_path, recycle_path, file_size, is_dir FROM recycle_bin "
                        "WHERE username=? AND original_path LIKE ? AND recycle_path != ''",
                        (username, _orig_prefix + "\\%")).fetchall()
                    cn.close()
                except Exception:
                    _kids = []
            for k in _kids:
                _op = norm_win_path(k["original_path"] or "")
                if not _op.startswith(_orig_prefix + "\\"):
                    continue
                _rel = _op[len(_orig_prefix) + 1:]
                if not _rel:
                    continue
                _sub = "/".join(_rel.split("\\")[:-1]).strip("/")
                _dst_dir = (_restored_dir + "/" + _sub).rstrip("/") if _sub else _restored_dir
                _src = k["recycle_path"]
                if "/" in _src:
                    _src_dir, _src_name = _src.rsplit("/", 1)
                else:
                    _src_dir, _src_name = recycle_dir, _src
                _alist_ensure_dir_tree(base, token, _dst_dir)
                try:
                    r3 = http_requests.post(f"{base}/api/fs/move",
                        json={"src_dir": _src_dir, "dst_dir": _dst_dir, "names": [_src_name]},
                        headers=_alist_headers(token), timeout=30)
                    if r3.json().get("code") == 200:
                        _child_restored += 1
                        # 子目录的物理名同样带时间戳后缀，搬回去后要改回原名
                        if _src_name != k["file_name"]:
                            try:
                                http_requests.post(f"{base}/api/fs/rename",
                                    json={"path": f"{_dst_dir.rstrip('/')}/{_src_name}", "name": k["file_name"]},
                                    headers=_alist_headers(token), timeout=20)
                            except Exception:
                                pass
                        try:
                            c3 = get_db()
                            c3.execute("DELETE FROM recycle_bin WHERE id=?", (k["id"],))
                            c3.commit()
                            c3.close()
                        except Exception:
                            pass
                        try:
                            _log_admin_file_event(username, "还原", (k["original_path"] or f"{_dst_dir}/{k['file_name']}"),
                                                  is_dir=int(k["is_dir"] or 0), file_size=k["file_size"] or 0)
                        except Exception:
                            pass
                    else:
                        # 源已随父目录整体还原（不在回收站里了）：内容其实已经回到个人盘，
                        # 这种情况必须把 DB 行清掉并记一条“还原”，否则回收站永远显示“账已还、物还在”（2026-12-10）
                        _gone = False
                        try:
                            _gx = http_requests.post(f"{base}/api/fs/get",
                                json={"path": _src},
                                headers=_alist_headers(token), timeout=15).json()
                            _gone = (_gx.get("code") != 200)
                        except Exception:
                            _gone = False
                        if _gone:
                            _child_restored += 1
                            try:
                                c4 = get_db()
                                c4.execute("DELETE FROM recycle_bin WHERE id=?", (k["id"],))
                                c4.commit()
                                c4.close()
                            except Exception:
                                pass
                            try:
                                _log_admin_file_event(username, "还原", (k["original_path"] or f"{_dst_dir}/{k['file_name']}"),
                                                      is_dir=int(k["is_dir"] or 0), file_size=k["file_size"] or 0)
                            except Exception:
                                pass
                        else:
                            _child_failed.append(k["file_name"])
                except Exception:
                    _child_failed.append(k["file_name"])
            # 清掉随目录一起搬回去的回收空壳目录（xxx_20261210005849 这种）
            try:
                _cleanup_stale_recycle_dirs(base, token, _restored_dir)
            except Exception:
                pass
            # 回收时目录改名留下的空壳（_S59_20261210010421 这种）：物理空目录和账目一起清掉，
            # 否则回收站里会永远挂着一条“已还原目录的空壳”，账实不符（2026-12-10）
            try:
                c5 = get_db()
                _shells = c5.execute(
                    "SELECT id, recycle_path FROM recycle_bin WHERE username=? AND original_path=?"
                    " AND NOT (file_name=? AND recycle_path=?)",
                    (username, norm_win_path(original_path), file_name, recycle_path or "")).fetchall()
                for _sh in _shells:
                    _nm = (_sh["recycle_path"] or "").rstrip("/").split("/")[-1]
                    try:
                        _ls5 = http_requests.post(f"{base}/api/fs/list",
                            json={"path": _sh["recycle_path"], "page": 1, "per_page": 0, "refresh": True},
                            headers=_alist_headers(token), timeout=20).json()
                        if not ((_ls5.get("data") or {}).get("content") or []):
                            http_requests.post(f"{base}/api/fs/remove",
                                json={"dir": src_dir, "names": [_nm]},
                                headers=_alist_headers(token), timeout=20)
                    except Exception:
                        pass
                    c5.execute("DELETE FROM recycle_bin WHERE id=?", (_sh["id"],))
                c5.commit()
                c5.close()
            except Exception:
                pass
        try:
            conn = get_db()
            if recycle_path:
                conn.execute(
                    "DELETE FROM recycle_bin WHERE username=? AND file_name=? AND recycle_path=?",
                    (username, file_name, recycle_path))
            else:
                conn.execute("DELETE FROM recycle_bin WHERE username=? AND file_name=?", (username, file_name))
            conn.commit()
            conn.close()
        except Exception:
            pass
        # 还原成功后刷新 AList 原目录缓存，确保客户端挂载盘尽快复现文件
        try:
            http_requests.post(f"{base}/api/admin/refresh",
                json={"path": target_dir},
                headers=_alist_headers(token), timeout=20)
        except Exception:
            pass
        # 还原动作也留痕：文件日志里能看到“谁把哪个文件/目录从回收站还原回去了”
        try:
            # 统一记成盘符路径（Z:\xxx），与客户端上报的路径、回收站登记一致，便于正着对账
            _log_path = original_path or ((target_dir.rstrip("/") + "/" + moved_name) if moved_name else file_name)
            _log_admin_file_event(username, "还原", _log_path,
                                  is_dir=_rb_is_dir, file_size=_rb_size)
        except Exception:
            pass
        # 还原动作也进“删除日志”台账，后台能看到“已还原”（2026-12-10）
        try:
            _c6 = get_db()
            _c6.execute(
                "INSERT INTO recycle_delete_logs (username,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (username, file_name, _log_path, int(_rb_size or 0), username, "后台还原",
                 datetime.now().isoformat(), "", "还原", datetime.now().isoformat()))
            _c6.commit()
            _c6.close()
        except Exception:
            pass
        return jsonify({"success": True,
                        "message": f"已还原到 {target_dir.rstrip('/')}/{moved_name}"
                                   + (f"（含子项 {_child_restored} 个" + (f"，失败 {len(_child_failed)} 个" if _child_failed else "") + "）" if _rb_is_dir else ""),
                        "target_dir": target_dir,
                        "restored_name": moved_name,
                        "child_restored": _child_restored,
                        "child_failed": _child_failed})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/admin/alist-recycle/<username>/delete", methods=["POST"])
@require_admin
def admin_alist_recycle_delete(username):
    data = request.get_json(silent=True) or {}
    file_name = data.get("file_name", "").strip()
    recycle_path = data.get("recycle_path", "").strip()
    remark = data.get("remark", "").strip()
    if not file_name:
        return jsonify({"error": "缺少文件名"}), 400
    username = _resolve_recycle_owner(username, file_name) or username
    alist_ensure_token()
    token = CONFIG.get("alist_token", "")
    base = _alist_base()
    if not base or not token:
        return jsonify({"error": "AList 未配置"}), 400
    recycle_dir = CONFIG.get("alist_recycle_dir", "") or "/公司文件/回收站"
    try:
        if recycle_path:
            src_dir = recycle_path.rsplit("/", 1)[0] if "/" in recycle_path else recycle_dir
            src_name = recycle_path.rsplit("/", 1)[-1]
        else:
            src_dir = recycle_dir
            src_name = file_name
        conn = get_db()
        if recycle_path:
            # 用回收站物理路径定位行（物理名可能带时间戳后缀、与 file_name 不一致），
            # 行里带的 username 才是真实归属，避免 username 为空导致台账写不进去（2026-12-10）
            rb_row = conn.execute(
                "SELECT username, original_path, file_size, deleted_by, deleted_at, is_dir FROM recycle_bin "
                "WHERE recycle_path=? ORDER BY deleted_at DESC LIMIT 1",
                (recycle_path,)).fetchone()
            if rb_row and rb_row["username"]:
                username = rb_row["username"]
        else:
            rb_row = conn.execute(
                "SELECT original_path, file_size, deleted_by, deleted_at, is_dir FROM recycle_bin "
                "WHERE username=? AND file_name=? ORDER BY deleted_at DESC LIMIT 1",
                (username, file_name)).fetchone()
        rb_info = dict(rb_row) if rb_row else {}
        conn.close()
        # 回收站里没有对应登记行（例如只剩物理目录的“空壳”/虚拟父目录）时，
        # 用前端传来的原始路径和 AList 实际类型补全，避免日志记成裸文件名、类型记成文件（2026-12-10）
        if not rb_info:
            _op0 = (data.get("original_path") or "").strip() or file_name
            _isd0, _sz0 = 0, 0
            try:
                _gi1 = http_requests.post(f"{base}/api/fs/get",
                    json={"path": recycle_path or f"{recycle_dir.rstrip('/')}/{file_name}"},
                    headers=_alist_headers(token), timeout=15).json()
                if _gi1.get("code") == 200:
                    _d1 = _gi1.get("data") or {}
                    _isd0 = 1 if _d1.get("is_dir") else 0
                    _sz0 = int(_d1.get("size", 0) or 0)
            except Exception:
                pass
            rb_info = {"original_path": _op0, "is_dir": _isd0, "file_size": _sz0,
                       "deleted_by": username, "deleted_at": ""}
        _alist_temp_disable_recycle(base, token)
        try:
            r = http_requests.post(f"{base}/api/fs/remove",
                json={"dir": src_dir, "names": [src_name]},
                headers=_alist_headers(token), timeout=30)
        finally:
            _alist_temp_disable_recycle(base, token, restore=True)
        d = r.json()
        if d.get("code") != 200:
            return jsonify({"error": f"删除失败: {d.get('message', '未知错误')}"}), 400
        conn = get_db()
        try:
            if recycle_path:
                conn.execute(
                    "DELETE FROM recycle_bin WHERE username=? AND file_name=? AND recycle_path=?",
                    (username, file_name, recycle_path))
            else:
                conn.execute("DELETE FROM recycle_bin WHERE username=? AND file_name=?", (username, file_name))
            conn.execute("INSERT INTO recycle_delete_logs (username,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (username, file_name, rb_info.get("original_path", ""), rb_info.get("file_size", 0), rb_info.get("deleted_by", username), remark, rb_info.get("deleted_at", ""), datetime.now().isoformat(), "永久删除", ""))
            conn.commit()
        finally:
            conn.close()
        # 永久删除同样留痕：与 recycle_delete_logs 一软（文件日志）一硬（删除台账），两边能对上
        try:
            _log_admin_file_event(username, "永久删除",
                                  rb_info.get("original_path", "") or file_name,
                                  is_dir=int(rb_info.get("is_dir", 0) or 0),
                                  file_size=rb_info.get("file_size", 0) or 0)
        except Exception:
            pass
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/client/recycle-delete", methods=["POST"])
@require_auth
def client_recycle_delete():
    """盘内删除拦截：客户端本地 WebDAV 代理把 DELETE 改发到此接口，
    服务端用管理员令牌把文件移动到回收站并记录归属，使盘内删除也能在后台一键还原。"""
    username = request.user.get("sub", "")
    data = request.get_json(silent=True) or {}
    alist_src = (data.get("alist_src") or "").strip()
    mount_alist_path = (data.get("mount_alist_path") or "").strip()
    original_path = (data.get("original_path") or "").strip()
    file_name = (data.get("file_name") or "").strip()
    client_file_size = data.get("file_size")
    client_is_dir = data.get("is_dir")
    if not alist_src or not alist_src.startswith("/"):
        return jsonify({"error": "缺少源路径"}), 400
    alist_ensure_token()
    token = CONFIG.get("alist_token", "")
    base = _alist_base()
    if not base or not token:
        return jsonify({"error": "AList 未配置"}), 400
    recycle_root = CONFIG.get("alist_recycle_dir", "") or "/公司文件/回收站"
    try:
        # 1) 源文件信息（大小 / 是否目录）
        info = {}
        try:
            gi = http_requests.post(f"{base}/api/fs/get", json={"path": alist_src},
                                    headers=_alist_headers(token), timeout=15)
            gd = gi.json()
            if gd.get("code") == 200:
                info = gd.get("data", {}) or {}
        except Exception:
            pass
        is_dir = bool(info.get("is_dir", False))
        try:
            file_size = int(info.get("size", 0) or 0)
        except Exception:
            file_size = 0
        # 优先采用客户端上报的真实大小/类型，避免 AList 回查失败导致记录不完整(0字节)
        try:
            cs = int(client_file_size) if client_file_size not in (None, "") else 0
        except Exception:
            cs = 0
        if cs > 0:
            file_size = cs
        if isinstance(client_is_dir, bool):
            is_dir = client_is_dir
        if not file_name:
            file_name = alist_src.rstrip("/").split("/")[-1]

        # 2) 回收站目标路径：回收站 / 盘根目录名 / 相对路径（保留原目录结构）
        base_seg = mount_alist_path.rstrip("/") or "/公司文件"
        drive_root_name = base_seg.rstrip("/").split("/")[-1] or "root"
        relative = alist_src[len(base_seg):]
        recycle_dest = (recycle_root.rstrip("/") + "/" + drive_root_name + relative).rstrip("/")
        dst_dir = recycle_dest.rsplit("/", 1)[0] if "/" in recycle_dest else recycle_root
        dst_name = recycle_dest.rstrip("/").split("/")[-1]
        _alist_ensure_dir(base, token, dst_dir)

        # 3) 目标已存在则对源重命名，避免覆盖已有回收文件
        final_name = dst_name
        reuse_existing = False
        try:
            ex = http_requests.post(f"{base}/api/fs/get", json={"path": recycle_dest},
                                    headers=_alist_headers(token), timeout=10)
            if ex.json().get("code") == 200:
                # 整文件夹删除时子项先移入回收站、父目录后到：此时回收目标已存在
                # 且源目录已空，直接复用已有回收目录，不再重命名搬一个空壳副本
                # （2026-12-10 实测回收站出现 _fd89 与 _fd89_<时间戳> 两条）。
                if is_dir:
                    try:
                        sl = http_requests.post(f"{base}/api/fs/list",
                                                json={"path": alist_src, "page": 1, "per_page": 1},
                                                headers=_alist_headers(token), timeout=10)
                        sd = sl.json()
                        if sd.get("code") == 200 and not ((sd.get("data") or {}).get("content") or []):
                            reuse_existing = True
                            # 复用已有回收目录后必须物理清掉空源目录，否则 rclone
                            # 目录缓存仍列到它，父目录 rmdir 永远发不出（2026-12-10 实测）
                            try:
                                _sd = alist_src.rstrip("/")
                                _sdir = _sd.rsplit("/", 1)[0] if "/" in _sd[1:] else "/"
                                http_requests.post(f"{base}/api/fs/remove",
                                                   json={"dir": _sdir, "names": [_sd.split("/")[-1]]},
                                                   headers=_alist_headers(token), timeout=15)
                            except Exception:
                                pass
                    except Exception:
                        pass
                if not reuse_existing:
                    ts = datetime.now().strftime("%Y%m%d%H%M%S")
                    stem, dot, ext = dst_name.rpartition(".")
                    final_name = (stem + "_" + ts + ("." + ext if dot else "")) if dot else (dst_name + "_" + ts)
                    rn = http_requests.post(f"{base}/api/fs/rename",
                                            json={"path": alist_src, "name": final_name},
                                            headers=_alist_headers(token), timeout=20)
                    if rn.json().get("code") != 200:
                        final_name = dst_name
        except Exception:
            pass

        # 记录原 AList 父目录，供后台还原时精确回到原位置（不依赖 user_drives 映射）
        alist_src_stripped = alist_src.rstrip("/")
        alist_dir = alist_src_stripped.rsplit("/", 1)[0] if "/" in alist_src_stripped[1:] else "/"

        src_dir = alist_src_stripped.rsplit("/", 1)[0] if "/" in alist_src_stripped[1:] else "/"
        src_name = final_name if final_name != dst_name else alist_src_stripped.split("/")[-1]
        # 去重守卫：同一文件在短时间内被重复上报删除（Explorer 删除+回收站移动 / rclone 重试）时，
        # 仅记录一次，避免产生重复回收记录与冲突重命名的物理副本
        try:
            _dc = get_db()
            _ex = _dc.execute(
                "SELECT recycle_path FROM recycle_bin WHERE username=? AND file_name=? AND alist_dir=? "
                "AND julianday(deleted_at) >= julianday('now','localtime','-120 seconds')",
                (username, file_name, alist_dir)).fetchone()
            _dc.close()
            if _ex:
                # 只有"上次删除确实成功（源文件已不在）"才当作重发直接返回。
                # 若同名文件已被重新创建（例如 Office 保存后又删一次），必须真正再移一次，
                # 否则会出现"返回成功但文件没进回收站、刷新后又冒出来"的缺记录问题。
                _src_alive = False
                try:
                    _g = http_requests.post(f"{base}/api/fs/get", json={"path": alist_src},
                                            headers=_alist_headers(token), timeout=10)
                    _src_alive = _g.json().get("code") == 200
                except Exception:
                    _src_alive = False
                if not _src_alive:
                    return jsonify({"success": True, "recycle_path": _ex[0], "deduped": True})
        except Exception:
            pass
        if reuse_existing:
            md = {"code": 200}
        else:
            mv = http_requests.post(f"{base}/api/fs/move",
                                    json={"src_dir": src_dir, "dst_dir": dst_dir, "names": [src_name]},
                                    headers=_alist_headers(token), timeout=30)
            md = mv.json()
        if md.get("code") != 200:
            return jsonify({"error": f"移动到回收站失败: {md.get('message', '未知错误')}"}), 400

        # 移动成功后的真实回收路径（此前在下方才赋值，导致上面的回读分支每次都
        # 抛 NameError 又被 except 吞掉，0 字节文件的大小回填一直没生效）
        final_recycle_path = dst_dir.rstrip("/") + "/" + final_name

        # 移动成功后，若大小仍为 0（AList 回查失败），从回收目标回读真实大小，确保记录完整
        if not file_size:
            try:
                _gi2 = http_requests.post(f"{base}/api/fs/get", json={"path": final_recycle_path},
                                          headers=_alist_headers(token), timeout=10)
                _d2 = _gi2.json()
                if _d2.get("code") == 200:
                    file_size = int(_d2.get("data", {}).get("size", 0) or 0)
            except Exception:
                pass

        # 4) 记录归属（后台可一键还原）
        try:
            conn = get_db()
            conn.execute(
                "INSERT INTO recycle_bin (username,original_path,file_name,file_size,is_dir,deleted_at,deleted_by,remark,alist_dir,recycle_path) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (username, norm_win_path(original_path or alist_src), file_name, file_size, 1 if is_dir else 0,
                 datetime.now().isoformat(), username, "盘内删除", alist_dir, final_recycle_path))
            # 软删除同样进“删除日志”：后台要能查到“谁、何时把这个文件删进回收站”（2026-12-10）
            try:
                conn.execute(
                    "INSERT INTO recycle_delete_logs (username,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (username, file_name, norm_win_path(original_path or alist_src), int(file_size or 0),
                     username, "盘内删除", datetime.now().isoformat(), "", "删除", ""))
            except Exception:
                pass
            # 回填该用户最近同名删除日志的 0B 大小
            try:
                conn.execute(
                    "UPDATE file_logs SET file_size=? WHERE username=? AND event_type='删除' AND file_size=0 AND path LIKE ? AND julianday(created_at) >= julianday('now','localtime','-10 minutes')",
                    (file_size, username, "%" + file_name)
                )
            except Exception:
                pass
            # 同一次删除动作顺带落一条文件日志：客户端目录监视偶尔会漏事件
            # （实测“还原后立刻删除”就没记上），会出现“回收站有条目、文件日志里查不到这次删除”。
            # 以删除动作为准补齐。event_id 用 rcd- 前缀，客户端自己那条上报靠这个前缀判重，
            # 且只在 90 秒内判重——删除→还原→再删除这种相隔一分钟的动作不会被误吞（2026-12-09）。
            try:
                _lp = norm_win_path(original_path or alist_src)
                _has = conn.execute(
                    "SELECT 1 FROM file_logs WHERE username=? AND event_type='删除' AND path=? "
                    "AND event_id LIKE 'rcd-%' AND julianday(created_at) >= julianday('now','localtime','-10 seconds') LIMIT 1",
                    (username, _lp)).fetchone()
                if not _has:
                    _raw = "|".join([username, "删除", _lp, "", "0",
                                     str(int(file_size or 0)), str(int(time.time()))])
                    _eid = "rcd-" + hashlib.md5(_raw.encode("utf-8")).hexdigest()
                    conn.execute(
                        "INSERT INTO file_logs (username,event_type,path,dest_path,is_dir,file_size,drive_letter,created_at,event_id) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (username, "删除", _lp, "", 1 if is_dir else 0, int(file_size or 0), "",
                         datetime.now().isoformat(), _eid))
            except Exception:
                pass
            # 整文件夹删除聚合：目录删除到达时，撤销其下子项刚写的删除记录
            # （资源管理器自底向上删，子项请求先到并已落库），后台只留文件夹
            # 本身一条"删除"，文件日志与删除台账两边口径一致（2026-12-10 用户要求）。
            if is_dir:
                try:
                    from datetime import timedelta as _td_agg
                    _dwin = norm_win_path(original_path or alist_src).rstrip("\\")
                    _dl = _dwin.lower()
                    _cut = (datetime.now() - _td_agg(seconds=60)).isoformat()
                    _ids = [r[0] for r in conn.execute(
                        "SELECT id,path FROM file_logs WHERE username=? AND event_type='删除' AND created_at>=?",
                        (username, _cut)).fetchall()
                        if (r[1] or "").lower().startswith(_dl + "\\")]
                    if _ids:
                        conn.execute("DELETE FROM file_logs WHERE id IN (%s)" % ",".join("?" * len(_ids)), _ids)
                    _lids = [r[0] for r in conn.execute(
                        "SELECT id,original_path FROM recycle_delete_logs WHERE username=? AND action='删除' AND deleted_at>=?",
                        (username, _cut)).fetchall()
                        if (r[1] or "").lower().startswith(_dl + "\\")]
                    if _lids:
                        conn.execute("DELETE FROM recycle_delete_logs WHERE id IN (%s)" % ",".join("?" * len(_lids)), _lids)
                    # 回收站列表同样只留文件夹一条：子项实体已随文件夹整体移入回收目录，
                    # 子项独立条目撤销，还原文件夹即带回全部子项（2026-12-11 实测修复）。
                    _rids = [r[0] for r in conn.execute(
                        "SELECT id,original_path FROM recycle_bin WHERE username=? AND remark='盘内删除' AND deleted_at>=?",
                        (username, _cut)).fetchall()
                        if (r[1] or "").lower().startswith(_dl + "\\")]
                    if _rids:
                        conn.execute("DELETE FROM recycle_bin WHERE id IN (%s)" % ",".join("?" * len(_rids)), _rids)
                except Exception:
                    pass
            conn.commit()
            conn.close()
        except Exception as e:
            logging.warning(f"[回收站] 记录失败: {e}")

        return jsonify({"success": True, "recycle_path": final_recycle_path})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/admin/alist-recycle/<username>/clear", methods=["POST"])
@require_admin
def admin_alist_recycle_clear(username):
    data = request.get_json(silent=True) or {}
    remark = data.get("remark", "").strip()
    alist_ensure_token()
    token = CONFIG.get("alist_token", "")
    base = _alist_base()
    if not base or not token:
        return jsonify({"error": "AList 未配置"}), 400
    try:
        recycle_dir = (CONFIG.get("alist_recycle_dir", "") or "/公司文件/回收站").rstrip("/")
        is_all = not username or username in ("all", "*")
        conn = get_db()
        physical_count = 0
        try:
            now = datetime.now().isoformat()
            log_remark = remark or "批量清空"
            if is_all:
                # 全部用户：一次性转移日志、一次性删 DB、一次性物理删根目录
                _all_rows = conn.execute(
                    "SELECT username, file_name, original_path, file_size, is_dir FROM recycle_bin "
                    "WHERE file_name != ?", ("__auto_cleanup__",)).fetchall()
                if _all_rows:
                    _ts = int(time.time())
                    payload = []
                    for r in _all_rows:
                        p = norm_win_path(r["original_path"] or r["file_name"])
                        eid = "pcl-" + hashlib.md5(
                            f"{r['username']}|{p}|{r['file_size']}|{_ts}|{r['file_name']}".encode("utf-8")
                        ).hexdigest()
                        payload.append((r["username"], "永久删除", p, "", 1 if r["is_dir"] else 0,
                                        int(r["file_size"] or 0), "", now, eid))
                    conn.executemany(
                        "INSERT INTO file_logs (username,event_type,path,dest_path,is_dir,file_size,drive_letter,created_at,event_id) "
                        "VALUES (?,?,?,?,?,?,?,?,?)", payload)
                conn.execute(
                    "INSERT INTO recycle_delete_logs (username,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at) "
                    "SELECT username, file_name, original_path, file_size, deleted_by, ?, deleted_at, ?, '永久删除', '' FROM recycle_bin WHERE file_name != ?",
                    (log_remark, now, "__auto_cleanup__"))
                conn.execute("DELETE FROM recycle_bin WHERE file_name != ?", ("__auto_cleanup__",))
                conn.commit()
            else:
                # 单用户：按 DB 里的 recycle_path 批量物理删除，再批量转移日志
                rows = conn.execute(
                    "SELECT recycle_path, file_name, original_path, file_size, is_dir FROM recycle_bin "
                    "WHERE username=? AND file_name != ?",
                    (username, "__auto_cleanup__")).fetchall()
                from collections import defaultdict
                by_dir = defaultdict(list)
                for r in rows:
                    rp = r["recycle_path"]
                    if rp:
                        parent = rp.rsplit("/", 1)[0] if "/" in rp else recycle_dir
                        name = rp.rsplit("/", 1)[-1]
                        by_dir[parent].append(name)
                _alist_bulk_remove(base, token, by_dir)
                physical_count = sum(len(v) for v in by_dir.values())
                # 台账之外同步写文件日志：清空回收站=永久删除，日志里必须能查到（2026-12-10）
                if rows:
                    _ts = int(time.time())
                    payload = []
                    for r in rows:
                        p = norm_win_path(r["original_path"] or r["file_name"])
                        eid = "pcl-" + hashlib.md5(
                            f"{username}|{p}|{r['file_size']}|{_ts}|{r['file_name']}".encode("utf-8")
                        ).hexdigest()
                        payload.append((username, "永久删除", p, "", 1 if r["is_dir"] else 0,
                                        int(r["file_size"] or 0), "", now, eid))
                    conn.executemany(
                        "INSERT INTO file_logs (username,event_type,path,dest_path,is_dir,file_size,drive_letter,created_at,event_id) "
                        "VALUES (?,?,?,?,?,?,?,?,?)", payload)
                conn.execute(
                    "INSERT INTO recycle_delete_logs (username,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at) "
                    "SELECT username, file_name, original_path, file_size, deleted_by, ?, deleted_at, ?, '永久删除', '' FROM recycle_bin WHERE username=? AND file_name != ?",
                    (log_remark, now, username, "__auto_cleanup__"))
                conn.execute("DELETE FROM recycle_bin WHERE username=? AND file_name != ?", (username, "__auto_cleanup__"))
                conn.commit()
        finally:
            conn.close()

        if is_all:
            # 物理删除根目录下所有内容（目录会被递归删除）
            r_list = http_requests.post(f"{base}/api/fs/list",
                json={"path": recycle_dir, "page": 1, "per_page": 500},
                headers=_alist_headers(token), timeout=15)
            d = r_list.json()
            if d.get("code") != 200:
                return jsonify({"error": "获取回收站列表失败"}), 400
            content = d.get("data", {}).get("content") or []
            names = [f.get("name", "") for f in content if f.get("name") and "/" not in f.get("name", "")]
            if names:
                _alist_temp_disable_recycle(base, token)
                try:
                    for _nm in names:
                        try:
                            r_del = http_requests.post(f"{base}/api/fs/remove",
                                json={"dir": recycle_dir, "names": [_nm]},
                                headers=_alist_headers(token), timeout=30)
                            if r_del.json().get("code") != 200:
                                logging.warning(f"[回收站清空] 物理删除失败 {_nm}")
                        except Exception as _e:
                            logging.warning(f"[回收站清空] 物理删除异常 {_nm}: {_e}")
                finally:
                    _alist_temp_disable_recycle(base, token, restore=True)
                physical_count = len(names)
                # 递归清理可能残留的空目录
                try:
                    for _nm in names:
                        _alist_prune_empty_dir(base, token, recycle_dir.rstrip("/") + "/" + _nm, recycle_dir)
                except Exception:
                    pass
        return jsonify({"success": True, "count": physical_count})
    except Exception as e:
        try:
            _alist_temp_disable_recycle(base, token, restore=True)
        except Exception:
            pass
        return jsonify({"error": str(e)}), 500


@app.route("/api/admin/alist-recycle/<username>/clear-stream", methods=["GET"])
def admin_alist_recycle_clear_stream(username):
    """流式清空回收站（SSE）：后台线程执行物理删除，通过队列实时上报进度，避免 Web 端无响应。"""
    if not _verify_admin_token():
        return jsonify({"error": "需要管理员验证"}), 401
    remark = request.args.get("remark", "").strip()

    def sse(event, data):
        return "event: " + event + "\ndata: " + json.dumps(data, ensure_ascii=False) + "\n\n"

    q = queue.Queue()

    def worker():
        alist_ensure_token()
        token = CONFIG.get("alist_token", "")
        base = _alist_base()
        try:
            if not base or not token:
                q.put(("error", {"message": "AList 未配置"}))
                return
            recycle_dir = (CONFIG.get("alist_recycle_dir", "") or "/公司文件/回收站").rstrip("/")
            is_all = not username or username in ("all", "*")

            # ---- 1) 收集 DB 记录 ----
            conn = get_db()
            try:
                if is_all:
                    rows = conn.execute(
                        "SELECT id, file_name, recycle_path, username, file_size, original_path "
                        "FROM recycle_bin WHERE file_name != ?", ("__auto_cleanup__",)).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT id, file_name, recycle_path, username, file_size, original_path "
                        "FROM recycle_bin WHERE username=? AND file_name != ?",
                        (username, "__auto_cleanup__")).fetchall()
            finally:
                conn.close()

            by_dir = defaultdict(list)
            for r in rows:
                rp = r["recycle_path"] or ""
                if "/" in rp:
                    parent = rp.rsplit("/", 1)[0]
                    name = rp.rsplit("/", 1)[1]
                else:
                    parent = recycle_dir
                    name = rp
                if name:
                    by_dir[parent].append({"id": r["id"], "name": name, "file_name": r["file_name"]})

            # ---- 2) 物理删除计划 ----
            deleted = 0
            failed = []
            succeeded_ids = []   # per-user：仅物理删除成功的记录才移入删除日志
            root_entries = []    # is_all：根目录全部条目（含无 DB 记录的孤儿文件）

            _alist_temp_disable_recycle(base, token)
            try:
                if is_all:
                    # 枚举根目录全部内容（含未登记到 DB 的孤儿文件，修复「记录不完整」清空无效）
                    page = 1
                    while True:
                        rr = http_requests.post(f"{base}/api/fs/list",
                            json={"path": recycle_dir, "page": page, "per_page": 500},
                            headers=_alist_headers(token), timeout=20)
                        dd = rr.json()
                        cc = (dd.get("data") or {}).get("content") or []
                        if not cc:
                            break
                        for f in cc:
                            root_entries.append((f.get("name"), bool(f.get("is_dir"))))
                        if len(cc) < 500:
                            break
                        page += 1
                    total = len(root_entries) if root_entries else len(rows)
                    q.put(("total", {"count": total}))
                    q.put(("phase", {"text": "正在清空回收站根目录（含未登记文件）..."}))
                    # 先删目录（递归，单次调用即可清空整棵子树）
                    for dname, isdir in root_entries:
                        if not isdir:
                            continue
                        r_del = http_requests.post(f"{base}/api/fs/remove",
                            json={"dir": recycle_dir, "names": [dname]},
                            headers=_alist_headers(token), timeout=60)
                        ddel = r_del.json()
                        if ddel.get("code") == 200:
                            deleted += 1
                        else:
                            failed.append(dname)
                            logging.warning(f"[回收站清空] 目录删除失败 {dname}: {ddel.get('message','')}")
                        processed = deleted + len(failed)
                        q.put(("progress", {"done": processed, "total": total,
                                            "current": dname, "percent": int(processed * 100 / max(total, 1))}))
                    # 再批量删文件（分块，减少 HTTP 请求数，降低资源占用）
                    files = [n for n, d in root_entries if not d]
                    for i in range(0, len(files), 200):
                        chunk = files[i:i + 200]
                        r_del = http_requests.post(f"{base}/api/fs/remove",
                            json={"dir": recycle_dir, "names": chunk},
                            headers=_alist_headers(token), timeout=60)
                        ddel = r_del.json()
                        if ddel.get("code") == 200:
                            deleted += len(chunk)
                        else:
                            failed.extend(chunk)
                            logging.warning(f"[回收站清空] 文件批量删除失败: {ddel.get('message','')}")
                        processed = deleted + len(failed)
                        q.put(("progress", {"done": processed, "total": total,
                                            "current": f"{len(chunk)} 个文件", "percent": int(processed * 100 / max(total, 1))}))
                else:
                    total = len(rows)
                    if total == 0:
                        q.put(("total", {"count": 0}))
                        q.put(("done", {"count": 0, "failed": 0, "success": True}))
                        return
                    q.put(("total", {"count": total}))
                    q.put(("phase", {"text": "正在删除该用户的回收文件..."}))
                    for parent, items in by_dir.items():
                        names = [it["name"] for it in items if it["name"]]
                        ids = [it["id"] for it in items if it["name"]]
                        if not names:
                            continue
                        ok = True
                        for i in range(0, len(names), 200):
                            chunk = names[i:i + 200]
                            r_del = http_requests.post(f"{base}/api/fs/remove",
                                json={"dir": parent, "names": chunk},
                                headers=_alist_headers(token), timeout=60)
                            ddel = r_del.json()
                            if ddel.get("code") == 200:
                                deleted += len(chunk)
                            else:
                                ok = False
                                failed.extend(chunk)
                                logging.warning(f"[回收站清空] 物理删除失败 {parent}: {ddel.get('message','')}")
                        if ok:
                            succeeded_ids.extend(ids)
                        processed = deleted + len(failed)
                        q.put(("progress", {"done": processed, "total": total,
                                            "current": parent, "percent": int(processed * 100 / max(total, 1))}))
            finally:
                _alist_temp_disable_recycle(base, token, restore=True)

            # ---- 3) 清理残留空目录（per-user 场景） ----
            try:
                q.put(("phase", {"text": "正在清理空目录..."}))
                for _parent in list(by_dir.keys()):
                    _alist_prune_empty_dir(base, token, _parent, recycle_dir)
            except Exception:
                pass

            # ---- 4) 数据库：仅对「物理删除成功」的记录移入删除日志（修复反向 Bug） ----
            now = datetime.now().isoformat()
            log_remark = remark or "批量清空"
            conn = get_db()
            try:
                # 先取出要清空的记录明细：物理删成功后这些行会从 recycle_bin 消失，
                # 必须同时写一份“永久删除”到文件日志，否则台账有、日志没有（2026-12-10）
                if is_all:
                    rows_for_log = conn.execute(
                        "SELECT username, file_name, original_path, file_size, is_dir FROM recycle_bin "
                        "WHERE file_name != ?", ("__auto_cleanup__",)).fetchall()
                else:
                    rows_for_log = []
                    if succeeded_ids:
                        ph = ",".join("?" * len(succeeded_ids))
                        rows_for_log = conn.execute(
                            "SELECT username, file_name, original_path, file_size, is_dir FROM recycle_bin "
                            f"WHERE id IN ({ph})", succeeded_ids).fetchall()
                if rows_for_log:
                    _ts = int(time.time())
                    payload = []
                    for r in rows_for_log:
                        p = norm_win_path(r["original_path"] or r["file_name"])
                        eid = "pcl-" + hashlib.md5(
                            f"{r['username']}|{p}|{r['file_size']}|{_ts}|{r['file_name']}".encode("utf-8")
                        ).hexdigest()
                        payload.append((r["username"], "永久删除", p, "", 1 if r["is_dir"] else 0,
                                        int(r["file_size"] or 0), "", now, eid))
                    conn.executemany(
                        "INSERT INTO file_logs (username,event_type,path,dest_path,is_dir,file_size,drive_letter,created_at,event_id) "
                        "VALUES (?,?,?,?,?,?,?,?,?)", payload)
                if is_all:
                    conn.execute(
                        "INSERT INTO recycle_delete_logs "
                        "(username,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at) "
                        "SELECT username, file_name, original_path, file_size, deleted_by, ?, deleted_at, ?, '永久删除', '' "
                        "FROM recycle_bin WHERE file_name != ?",
                        (log_remark, now, "__auto_cleanup__"))
                    conn.execute("DELETE FROM recycle_bin WHERE file_name != ?", ("__auto_cleanup__",))
                else:
                    if succeeded_ids:
                        ph = ",".join("?" * len(succeeded_ids))
                        conn.execute(
                            "INSERT INTO recycle_delete_logs "
                            "(username,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at) "
                            f"SELECT username, file_name, original_path, file_size, deleted_by, ?, deleted_at, ?, '永久删除', '' "
                            f"FROM recycle_bin WHERE id IN ({ph})",
                            (log_remark, now, *succeeded_ids))
                        conn.execute(f"DELETE FROM recycle_bin WHERE id IN ({ph})", succeeded_ids)
                conn.commit()
            finally:
                conn.close()

            q.put(("done", {"count": deleted, "failed": len(failed), "success": True}))
        except Exception as e:
            logging.exception("回收站清空失败")
            try:
                _alist_temp_disable_recycle(base, token, restore=True)
            except Exception:
                pass
            q.put(("error", {"message": str(e)}))
        finally:
            q.put(None)

    t = threading.Thread(target=worker, daemon=True)
    t.start()

    def generate():
        while True:
            try:
                item = q.get(timeout=15)
            except queue.Empty:
                # 心跳：保持 SSE 连接，避免代理/浏览器超时导致「无响应」
                yield ": keep-alive\n\n"
                continue
            if item is None:
                break
            ev, data = item
            yield sse(ev, data)

    resp = Response(stream_with_context(generate()), mimetype="text/event-stream")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    resp.headers["Connection"] = "keep-alive"
    resp.headers["Content-Type"] = "text/event-stream; charset=utf-8"
    return resp


def _alist_bulk_remove(base, token, by_dir):
    """按目录批量物理删除，by_dir = {dir: [names]}"""
    if not by_dir:
        return
    _alist_temp_disable_recycle(base, token)
    try:
        for parent, names in by_dir.items():
            if not names:
                continue
            r_del = http_requests.post(f"{base}/api/fs/remove",
                json={"dir": parent, "names": names},
                headers=_alist_headers(token), timeout=30)
            ddel = r_del.json()
            if ddel.get("code") != 200:
                logging.warning(f"[回收站清空] 物理删除失败 {parent}: {ddel.get('message', '')}")
    finally:
        _alist_temp_disable_recycle(base, token, restore=True)


def _alist_prune_empty_dir(base, token, dir_path, stop_at=""):
    """递归删除空目录（含其内空子目录），直到 stop_at（不含）为止。
    用于清空回收站后清理残留的空文件夹，避免后台列表出现「未记录」目录项。"""
    if not dir_path or dir_path.rstrip("/") == stop_at.rstrip("/") or not stop_at:
        # stop_at 为空时不向上越过回收站根
        if not stop_at and dir_path in ("", "/"):
            return
    try:
        if not dir_path or dir_path == stop_at:
            return
        lst = http_requests.post(f"{base}/api/fs/list", json={"path": dir_path, "page": 1, "per_page": 50},
                                 headers=_alist_headers(token), timeout=15).json()
        content = lst.get("data", {}).get("content") or []
        if content:
            return  # 仍含文件/子目录，停止
        parent = dir_path.rsplit("/", 1)[0] if "/" in dir_path else ""
        name = dir_path.rstrip("/").split("/")[-1]
        _alist_temp_disable_recycle(base, token)
        try:
            http_requests.post(f"{base}/api/fs/remove",
                                json={"dir": parent or "/", "names": [name]},
                                headers=_alist_headers(token), timeout=20)
        finally:
            _alist_temp_disable_recycle(base, token, restore=True)
        if parent and parent != stop_at:
            _alist_prune_empty_dir(base, token, parent, stop_at)
    except Exception:
        pass



@app.route("/api/admin/alist-recycle/<username>/remark", methods=["POST"])
@require_admin
def admin_alist_recycle_remark(username):
    data = request.get_json(silent=True) or {}
    file_name = data.get("file_name", "").strip()
    recycle_path = (data.get("recycle_path") or "").strip()
    remark = data.get("remark", "").strip()
    if not file_name:
        return jsonify({"error": "缺少文件名"}), 400
    username = _resolve_recycle_owner(username, file_name)
    # “未记录”文件无真实归属，不写入脏数据
    if not username or username == "未记录":
        return jsonify({"success": True, "note": "未记录文件无需备注"})
    conn = get_db()
    try:
        # 优先按 recycle_path 精确匹配，同名文件不串改
        if recycle_path:
            row = conn.execute(
                "SELECT id FROM recycle_bin WHERE username=? AND file_name=? AND recycle_path=? ORDER BY deleted_at DESC LIMIT 1",
                (username, file_name, recycle_path)).fetchone()
            if row:
                conn.execute("UPDATE recycle_bin SET remark=? WHERE id=?", (remark, row[0]))
                conn.commit()
                return jsonify({"success": True})
        row = conn.execute(
            "SELECT id FROM recycle_bin WHERE username=? AND file_name=? ORDER BY deleted_at DESC LIMIT 1",
            (username, file_name)).fetchone()
        if row:
            conn.execute("UPDATE recycle_bin SET remark=? WHERE id=?", (remark, row[0]))
        else:
            conn.execute("INSERT INTO recycle_bin (username,original_path,file_name,remark) VALUES (?,?,?,?)",
                (username, "", file_name, remark))
        conn.commit()
        return jsonify({"success": True})
    finally:
        conn.close()


@app.route("/api/admin/alist-recycle-delete-logs/<username>", methods=["GET"])
@require_admin
def admin_recycle_delete_logs(username):
    conn = get_db()
    try:
        if username and username not in ("all", "*"):
            rows = conn.execute("SELECT id,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at FROM recycle_delete_logs WHERE username=? AND file_name != ? ORDER BY id DESC LIMIT 200", (username, "__auto_cleanup__")).fetchall()
        else:
            rows = conn.execute("SELECT id,file_name,original_path,file_size,deleted_by,remark,deleted_at,permanent_deleted_at,action,restored_at FROM recycle_delete_logs WHERE file_name != ? ORDER BY id DESC LIMIT 500", ("__auto_cleanup__",)).fetchall()
        return jsonify({"logs": [dict(r) for r in rows]})
    finally:
        conn.close()


@app.route("/api/admin/alist-recycle-delete-logs/<username>", methods=["DELETE"])
@require_admin
def admin_clear_recycle_delete_logs(username):
    conn = get_db()
    try:
        if username and username not in ("all", "*"):
            conn.execute("DELETE FROM recycle_delete_logs WHERE username=?", (username,))
        else:
            conn.execute("DELETE FROM recycle_delete_logs")
        conn.commit()
        return jsonify({"success": True, "message": "删除日志已清空"})
    finally:
        conn.close()


@app.route("/api/admin/recycle-auto-cleanup/<username>", methods=["GET", "POST"])
@require_admin
def admin_recycle_auto_cleanup(username):
    is_all = not username or username in ("all", "*")
    if request.method == "GET":
        conn = get_db()
        try:
            if is_all:
                row = conn.execute("SELECT quota_mb FROM user_quotas WHERE username=?", (username,)).fetchone()
            else:
                row = conn.execute("SELECT quota_mb FROM user_quotas WHERE username=?", (username,)).fetchone()
            days = 0
            try:
                import json as _json
                target = "__all__" if is_all else username
                cfg = _json.loads(conn.execute("SELECT remark FROM recycle_bin WHERE username=? AND file_name='__auto_cleanup__'", (target,)).fetchone()[0]) if conn.execute("SELECT remark FROM recycle_bin WHERE username=? AND file_name='__auto_cleanup__'", (target,)).fetchone() else {}
                days = cfg.get("days", 0)
            except Exception:
                pass
            return jsonify({"days": days})
        finally:
            conn.close()
    data = request.get_json(silent=True) or {}
    days = data.get("days", 0)
    try:
        days = int(days)
    except (ValueError, TypeError):
        days = 0
    conn = get_db()
    try:
        target = "__all__" if is_all else username
        row = conn.execute("SELECT id FROM recycle_bin WHERE username=? AND file_name='__auto_cleanup__'", (target,)).fetchone()
        import json as _json
        cfg_str = _json.dumps({"days": days})
        if row:
            conn.execute("UPDATE recycle_bin SET remark=? WHERE id=?", (cfg_str, row[0]))
        else:
            conn.execute("INSERT INTO recycle_bin (username,original_path,file_name,remark) VALUES (?,?,?,?)",
                (target, "", "__auto_cleanup__", cfg_str))
        conn.commit()
        return jsonify({"success": True, "days": days})
    finally:
        conn.close()


# --- 磁盘配额 ---
@app.route("/api/admin/quota/<username>", methods=["GET", "POST"])
@require_admin
def admin_quota(username):
    conn = get_db()
    try:
        if request.method == "GET":
            row = conn.execute("SELECT * FROM user_quotas WHERE username=?", (username,)).fetchone()
            if not row:
                return jsonify({"quota_mb": 0, "used_mb": 0})
            return jsonify(dict(row))
        else:
            data = request.get_json(silent=True) or {}
            try:
                quota_mb = int(data.get("quota_mb", 0) or 0)
            except (ValueError, TypeError):
                quota_mb = 0
            conn.execute("INSERT INTO user_quotas (username, quota_mb, updated_at) VALUES (?,?,?) ON CONFLICT(username) DO UPDATE SET quota_mb=excluded.quota_mb, updated_at=excluded.updated_at",
                          (username, quota_mb, datetime.now().isoformat()))
            conn.commit()
            _audit("admin", "set_quota", f"设置用户 {username} 配额: {quota_mb}MB")
            return jsonify({"success": True})
    finally:
        conn.close()

@app.route("/api/auth/quota", methods=["GET"])
@require_auth
def client_quota():
    username = request.user.get("sub", "")
    conn = get_db()
    try:
        row = conn.execute("SELECT quota_mb, used_mb FROM user_quotas WHERE username=?", (username,)).fetchone()
        if not row:
            return jsonify({"quota_mb": 0, "used_mb": 0, "unlimited": True})
        return jsonify({"quota_mb": row["quota_mb"], "used_mb": row["used_mb"], "unlimited": row["quota_mb"] == 0})
    finally:
        conn.close()

# --- 书签 ---
@app.route("/api/auth/bookmarks", methods=["GET"])
@require_auth
def client_bookmarks_list():
    username = request.user.get("sub", "")
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM bookmarks WHERE username=? ORDER BY id", (username,)).fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()

@app.route("/api/auth/bookmarks", methods=["POST"])
@require_auth
def client_bookmarks_add():
    username = request.user.get("sub", "")
    data = request.get_json(silent=True) or {}
    path = data.get("path", "")[:512]
    display_name = data.get("display_name", "")[:128]
    if not path:
        return jsonify({"error": "缺少路径"}), 400
    conn = get_db()
    try:
        existing = conn.execute("SELECT id FROM bookmarks WHERE username=? AND path=?", (username, path)).fetchone()
        if existing:
            return jsonify({"error": "书签已存在"}), 400
        conn.execute("INSERT INTO bookmarks (username, path, display_name) VALUES (?,?,?)", (username, path, display_name))
        conn.commit()
        return jsonify({"success": True})
    finally:
        conn.close()

@app.route("/api/auth/bookmarks/<int:bm_id>", methods=["DELETE"])
@require_auth
def client_bookmarks_delete(bm_id):
    username = request.user.get("sub", "")
    conn = get_db()
    try:
        conn.execute("DELETE FROM bookmarks WHERE id=? AND username=?", (bm_id, username))
        conn.commit()
        return jsonify({"success": True})
    finally:
        conn.close()

# --- 消息通知 ---
@app.route("/api/admin/notifications", methods=["GET", "POST", "DELETE"])
@require_admin
def admin_notifications():
    if request.method == "GET":
        limit = min(int(request.args.get("limit", 50)), 200)
        title_search = request.args.get("title", "").strip()
        conn = get_db()
        try:
            if title_search:
                rows = conn.execute("SELECT * FROM notifications WHERE title LIKE ? ORDER BY id DESC LIMIT ?",
                                    (f"%{title_search}%", limit)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return jsonify({"notifications": [dict(r) for r in rows]})
        finally:
            conn.close()
    if request.method == "DELETE":
        conn = get_db()
        try:
            conn.execute("DELETE FROM notifications")
            conn.commit()
            return jsonify({"success": True})
        finally:
            conn.close()
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    title = data.get("title", "").strip()[:128]
    content = data.get("content", "").strip()[:2048]
    duration = max(1, min(3600, int(data.get("duration", 5))))
    if not title:
        return jsonify({"error": "缺少标题"}), 400
    conn = get_db()
    try:
        if username:
            conn.execute("INSERT INTO notifications (username, title, content, duration, created_at) VALUES (?,?,?,?,?)", (username, title, content, duration, datetime.now().isoformat()))
        else:
            for u in conn.execute("SELECT username FROM users WHERE active=1").fetchall():
                conn.execute("INSERT INTO notifications (username, title, content, duration, created_at) VALUES (?,?,?,?,?)", (u["username"], title, content, duration, datetime.now().isoformat()))
        conn.commit()
        return jsonify({"success": True})
    finally:
        conn.close()

@app.route("/api/auth/notifications", methods=["GET"])
@require_auth
def client_notifications():
    username = request.user.get("sub", "")
    conn = get_db()
    try:
        rows = conn.execute("SELECT * FROM notifications WHERE (username=? OR username='') ORDER BY id DESC LIMIT 20", (username,)).fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()

@app.route("/api/auth/notifications/<int:nid>/read", methods=["POST"])
@require_auth
def client_notification_read(nid):
    username = request.user.get("sub", "")
    conn = get_db()
    try:
        conn.execute("UPDATE notifications SET is_read=1 WHERE id=? AND username=?", (nid, username))
        conn.commit()
        return jsonify({"success": True})
    finally:
        conn.close()

# --- 批量用户导入 ---
@app.route("/api/admin/users/batch-import", methods=["POST"])
@require_admin
def admin_batch_import():
    data = request.get_json(silent=True) or {}
    users = data.get("users", [])
    if not users or not isinstance(users, list):
        return jsonify({"error": "缺少用户列表"}), 400
    results = {"success": 0, "failed": 0, "errors": []}
    alist_results = {}
    if CONFIG.get("alist_token"):
        for u in users[:200]:
            uname = str(u.get("username", "")).strip()
            pwd = str(u.get("password", "")).strip()
            bp = str(u.get("alist_base_path", "/公司文件")).strip()
            if not uname or not pwd:
                continue
            try:
                ok, err = alist_create_user(uname, pwd, base_path=bp, role_id=0)
                if ok:
                    users_alist, _ = alist_get_users()
                    alist_id = 0
                    if users_alist:
                        for au in users_alist:
                            if au.get("username") == uname:
                                alist_id = au.get("id", 0)
                                break
                    alist_results[uname] = alist_id
                else:
                    alist_results[uname] = 0
                    results["errors"].append(f"{uname}: AList同步失败({err})")
            except Exception as e:
                alist_results[uname] = 0
                results["errors"].append(f"{uname}: AList同步失败({e})")
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        for u in users[:200]:
            uname = str(u.get("username", "")).strip()
            pwd = str(u.get("password", "")).strip()
            bp = str(u.get("alist_base_path", "/公司文件")).strip()
            dl = str(u.get("drive_letter", "Z:")).strip()
            lb = str(u.get("label", "远程磁盘")).strip()
            if not uname or not pwd:
                results["failed"] += 1
                results["errors"].append(f"{uname}: 用户名或密码为空")
                continue
            if not _USERNAME_RE.match(uname):
                results["failed"] += 1
                results["errors"].append(f"{uname}: 用户名格式不合法")
                continue
            valid_pwd, pwd_err = validate_password_length(pwd)
            if not valid_pwd:
                results["failed"] += 1
                results["errors"].append(f"{uname}: {pwd_err}")
                continue
            existing = conn.execute("SELECT id FROM users WHERE username=?", (uname,)).fetchone()
            if existing:
                results["failed"] += 1
                results["errors"].append(f"{uname}: 用户已存在")
                continue
            alist_id = alist_results.get(uname, 0)
            conn.execute(
                "INSERT INTO users (username, password_hash, drive_letter, label, alist_base_path, alist_id, alist_role_id)"
                " VALUES (?,?,?,?,?,?,0)",
                (uname, hash_password(pwd), dl, lb, bp, alist_id))
            results["success"] += 1
        conn.commit()
        for u in users[:200]:
            uname = str(u.get("username", "")).strip()
            if uname:
                _audit("admin", "batch_import_user", f"导入用户 {uname}")
        return jsonify(results)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
