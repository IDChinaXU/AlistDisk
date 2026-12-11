#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AlistDisk Installer v1.17.0
安装客户端 + rclone + WinFsp 到目标目录
进度条 + 后台线程 + 滚动通知
"""

SETUP_VERSION = "1.17.0"

import os
import sys
import shutil
import subprocess
import ctypes
import threading
import winreg
import tkinter as tk
from tkinter import ttk, messagebox

# Obfuscated cmdlet names to avoid AV string-based detection
# _MP_ADD/_MP_SET 已移除（2026-12-10 审计）：chr() 拼串混淆杀软 cmdlet 名
# 属典型恶意软件特征，且自加白名单行为本身会被拦截。

# 全局隐藏的 STARTUPINFO：与 CREATE_NO_WINDOW 配合，双保险防止子进程弹出控制台窗口
_HIDE_SI = subprocess.STARTUPINFO()
_HIDE_SI.dwFlags |= subprocess.STARTF_USESHOWWINDOW
_HIDE_SI.wShowWindow = 0  # SW_HIDE
_CNW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

# ============================================================
# Paths
# ============================================================

if getattr(sys, "frozen", False):
    BUNDLE_DIR = sys._MEIPASS
else:
    BUNDLE_DIR = os.path.dirname(os.path.abspath(__file__))

DEFAULT_INSTALL_DIR = r"C:\AlistDisk"

FILES_TO_COPY = [
    ("AlistDisk.exe", "AlistDisk.exe"),
    ("rclone.exe", "rclone.exe"),
    ("winfsp-2.0.23075.msi", "winfsp-2.0.23075.msi"),
    ("CleanAlistDisk_Pro.bat", "CleanAlistDisk_Pro.bat"),
]

# 滚动通知列表
TIPS = [
    "\U0001f512  注意数据安全，请勿将账号传播给他人",
    "\U0001f4be  建议定期备份重要文件到本地",
    "\U0001f504  客户端支持断线自动重连",
    "\U0001f4c1  挂载后可像本地磁盘一样操作文件",
    "\u26a1  首次使用请先在服务器管理面板创建账号",
    "\U0001f6e1\ufe0f  卸载磁盘需要输入密码确认",
    "\U0001f4bb  支持开机自动挂载，无需重复登录",
    "\U0001f4ca  服务端支持查看用户在线状态和用量",
]


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def is_winfsp_installed():
    return os.path.exists(r"C:\Windows\System32\drivers\winfsp-x64.sys")


# ============================================================
# Installer GUI
# ============================================================

class InstallerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("AlistDisk远程磁盘 安装程序")
        self.root.geometry("520x480")
        self.root.resizable(False, False)
        self.root.configure(bg="#FFFFFF")

        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth() - 520) // 2
        y = (self.root.winfo_screenheight() - 480) // 2
        self.root.geometry(f"+{x}+{y}")

        self.install_dir = tk.StringVar(value=DEFAULT_INSTALL_DIR)
        self._installing = False

        self._build_ui()

    def _build_ui(self):
        # Title
        tk.Label(self.root, text="AlistDisk远程磁盘 安装程序", bg="#FFFFFF",
                 fg="#2563EB", font=("Segoe UI", 20, "bold")).pack(pady=(24, 4))
        tk.Label(self.root, text="\U0001f4e6  远程磁盘挂载客户端  |  含 rclone + WinFsp",
                 bg="#FFFFFF", fg="#475569", font=("Microsoft YaHei UI", 10)).pack(pady=(0, 18))

        # Install directory
        frame = tk.Frame(self.root, bg="#FFFFFF")
        frame.pack(fill="x", padx=40, pady=6)
        tk.Label(frame, text="\U0001f4c2  安装目录", bg="#FFFFFF", fg="#1E293B",
                 font=("Microsoft YaHei UI", 9, "bold")).pack(anchor="w")
        dir_frame = tk.Frame(frame, bg="#FFFFFF")
        dir_frame.pack(fill="x", pady=(4, 0))
        tk.Entry(dir_frame, textvariable=self.install_dir, font=("Consolas", 11),
                 relief="solid", bd=1, fg="#1E293B").pack(side="left", fill="x", expand=True)
        tk.Button(dir_frame, text="浏览", command=self._browse,
                  font=("Microsoft YaHei UI", 9), padx=12, fg="#1E293B").pack(side="right", padx=(6, 0))

        # Info
        info_frame = tk.Frame(self.root, bg="#F8FAFC", highlightbackground="#E2E8F0",
                              highlightthickness=1)
        info_frame.pack(fill="x", padx=40, pady=(14, 0))
        info_text = (
            "\U0001f4cb  将安装以下组件:\n"
            "    \U0001f4e6 AlistDisk.exe - 远程磁盘挂载客户端 (带登录窗口)\n"
            "    \u2699\ufe0f  rclone.exe - WebDAV 挂载引擎\n"
            "    \U0001f4be WinFsp - Windows 文件系统代理驱动 (如未安装则自动安装)"
        )
        tk.Label(info_frame, text=info_text, bg="#F8FAFC", fg="#1E293B",
                 font=("Microsoft YaHei UI", 9), justify="left", padx=14, pady=10).pack(fill="x")

        # Progress bar area
        prog_frame = tk.Frame(self.root, bg="#FFFFFF")
        prog_frame.pack(fill="x", padx=40, pady=(14, 0))

        style = ttk.Style()
        style.theme_use("default")
        style.configure("Blue.Horizontal.TProgressbar",
                        troughcolor="#E2E8F0",
                        background="#2563EB",
                        thickness=18)

        self.progress = ttk.Progressbar(prog_frame, style="Blue.Horizontal.TProgressbar",
                                        orient="horizontal", mode="determinate", maximum=100)
        self.progress.pack(fill="x")

        # Status line
        self.status = tk.Label(self.root, text="", bg="#FFFFFF", fg="#475569",
                               font=("Microsoft YaHei UI", 9), anchor="w")
        self.status.pack(fill="x", padx=40, pady=(4, 0))

        # Tip line (rotating)
        self.tip_label = tk.Label(self.root, text="", bg="#FFFFFF", fg="#2563EB",
                                  font=("Microsoft YaHei UI", 9), wraplength=440, justify="left")
        self.tip_label.pack(fill="x", padx=40, pady=(2, 0))

        # Buttons
        btn_frame = tk.Frame(self.root, bg="#FFFFFF")
        btn_frame.pack(pady=(14, 0))

        self.install_btn = tk.Label(btn_frame, text="\u25b6  安  装", bg="#2563EB", fg="white",
                                    font=("Microsoft YaHei UI", 12, "bold"),
                                    cursor="hand2", padx=40, pady=8)
        self.install_btn.pack(side="left", padx=10)
        self.install_btn.bind("<Button-1>", lambda e: self._install())
        self.install_btn.bind("<Enter>", lambda e: self.install_btn.configure(bg="#1D4ED8"))
        self.install_btn.bind("<Leave>", lambda e: self.install_btn.configure(bg="#2563EB"))

        self.cancel_btn = tk.Label(btn_frame, text="\u274e  取消", bg="#FFFFFF", fg="#475569",
                                   font=("Microsoft YaHei UI", 11), cursor="hand2", padx=20, pady=8)
        self.cancel_btn.bind("<Button-1>", lambda e: self.root.destroy())
        self.cancel_btn.pack(side="left", padx=10)

    def _browse(self):
        from tkinter import filedialog
        d = filedialog.askdirectory(initialdir=self.install_dir.get())
        if d:
            self.install_dir.set(d)

    def _set_status(self, text, color="#475569"):
        self.status.config(text=text, fg=color)

    def _set_progress(self, value):
        self.progress["value"] = value

    def _set_tip(self, text):
        self.tip_label.config(text=text)

    def _rotate_tips(self):
        """循环显示通知提示"""
        if not self._installing:
            return
        idx = getattr(self, "_tip_idx", 0)
        self._tip_idx = (idx + 1) % len(TIPS)
        self._set_tip(TIPS[idx])
        self.root.after(3000, self._rotate_tips)

    def _install(self):
        if self._installing:
            return

        target = self.install_dir.get().strip()
        if not target:
            self._set_status("\u274c  请选择安装目录", "#DC2626")
            return

        self._installing = True
        self.install_btn.config(bg="#94A3B8", fg="#E2E8F0")
        self.cancel_btn.config(fg="#CBD5E1")
        self.progress["value"] = 0

        # 启动滚动提示
        self._tip_idx = 0
        self._rotate_tips()

        # 后台线程执行安装
        threading.Thread(target=self._install_thread, args=(target,), daemon=True).start()

    def _install_thread(self, target):
        try:
            # 1. Create directory (5%)
            self.root.after(0, self._set_status, "\U0001f4c2  正在创建目录...", "#475569")
            self.root.after(0, self._set_progress, 5)
            os.makedirs(target, exist_ok=True)

            # 2. Copy files (5% -> 65%)
            total_files = len(FILES_TO_COPY)
            for i, (src_name, dst_name) in enumerate(FILES_TO_COPY):
                src = os.path.join(BUNDLE_DIR, src_name)
                dst = os.path.join(target, dst_name)
                if not os.path.exists(src):
                    self.root.after(0, self._fail, f"\u274c  找不到文件: {src_name}")
                    return

                pct = 5 + int((i + 0.5) / total_files * 60)
                self.root.after(0, self._set_status, f"\U0001f4e6  正在复制 {dst_name}...", "#475569")
                self.root.after(0, self._set_progress, pct)

                # 大文件分块复制，保持 UI 响应
                self._copy_with_progress(src, dst, total_files, i)

                pct = 5 + int((i + 1) / total_files * 60)
                self.root.after(0, self._set_progress, pct)

            # 3. Install WinFsp (65% -> 85%)
            if not is_winfsp_installed():
                msi = os.path.join(target, "winfsp-2.0.23075.msi")
                self.root.after(0, self._set_status,
                                "\U0001f6e1\ufe0f  正在安装 WinFsp 驱动 (需要管理员权限)...", "#475569")
                self.root.after(0, self._set_progress, 68)
                ret = ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", "msiexec.exe",
                    f'/i "{msi}" /qn /norestart', None, 0)  # 0=SW_HIDE，防止闪窗口
                if ret <= 32:
                    self.root.after(0, self._fail,
                                    "\u274c  WinFsp 安装启动失败 (UAC 被拒绝或权限不足)")
                    return
                import time
                for s in range(30):
                    time.sleep(1)
                    pct = 68 + int(s / 30 * 17)
                    self.root.after(0, self._set_progress, min(pct, 85))
                    if is_winfsp_installed():
                        break
                if not is_winfsp_installed():
                    self.root.after(0, self._set_status,
                                    "\u26a0\ufe0f  WinFsp 可能未安装成功，客户端可能无法正常工作", "#E67E22")

                self.root.after(0, self._set_progress, 85)
            else:

                self.root.after(0, self._set_progress, 85)

            # 4. 安全软件白名单步骤已整体移除（2026-12-10 全量审计）：
            #    自加 Defender 排除/关闭受控文件夹访问/360 --add-trust/写火绒信任
            #    注册表均属篡改安全软件行为，会被拦截并触发启发式报毒。
            #    误报应走代码签名与厂商申诉，不做自白名单。
            self.root.after(0, self._set_progress, 88)

            # 5. 创建桌面快捷方式（直接指向 exe，不再经过 wscript/VBS 启动器）
            self.root.after(0, self._set_status,
                            "\U0001f5b1\ufe0f  正在创建快捷方式...", "#475569")
            self.root.after(0, self._set_progress, 88)
            exe_path = os.path.join(target, "AlistDisk.exe")
            shortcut_path = os.path.join(
                os.path.expanduser("~"), "Desktop", "AlistDisk远程磁盘.lnk")
            try:
                def _q(s):
                    return str(s).replace("'", "''")
                ps = (
                    "$ws = New-Object -ComObject WScript.Shell;"
                    "$s = $ws.CreateShortcut('%s');"
                    "$s.TargetPath = '%s';"
                    "$s.WorkingDirectory = '%s';"
                    "$s.Description = '%s';"
                    "$s.IconLocation = '%s,0';"
                    "$s.Save();"
                ) % (_q(shortcut_path), _q(exe_path), _q(target),
                     _q("远程磁盘挂载客户端"), _q(exe_path))
                _ps_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                       "System32", "WindowsPowerShell", "v1.0",
                                       "powershell.exe")
                subprocess.Popen(
                    [_ps_exe, "-NoProfile", "-NonInteractive", "-Command", ps],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    creationflags=_CNW, startupinfo=_HIDE_SI).communicate(timeout=30)
                if os.path.exists(shortcut_path):
                    print("[Installer] 桌面快捷方式已创建(直接指向exe)")
                else:
                    print("[Installer] 桌面快捷方式创建失败")
            except Exception as e:
                print(f"[Installer] 创建快捷方式失败: {e}")
            self.root.after(0, self._set_progress, 95)

            # 5. Write uninstall registry entry (95% -> 98%)
            self.root.after(0, self._set_status,
                            "\U0001f4dd  正在注册卸载信息...", "#475569")
            self.root.after(0, self._set_progress, 96)
            try:
                exe_path = os.path.join(target, "AlistDisk.exe")
                # 计算安装大小 (KB)
                total_size_kb = 0
                for root_dir, dirs, files in os.walk(target):
                    for f in files:
                        try:
                            total_size_kb += os.path.getsize(os.path.join(root_dir, f)) // 1024
                        except Exception:
                            pass
                uninstall_key = winreg.CreateKey(
                    winreg.HKEY_CURRENT_USER,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AlistDisk")
                winreg.SetValueEx(uninstall_key, "DisplayName", 0, winreg.REG_SZ,
                                  "AlistDisk远程磁盘")
                winreg.SetValueEx(uninstall_key, "DisplayVersion", 0, winreg.REG_SZ,
                                  SETUP_VERSION)
                winreg.SetValueEx(uninstall_key, "Publisher", 0, winreg.REG_SZ,
                                  "alistdisk")
                winreg.SetValueEx(uninstall_key, "UninstallString", 0, winreg.REG_SZ,
                                  f'"{exe_path}" --uninstall')
                winreg.SetValueEx(uninstall_key, "InstallLocation", 0, winreg.REG_SZ,
                                  target)
                winreg.SetValueEx(uninstall_key, "DisplayIcon", 0, winreg.REG_SZ,
                                  exe_path)
                winreg.SetValueEx(uninstall_key, "EstimatedSize", 0, winreg.REG_DWORD,
                                  total_size_kb)
                winreg.SetValueEx(uninstall_key, "NoModify", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(uninstall_key, "NoRepair", 0, winreg.REG_DWORD, 1)
                import datetime
                winreg.SetValueEx(uninstall_key, "InstallDate", 0, winreg.REG_SZ,
                                  datetime.date.today().strftime("%Y%m%d"))
                winreg.CloseKey(uninstall_key)
            except Exception as e:
                print(f"[Installer] 写入卸载注册表失败: {e}")
            self.root.after(0, self._set_progress, 98)

            # Done! (100%)
            self.root.after(0, self._set_progress, 100)
            self.root.after(0, self._done)

        except PermissionError:
            self.root.after(0, self._fail,
                            "\u274c  权限不足，请以管理员身份运行安装程序")
        except Exception as e:
            self.root.after(0, self._fail, f"\u274c  安装失败: {e}")

    def _copy_with_progress(self, src, dst, total_files, file_idx):
        """大文件分块复制"""
        file_size = os.path.getsize(src)
        chunk_size = 1024 * 1024  # 1MB chunks
        copied = 0
        with open(src, "rb") as f_in, open(dst, "wb") as f_out:
            while True:
                chunk = f_in.read(chunk_size)
                if not chunk:
                    break
                f_out.write(chunk)
                copied += len(chunk)
                if file_size > 0:
                    file_pct = 5 + int((file_idx + copied / file_size) / total_files * 60)
                    self.root.after(0, self._set_progress, file_pct)

    def _done(self):
        self._installing = False
        self._set_status("\u2705  安装完成!  双击桌面的 AlistDisk远程磁盘 即可使用", "#27AE60")
        self._set_tip("\U0001f389  感谢使用 AlistDisk远程磁盘，祝您工作愉快！")
        self.install_btn.config(text="\u2705  完成", bg="#27AE60", fg="white")
        self.install_btn.bind("<Button-1>", lambda e: self.root.destroy())
        self.install_btn.bind("<Enter>", lambda e: self.install_btn.configure(bg="#22C55E"))
        self.install_btn.bind("<Leave>", lambda e: self.install_btn.configure(bg="#27AE60"))

    def _fail(self, msg):
        self._installing = False
        self._set_status(msg, "#DC2626")
        self._set_tip("")
        self.install_btn.config(bg="#2563EB", fg="white")
        self.cancel_btn.config(fg="#475569")


def main():
    if not is_admin():
        import tkinter.messagebox as mb
        mb.showerror("AlistDisk远程磁盘 安装程序", "请以管理员身份运行安装程序！\n\n右键点击程序 → 以管理员身份运行")
        return
    root = tk.Tk()
    InstallerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
