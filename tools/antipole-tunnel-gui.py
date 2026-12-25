#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
antipoleBGP 隧道客户端（Windows 图形界面版，PyQt5）。

界面按高保真原型实现（橘 #FF8A1F 与天蓝 #0EA5E9 的磨砂玻璃浅色主题），包含：
登录、登录中、主页面、DNS 与证书、端口映射、接入网络、设置、运行状态与拓扑图。

功能：
  * 填「接入地址」与「UserID（隧道令牌）」登录即自动建立隧道
  * 默认映射常用端口 22 80 443 8080 8443；53、179 等敏感端口默认不映射
  * 页面展示公网地址、实时速率、活跃连接、累计流量与 SLA，日志仅保留最近若干行
  * 一键申请 HTTPS 证书并支持自动续期，证书保存在程序同目录 certs 下
  * 关闭窗口最小化到托盘继续转发，需在界面点「退出程序」才会真正结束

配置保存在程序同目录的 antipole-tunnel-gui.json，下次打开自动回填。
命令行参数 --check 用于打包后自检（不启动界面）。
"""
import asyncio
import importlib.util
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

APP = "antipole 客户端"
LOG_KEEP = 200                 # 界面日志保留行数（超出自动丢弃最旧的）
DEFAULT_MAPS = "22\n80\n443\n8080\n8443"
SENSITIVE_PORTS = {53, 179, 18281, 18282}
DEFAULT_CFG = {
    "server": "",
    "token": "",
    "maps": DEFAULT_MAPS,
    "domain": "",
    "renew": False,
    "renew_days": 30,
    "nick": "alice",
    "bg": "",
    "lang": "ZH-CN",
    "remember": True,
}
__version__ = "1.3"


def base_dir() -> Path:
    """exe 打包后取 exe 所在目录，否则取脚本目录。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def load_client():
    """加载隧道客户端模块（与图形界面同目录或打包内嵌）。"""
    candidates = [base_dir() / "antipole-tunnel.py"]
    if getattr(sys, "_MEIPASS", None):
        candidates.insert(0, Path(sys._MEIPASS) / "antipole-tunnel.py")
    candidates.append(Path(__file__).resolve().parent / "antipole-tunnel.py")
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location("antipole_tunnel_client", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise FileNotFoundError("未找到 antipole-tunnel.py（请与图形客户端放在同一目录）")


# ---------------- 地区限制三路判断（IP 国别 / WebRTC / 浏览器与 DNS 信号） ----------------

_CN_NETS = None
_CN_V6_PREFIXES = ("240e:", "2409:", "2408:", "240a:", "2402:", "2403:", "240b:")


def _load_cn_networks():
    """加载随包分发的中国 IPv4 段（tools/china_ip_list.txt，ipdeny cn.zone）。"""
    global _CN_NETS
    if _CN_NETS is not None:
        return _CN_NETS
    nets = []
    bases = [base_dir()]
    if getattr(sys, "_MEIPASS", None):
        bases.insert(0, Path(sys._MEIPASS))
    for base in bases:
        path = base / "china_ip_list.txt"
        if not path.is_file():
            continue
        try:
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    nets.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    continue
            if nets:
                break
        except OSError:
            continue
    _CN_NETS = nets
    return nets


def _is_cn_ip(ip: str) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        else:
            return str(addr).lower().startswith(_CN_V6_PREFIXES)
    for net in _load_cn_networks():
        if addr in net:
            return True
    return False


def _stun_public_ip():
    """向国内可用的 STUN 服务探测本机 WebRTC 公网 IP（UDP 绑定请求）。"""
    servers = (("stun.miwifi.com", 3478), ("stun.qq.com", 3478),
               ("stun.chat.bilibili.com", 3478), ("stun.l.google.com", 19302))
    tid_header = struct.pack("!I", 0x2112A442)
    for host, port in servers:
        sock = None
        try:
            infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
            if not infos:
                continue
            family, socktype, proto, _canon, sockaddr = infos[0]
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(1.6)
            tid = os.urandom(12)
            request = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + tid
            sock.sendto(request, sockaddr)
            data, _ = sock.recvfrom(1024)
            pos = 20
            while pos + 4 <= len(data):
                atype, alen = struct.unpack("!HH", data[pos:pos + 4])
                value = data[pos + 4:pos + 4 + alen]
                if atype == 0x0020 and alen >= 8:      # XOR-MAPPED-ADDRESS
                    fam = value[1]
                    xport = struct.unpack("!H", value[2:4])[0] ^ 0x2112
                    if fam == 1:
                        raw = bytes(b ^ t for b, t in zip(value[4:8], tid_header))
                        return socket.inet_ntop(socket.AF_INET, raw), xport
                    raw = bytes(b ^ t for b, t in zip(value[4:20], tid_header + tid))
                    return socket.inet_ntop(socket.AF_INET6, raw), xport
                if atype == 0x0001 and alen >= 8:      # MAPPED-ADDRESS
                    fam = value[1]
                    mport = struct.unpack("!H", value[2:4])[0]
                    raw = value[4:8] if fam == 1 else value[4:20]
                    return socket.inet_ntop(socket.AF_INET if fam == 1 else socket.AF_INET6, raw), mport
                pos += 4 + alen + ((4 - alen % 4) % 4)
        except OSError:
            continue
        finally:
            if sock is not None:
                sock.close()
    return None, 0


def _browser_cn_cookie() -> bool:
    """读取本机浏览器是否存在 .cn 站点 Cookie（Chrome/Edge/Firefox）。"""
    roots = []
    local = os.environ.get("LOCALAPPDATA", "")
    appdata = os.environ.get("APPDATA", "")
    for base in (Path(local) / "Google/Chrome/User Data",
                 Path(local) / "Microsoft/Edge/User Data"):
        if base.is_dir():
            for prof in base.iterdir():
                for sub in ("Network/Cookies", "Cookies"):
                    cand = prof / sub
                    if cand.is_file():
                        roots.append(("chromium", cand))
    for db in (Path(appdata) / "Mozilla/Firefox/Profiles").glob("*/cookies.sqlite") \
            if appdata else []:
        roots.append(("firefox", db))
    for kind, path in roots[:8]:
        tmp = None
        try:
            tmp = Path(tempfile.mkdtemp(prefix="antipole-ck_")) / "cookies.db"
            shutil.copy2(path, tmp)
            conn = sqlite3.connect(str(tmp))
            if kind == "chromium":
                row = conn.execute(
                    "select host_key from cookies where host_key like '%.cn' limit 1").fetchone()
            else:
                row = conn.execute(
                    "select host from moz_cookies where host like '%.cn' limit 1").fetchone()
            conn.close()
            if row:
                return True
        except Exception:
            continue
        finally:
            if tmp is not None:
                shutil.rmtree(tmp.parent, ignore_errors=True)
    return False


def _probe_ip_country():
    """经 HTTP 获取本机出口 IP 的国别（失败返回 None）。"""
    apis = (
        ("http://ip-api.com/json/?fields=countryCode,query", "json"),
        ("https://whois.pconline.com.cn/ipJson.jsp?json=true", "pconline"),
    )
    for url, kind in apis:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "antipole-client"})
            raw = urllib.request.urlopen(req, timeout=3.5).read()
            text = raw.decode("gbk" if kind == "pconline" else "utf-8", errors="ignore")
            if kind == "json":
                data = json.loads(text)
                return data.get("query", ""), (data.get("countryCode", "").upper() == "CN")
            m = re.search(r'"ip"\s*:\s*"([^"]+)"', text)
            pro = re.search(r'"pro"\s*:\s*"([^"]*)"', text)
            ip = m.group(1) if m else ""
            return ip, (bool(pro and pro.group(1)) or "中国" in text)
        except Exception:
            continue
    return "", None


def detect_region() -> dict:
    """三路判断：IP 国别、WebRTC 出口、浏览器 Cookie 与系统区域。"""
    signals = {}
    ip_value, ip_cn = _probe_ip_country()
    signals["ip"] = {"cn": bool(ip_cn), "known": ip_cn is not None,
                     "detail": f"{ip_value or '未知'}（{'中国' if ip_cn else '非中国' if ip_cn is False else '未知'}）"}
    wip, _wport = _stun_public_ip()
    if wip:
        wcn = _is_cn_ip(wip)
        signals["webrtc"] = {"cn": wcn, "known": True,
                             "detail": f"{wip}（{'中国' if wcn else '非中国'}）"}
    else:
        signals["webrtc"] = {"cn": False, "known": False, "detail": "STUN 探测失败"}
    tz_name = time.tzname[0] if time.tzname else ""
    try:
        import locale
        loc = (locale.getdefaultlocale()[0] or "")
    except Exception:
        loc = ""
    loc_cn = ("中国" in tz_name or "China" in tz_name
              or loc.lower().startswith("zh") or os.environ.get("LANG", "").lower().startswith("zh"))
    cookie = _browser_cn_cookie()
    dns_cn = bool(loc_cn or cookie)
    signals["dns"] = {"cn": dns_cn, "known": True,
                      "detail": f"浏览器 .cn Cookie {'命中' if cookie else '未命中'}，系统区域 {'中国' if loc_cn else '其他'}"}
    votes = sum(1 for v in signals.values() if v["cn"])
    known = sum(1 for v in signals.values() if v["known"])
    restricted = votes >= 2
    return {"restricted": restricted, "votes": votes, "known": known, "signals": signals}


class Options:
    """与命令行客户端一致的参数容器。"""

    def __init__(self, server, token, maps, retry=5, ping=15, stats=10,
                 cert=None, cert_dir=".", cert_domain=None, cert_renew_days=30):
        self.server = server
        self.token = token
        self.maps = maps
        self.retry = retry
        self.ping = ping
        self.stats = stats
        self.sni = ""
        self.insecure = False
        self.once = False
        self.cert = cert
        self.cert_dir = cert_dir
        self.cert_domain = cert_domain
        self.cert_renew_days = cert_renew_days


class Worker(threading.Thread):
    """后台线程里跑 asyncio 事件循环，stdout 经由队列送回界面。"""

    def __init__(self, opt, out: queue.Queue, mode="run"):
        super().__init__(daemon=True)
        self.opt = opt
        self.out = out
        self.mode = mode
        self.loop = None
        self.task = None
        self.client_module = load_client()

    def run(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        module = self.client_module
        # 先取出队列：内层类里的 self 指向自身，不能再用 self.out
        out_queue = self.out

        class Tee:
            def write(self, text):
                if text.strip():
                    out_queue.put(("log", text.rstrip()))

            def flush(self):
                pass

        old = sys.stdout
        sys.stdout = Tee()
        try:
            coro = (module.request_cert(self.opt) if self.mode == "cert"
                    else module.run(self.opt))
            self.task = self.loop.create_task(coro)
            self.loop.run_until_complete(self.task)
        except asyncio.CancelledError:
            pass
        except Exception as e:                       # noqa: BLE001
            self.out.put(("log", f"运行出错：{e}"))
        finally:
            sys.stdout = old
            self.loop.close()
            self.out.put(("state", "stopped" if self.mode == "run" else "cert-done"))

    def stop(self):
        try:
            if self.loop and self.task:
                self.loop.call_soon_threadsafe(self.task.cancel)
        except RuntimeError:
            pass        # 事件循环已关闭：线程本就要退出


# ============================================================
# 以下为 PyQt5 界面实现
# ============================================================

from PyQt5.QtCore import (Qt, QTimer, QRectF, QPointF, pyqtSignal)  # noqa: E402
from PyQt5.QtGui import (QPainter, QColor, QPainterPath, QLinearGradient,  # noqa: E402
                         QRadialGradient, QFont, QPixmap, QIcon, QPen, QBrush,
                         QConicalGradient)
from PyQt5.QtWidgets import (QApplication, QWidget, QFrame, QLabel, QPushButton,  # noqa: E402
                             QLineEdit, QVBoxLayout, QHBoxLayout, QGridLayout,
                             QStackedWidget, QCheckBox, QComboBox, QPlainTextEdit,
                             QScrollArea, QMessageBox, QGraphicsDropShadowEffect,
                             QSystemTrayIcon, QMenu, QAction, QSizePolicy)
from PyQt5.QtNetwork import QNetworkAccessManager, QNetworkRequest, QNetworkReply  # noqa: E402

QSS = """
QWidget { color: #1f2937; font-family: "Microsoft YaHei UI", "Noto Sans CJK SC", "PingFang SC", sans-serif; }
QFrame#glassCard { background: rgba(255,255,255,0.88); border: 1px solid #dcebfa; border-radius: 18px; }
QFrame#glassPanel { background: rgba(255,255,255,0.80); border: 1px solid #dcebfa; border-radius: 16px; }
QFrame#sidePanel { background: rgba(255,255,255,0.80); border: 1px solid #dcebfa; border-radius: 16px; }
QFrame#rowCard { background: #ffffff; border: 1px solid #dcebfa; border-radius: 12px; }
QFrame#warnCard { background: #fff4e8; border: 1.5px solid #ffc98a; border-radius: 14px; }
QLabel#h1 { font-size: 22px; font-weight: bold; color: #1f2937; }
QLabel#hSub { font-size: 12px; color: #94a3b8; }
QLabel#subText { font-size: 12px; color: #5b6b82; }
QLabel#hintText { font-size: 11px; color: #94a3b8; }
QLabel#cardKey { font-size: 12px; color: #5b6b82; font-weight: bold; }
QLabel#cardVal { font-size: 19px; font-weight: bold; color: #1f2937; }
QLabel#cardValSm { font-size: 13px; font-weight: bold; color: #1f2937; }
QLabel#cardValSky { font-size: 19px; font-weight: bold; color: #0369a1; }
QLabel#cardValSkySm { font-size: 13px; font-weight: bold; color: #0369a1; }
QLabel#cardValOrg { font-size: 19px; font-weight: bold; color: #ea6a0a; }
QLabel#rowLab { font-size: 13px; color: #5b6b82; font-weight: bold; }
QLabel#rowVal { font-size: 13px; color: #1f2937; font-weight: bold; }
QLabel#rowValMuted { font-size: 13px; color: #94a3b8; }
QLabel#pill { background: #eaf6ff; border: 1px solid #bfe0f7; color: #0369a1; border-radius: 11px; padding: 3px 10px; font-size: 11px; font-weight: bold; }
QLabel#pillWarn { background: #fff4e8; border: 1px solid #ffd9ad; color: #ea6a0a; border-radius: 11px; padding: 3px 10px; font-size: 11px; font-weight: bold; }
QLabel#tag { background: #eaf6ff; border: 1px solid #bfe0f7; color: #0369a1; border-radius: 7px; padding: 2px 8px; font-size: 10px; font-weight: bold; }
QLabel#tagOff { background: #f1f5f9; border: 1px solid #e2e8f0; color: #94a3b8; border-radius: 7px; padding: 2px 8px; font-size: 10px; font-weight: bold; }
QLabel#warnTitle { font-size: 15px; font-weight: bold; color: #ea6a0a; }
QLabel#warnBody { font-size: 12px; color: #1f2937; }
QLabel#warnNote { font-size: 11px; color: #5b6b82; }
QLabel#brandName { font-size: 18px; font-weight: bold; color: #1f2937; }
QLabel#brandSub { font-size: 11px; color: #94a3b8; }
QLabel#tbarTitle { font-size: 12px; font-weight: bold; color: #1f2937; }
QLabel#toast { background: rgba(31,41,55,235); color: #ffffff; border-radius: 18px; padding: 8px 18px; font-size: 12px; font-weight: bold; }
QLineEdit { height: 38px; border: 1.5px solid #dbe9f8; border-radius: 10px; padding: 0 12px; background: #ffffff; font-size: 13px; font-weight: 600; selection-background-color: #ffd9ad; }
QLineEdit:focus { border: 1.5px solid #9ed5f2; }
QLineEdit:read-only { background: #f8fbff; color: #5b6b82; }
QLineEdit#mono { font-family: "DejaVu Sans Mono", "Consolas", monospace; }
QPushButton#primary { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #ff8a1f, stop:1 #ffa94d); color: #ffffff; border: none; border-radius: 10px; padding: 8px 18px; font-size: 13px; font-weight: bold; }
QPushButton#primary:hover { background: #f07a0d; }
QPushButton#primary:disabled { background: #ffd0a1; }
QPushButton#ghost { background: #ffffff; border: 1.5px solid #bfe0f7; color: #0369a1; border-radius: 9px; padding: 5px 12px; font-size: 11px; font-weight: bold; }
QPushButton#ghost:hover { background: #eaf6ff; }
QPushButton#danger { background: #ffffff; border: 1.5px solid #dfe7f1; color: #94a3b8; border-radius: 9px; padding: 5px 12px; font-size: 11px; font-weight: bold; }
QPushButton#danger:hover { color: #ea6a0a; border-color: #ffc98a; background: #fff4e8; }
QPushButton#outlineBtn { background: #ffffff; border: 1.5px solid #dfe7f1; color: #5b6b82; border-radius: 10px; padding: 8px 16px; font-size: 13px; font-weight: bold; }
QPushButton#outlineBtn:hover { border-color: #ffc98a; color: #ea6a0a; background: #fff4e8; }
QPushButton#nav { text-align: left; padding: 0 14px; height: 42px; border: none; border-radius: 11px; color: #5b6b82; background: transparent; font-size: 14px; font-weight: bold; }
QPushButton#nav:hover { background: rgba(14,165,233,20); color: #0369a1; }
QPushButton#nav:checked { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #ff8a1f, stop:1 #ffa94d); color: #ffffff; }
QPushButton#avatar { border: none; border-radius: 32px; background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #ff8a1f, stop:1 #38bdf8); color: #ffffff; font-size: 24px; font-weight: bold; }
QPushButton#avatar:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #f57f12, stop:1 #0ea5e9); }
QPushButton#winBtn { border: none; background: transparent; color: #94a3b8; border-radius: 7px; font-size: 13px; font-weight: bold; width: 28px; height: 24px; }
QPushButton#winBtn:hover { background: rgba(14,165,233,25); color: #0369a1; }
QPushButton#winClose { border: none; background: transparent; color: #94a3b8; border-radius: 7px; font-size: 14px; font-weight: bold; width: 28px; height: 24px; }
QPushButton#winClose:hover { background: rgba(255,138,31,35); color: #ea6a0a; }
QPushButton#seg { border: 1.5px solid #dbe9f8; background: #ffffff; color: #5b6b82; padding: 6px 16px; font-size: 12px; font-weight: bold; }
QPushButton#seg:checked { background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #ff8a1f, stop:1 #ffa94d); color: #ffffff; border-color: #ff8a1f; }
QCheckBox { font-size: 12px; color: #5b6b82; }
QCheckBox::indicator { width: 14px; height: 14px; border: 1.5px solid #b7cdf0; border-radius: 4px; background: #ffffff; }
QCheckBox::indicator:checked { background: #ff8a1f; border-color: #ff8a1f; }
QComboBox { height: 38px; border: 1.5px solid #dbe9f8; border-radius: 10px; padding: 0 10px; background: #ffffff; font-size: 13px; }
QPlainTextEdit#logBox { background: #ffffff; border: 1px solid #cfe7f9; border-radius: 14px; padding: 8px; font-family: "DejaVu Sans Mono", "Consolas", monospace; font-size: 12px; color: #5b6b82; }
QScrollArea { background: transparent; border: none; }
QScrollBar:vertical { background: transparent; width: 8px; margin: 0; }
QScrollBar::handle:vertical { background: #d6e6f6; border-radius: 4px; min-height: 24px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
"""


def _font(size=10, bold=False):
    f = QFont("Microsoft YaHei UI", size)
    f.setBold(bold)
    return f


def _label(text, object_name=None, wrap=False):
    lab = QLabel(text)
    if object_name:
        lab.setObjectName(object_name)
    lab.setWordWrap(wrap)
    return lab


def _shadow(widget, blur=26, dy=8, alpha=36):
    eff = QGraphicsDropShadowEffect(widget)
    eff.setBlurRadius(blur)
    eff.setOffset(0, dy)
    eff.setColor(QColor(15, 23, 42, alpha))
    widget.setGraphicsEffect(eff)


class TitleBar(QWidget):
    """自绘标题栏：拖动窗口、最小化、最大化、关闭到托盘。"""

    def __init__(self, window):
        super().__init__(window)
        self._win = window
        self._drag = None
        self.setFixedHeight(40)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(16, 0, 10, 0)
        lay.setSpacing(6)
        self.title = _label(APP, "tbarTitle")
        lay.addWidget(self.title)
        lay.addStretch(1)
        for text, name, slot in (("—", "winBtn", self._win.showMinimized),
                                 ("□", "winBtn", self._win.toggle_max),
                                 ("×", "winClose", self._win.close_to_tray)):
            b = QPushButton(text)
            b.setObjectName(name)
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(slot)
            lay.addWidget(b)

    def set_title(self, text):
        self.title.setText(text)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self._drag = event.globalPos() - self._win.frameGeometry().topLeft()
            event.accept()

    def mouseMoveEvent(self, event):
        if self._drag is not None and event.buttons() & Qt.LeftButton:
            if self._win.isMaximized():
                return
            self._win.move(event.globalPos() - self._drag)
            event.accept()

    def mouseReleaseEvent(self, event):
        self._drag = None

    def mouseDoubleClickEvent(self, event):
        self._win.toggle_max()


class Backdrop(QWidget):
    """窗口背景：圆角渐变 + 橘/蓝光晕 + 可选自定义背景图。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._pix = None
        self._bg_source = ""
        self.setAttribute(Qt.WA_TranslucentBackground, True)

    def set_bg_pixmap(self, pix):
        self._pix = pix
        self.update()

    def set_bg_source(self, source):
        self._bg_source = (source or "").strip()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        r = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        path = QPainterPath()
        path.addRoundedRect(r, 18, 18)
        p.setClipPath(path)
        grad = QLinearGradient(0, 0, self.width(), self.height())
        grad.setColorAt(0.0, QColor("#fdfefe"))
        grad.setColorAt(0.55, QColor("#f4faff"))
        grad.setColorAt(1.0, QColor("#fff9f2"))
        p.fillRect(r, grad)
        blue = QRadialGradient(QPointF(self.width() * 0.88, -self.height() * 0.08),
                               self.width() * 0.62)
        blue.setColorAt(0.0, QColor(56, 189, 248, 52))
        blue.setColorAt(1.0, QColor(56, 189, 248, 0))
        p.fillRect(r, blue)
        org = QRadialGradient(QPointF(-self.width() * 0.04, self.height() * 1.04),
                              self.width() * 0.55)
        org.setColorAt(0.0, QColor(255, 138, 31, 44))
        org.setColorAt(1.0, QColor(255, 138, 31, 0))
        p.fillRect(r, org)
        if self._pix is not None and not self._pix.isNull():
            scaled = self._pix.scaled(self.size(), Qt.KeepAspectRatioByExpanding,
                                      Qt.SmoothTransformation)
            p.setOpacity(0.92)
            p.drawPixmap(int((self.width() - scaled.width()) / 2),
                         int((self.height() - scaled.height()) / 2), scaled)
            p.setOpacity(1.0)
            p.fillRect(r, QColor(255, 255, 255, 46))
        p.setClipping(False)
        p.setPen(QPen(QColor("#e5eefb"), 1))
        p.setBrush(Qt.NoBrush)
        p.drawRoundedRect(r, 18, 18)
        p.end()


class Spinner(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(78, 78)
        self._angle = 0
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)

    def start(self):
        self._timer.start(16)

    def stop(self):
        self._timer.stop()

    def _tick(self):
        self._angle = (self._angle + 6) % 360
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        rect = QRectF(8, 8, self.width() - 16, self.height() - 16)
        pen = QPen(QColor("#ff8a1f"), 9)
        pen.setCapStyle(Qt.RoundCap)
        p.setPen(pen)
        p.drawArc(rect, int((90 - self._angle) * 16), 200 * 16)
        pen.setColor(QColor("#38bdf8"))
        p.setPen(pen)
        p.drawArc(rect, int((290 - self._angle) * 16), 70 * 16)
        p.end()


class WorldMapWidget(QWidget):
    """主页面世界地图与节点连线（自绘）。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(220)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        w, h = self.width(), self.height()
        r = QRectF(1, 1, w - 2, h - 2)
        p.setPen(QPen(QColor("#dcebfa"), 1))
        p.setBrush(QColor(255, 255, 255, 235))
        p.drawRoundedRect(r, 14, 14)
        p.setClipRect(r.adjusted(1, 1, -1, -1))
        # 顶部标签胶囊
        pill = QRectF(14, 12, 196, 24)
        p.setPen(QPen(QColor("#bfe0f7"), 1))
        p.setBrush(QColor("#eaf6ff"))
        p.drawRoundedRect(pill, 11, 11)
        p.setPen(QColor("#0369a1"))
        p.setFont(_font(8, True))
        p.drawText(pill, Qt.AlignCenter, "世界地图与实时地理位置访问")
        # 地球经纬网
        cx, cy = w * 0.5, h * 0.56
        p.setPen(QPen(QColor(158, 213, 242, 70), 1))
        p.setBrush(Qt.NoBrush)
        for rx, ry in ((w * 0.40, h * 0.36), (w * 0.29, h * 0.27), (w * 0.17, h * 0.17)):
            p.drawEllipse(QPointF(cx, cy), rx, ry)
        p.drawLine(QPointF(w * 0.10, cy), QPointF(w * 0.90, cy))
        p.drawLine(QPointF(cx, h * 0.14), QPointF(cx, h * 0.94))
        # 节点坐标
        sg = QPointF(w * 0.20, h * 0.64)
        hk = QPointF(w * 0.68, h * 0.52)
        jp = QPointF(w * 0.84, h * 0.72)
        # 虚线连线
        for a, b, color in ((sg, hk, "#38bdf8"), (sg, jp, "#0ea5e9"), (hk, jp, "#ff8a1f")):
            pen = QPen(QColor(color), 1.6, Qt.DashLine)
            pen.setDashPattern([5, 5])
            p.setPen(pen)
            path = QPainterPath(a)
            mid = QPointF((a.x() + b.x()) / 2, min(a.y(), b.y()) - h * 0.18)
            path.quadTo(mid, b)
            p.drawPath(path)
        nodes = ((sg, "SG", "#ff8a1f"), (hk, "HK", "#38bdf8"), (jp, "JP", "#0ea5e9"))
        for pos, name, color in nodes:
            halo = QRadialGradient(pos, 16)
            c = QColor(color)
            c.setAlpha(120)
            halo.setColorAt(0.0, c)
            halo.setColorAt(1.0, QColor(c.red(), c.green(), c.blue(), 0))
            p.setPen(Qt.NoPen)
            p.setBrush(QBrush(halo))
            p.drawEllipse(pos, 16, 16)
            p.setBrush(QColor(color))
            p.drawEllipse(pos, 4.5, 4.5)
            p.setPen(QColor("#5b6b82"))
            p.setFont(_font(8, True))
            p.drawText(QRectF(pos.x() + 10, pos.y() + 8, 36, 18), Qt.AlignLeft, name)
        p.end()


class TopologyWidget(QWidget):
    """清洗集群架构图（自绘，对应原型最后一屏）。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(480)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        w, h = self.width(), self.height()
        r = QRectF(1, 1, w - 2, h - 2)
        p.setPen(QPen(QColor("#dcebfa"), 1))
        p.setBrush(QColor(255, 255, 255, 190))
        p.drawRoundedRect(r, 14, 14)
        scale = min(w / 900.0, h / 520.0)
        p.translate((w - 900 * scale) / 2, (h - 520 * scale) / 2)
        p.scale(scale, scale)

        def txt(x, y, s, size=13, color="#0369a1", bold=True, align=Qt.AlignLeft):
            p.setFont(_font(int(size * 0.9), bold))
            p.setPen(QColor(color))
            p.drawText(QRectF(x, y - size, 420, size * 2.2), align, s)

        def arrow(x1, y1, x2, y2, color, width=2.5, dash=False):
            pen = QPen(QColor(color), width)
            if dash:
                pen.setDashPattern([7, 5])
            p.setPen(pen)
            p.drawLine(QPointF(x1, y1), QPointF(x2, y2))
            ang = __import__("math").atan2(y2 - y1, x2 - x1)
            import math
            for delta in (2.6, -2.6):
                ax = x2 - 11 * math.cos(ang + delta)
                ay = y2 - 11 * math.sin(ang + delta)
                p.drawLine(QPointF(x2, y2), QPointF(ax, ay))

        def circle(x, y, rad, fill=None, stroke=None, text=None, tc="#0369a1", fs=14):
            if fill is not None:
                p.setBrush(QColor(fill))
            else:
                p.setBrush(Qt.NoBrush)
            if stroke is not None:
                p.setPen(QPen(QColor(stroke), 2))
            else:
                p.setPen(Qt.NoPen)
            p.drawEllipse(QPointF(x, y), rad, rad)
            if text:
                p.setFont(_font(fs, True))
                p.setPen(QColor(tc))
                p.drawText(QRectF(x - rad, y - rad, rad * 2, rad * 2), Qt.AlignCenter, text)

        txt(40, 120, "Attacker（DDoS）", 16, "#ea6a0a")
        txt(40, 330, "User（正常用户）", 16, "#0369a1")
        arrow(160, 112, 288, 168, "#ff8a1f", 2.5, True)
        arrow(160, 118, 288, 252, "#ff8a1f", 2.5, True)
        arrow(160, 322, 288, 262, "#0ea5e9", 3.0)

        pen = QPen(QColor("#7cc7ef"), 1.5, Qt.DashLine)
        p.setPen(pen)
        p.setBrush(QColor(255, 255, 255, 80))
        p.drawRoundedRect(QRectF(238, 76, 284, 270), 18, 18)
        txt(238, 64, "「四从一主」集群网，互相连通", 12, "#0369a1")
        for x1, y1, x2, y2 in ((320, 165, 440, 133), (320, 255, 440, 292),
                               (320, 165, 320, 255), (448, 133, 448, 292)):
            p.setPen(QPen(QColor("#bcd7ee"), 1.5, Qt.DashLine))
            p.drawLine(QPointF(x1, y1), QPointF(x2, y2))
        circle(315, 162, 30, "#ffffff", "#0ea5e9", "S1", "#0369a1", 14)
        circle(315, 258, 30, "#ffffff", "#0ea5e9", "S2", "#0369a1", 14)
        circle(448, 128, 30, "#ffffff", "#0ea5e9", "S3", "#0369a1", 14)
        circle(448, 296, 30, "#ffffff", "#0ea5e9", "S4", "#0369a1", 14)

        p.setPen(Qt.NoPen)
        p.setBrush(QColor(255, 138, 31, 40))
        p.drawEllipse(QPointF(392, 212), 46, 46)
        grad = QLinearGradient(354, 180, 430, 250)
        grad.setColorAt(0, QColor("#ff8a1f"))
        grad.setColorAt(1, QColor("#ffa94d"))
        p.setBrush(QBrush(grad))
        p.drawEllipse(QPointF(392, 212), 42, 42)
        p.setPen(QColor("#ffffff"))
        p.setFont(_font(15, True))
        p.drawText(QRectF(350, 190, 84, 44), Qt.AlignCenter, "aBGP")

        arrow(438, 212, 648, 212, "#0ea5e9", 4.0)
        txt(500, 196, "正常流量经 aBGP 转发", 12, "#0369a1", False)
        p.setPen(QPen(QColor("#0ea5e9"), 2))
        p.setBrush(QColor("#eaf6ff"))
        p.drawRoundedRect(QRectF(662, 182, 128, 60), 12, 12)
        p.setFont(_font(12, True))
        p.setPen(QColor("#0369a1"))
        p.drawText(QRectF(662, 192, 128, 20), Qt.AlignCenter, "target")
        p.drawText(QRectF(662, 212, 128, 20), Qt.AlignCenter, "Server")

        txt(590, 110, "DDoS 被引导至各 Sn 的「死端口」", 12, "#c2570c")
        txt(590, 132, "aBGP 用随机 IP/ID（注册时从 BGP 池分配）管理 Sn", 11, "#5b6b82", False)
        txt(590, 154, "每个 Sn 跑 HeZong 进程与 aBGP 通信（专门连机）", 11, "#5b6b82", False)
        txt(590, 300, "控制每台机器清洗逻辑比率，别把 aBGP 拖垮", 11, "#c2570c")
        txt(40, 430, "类似 nezha（哪吒）面板，分配单个地址用", 12, "#5b6b82", False)
        txt(40, 458, "改地址流程：判断语法合法 → 判断是否在本前缀下 → 更换与更新，随后重启",
            12, "#5b6b82", False)
        p.end()


class MainWindow(QWidget):
    def __init__(self, client_module):
        super().__init__()
        self.client = client_module
        self._quitting = False
        self._drag = None
        self._connected = False
        self._connecting = False
        self._ip6 = "-"
        self._stats = {"active": "-", "up": "-", "down": "-", "total": "-", "sla": "-"}
        self._logs = []
        self._worker = None
        self._cert_worker = None
        self._cur_nav = "home"
        self._bg_net = None
        self._net_mgr = QNetworkAccessManager(self)
        self._region = {"restricted": False, "votes": 0, "known": 0, "signals": {}}
        self._region_done = False
        self._region_applied = False

        self.cfg_path = base_dir() / "antipole-tunnel-gui.json"
        self.cfg = dict(DEFAULT_CFG)
        self._load_cfg()

        self.setWindowTitle(APP)
        self.setWindowFlags(Qt.Window | Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.resize(1100, 780)
        self.setMinimumSize(1000, 700)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 16, 16, 16)
        self.backdrop = Backdrop(self)
        self.backdrop.set_bg_source(self.cfg.get("bg", ""))
        _shadow(self.backdrop, 34, 10, 48)
        outer.addWidget(self.backdrop)

        root = QVBoxLayout(self.backdrop)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        self.title_bar = TitleBar(self)
        root.addWidget(self.title_bar)

        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)

        self.login_page = self._build_login()
        self.loading_page = self._build_loading()
        self.main_frame = self._build_main()
        self.stack.addWidget(self.login_page)
        self.stack.addWidget(self.loading_page)
        self.stack.addWidget(self.main_frame)

        self.toast_lab = _label("", "toast")
        self.toast_lab.setParent(self.backdrop)
        self.toast_lab.setAlignment(Qt.AlignCenter)
        self.toast_lab.hide()
        self._toast_timer = QTimer(self)
        self._toast_timer.setSingleShot(True)
        self._toast_timer.timeout.connect(self.toast_lab.hide)

        self.events = queue.Queue()
        self._poll = QTimer(self)
        self._poll.timeout.connect(self._pump)
        self._poll.start(120)
        self._clock = QTimer(self)
        self._clock.timeout.connect(self._tick_clock)
        self._clock.start(1000)

        self._setup_tray()
        self._apply_bg(self.cfg.get("bg", ""))
        self._refresh_all()
        self.show_login()
        self._tick_clock()
        threading.Thread(target=self._detect_region_bg, daemon=True).start()

    def _detect_region_bg(self):
        try:
            result = detect_region()
        except Exception as e:                     # noqa: BLE001
            result = {"restricted": False, "votes": 0, "known": 0,
                      "signals": {}, "error": str(e)}
        self._region = result
        self._region_done = True

    # ---------------- 配置 ----------------
    def _load_cfg(self):
        if self.cfg_path.is_file():
            try:
                saved = json.loads(self.cfg_path.read_text(encoding="utf-8"))
                for key, value in saved.items():
                    self.cfg[key] = value
            except Exception:
                pass
        if not str(self.cfg.get("maps", "")).strip():
            self.cfg["maps"] = DEFAULT_MAPS

    def _save_cfg(self):
        try:
            self.cfg_path.write_text(json.dumps(self.cfg, ensure_ascii=False, indent=2),
                                     encoding="utf-8")
        except OSError as e:
            print(f"[gui] 配置保存失败: {e}")

    def _map_items(self):
        raw = str(self.cfg.get("maps", "")).replace(",", " ").split()
        out = []
        for item in raw:
            item = item.strip()
            if item and item not in out:
                out.append(item)
        return out

    def _set_maps(self, items):
        self.cfg["maps"] = "\n".join(items)
        self._save_cfg()
        self._refresh_maps()

    # ---------------- 托盘 ----------------
    def _setup_tray(self):
        self.tray = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        pix = QPixmap(64, 64)
        pix.fill(Qt.transparent)
        p = QPainter(pix)
        p.setRenderHint(QPainter.Antialiasing, True)
        path = QPainterPath()
        path.addRoundedRect(4, 4, 56, 56, 16, 16)
        grad = QLinearGradient(0, 0, 64, 64)
        grad.setColorAt(0, QColor("#ff8a1f"))
        grad.setColorAt(1, QColor("#38bdf8"))
        p.fillPath(path, grad)
        p.setPen(QColor("#ffffff"))
        p.setFont(_font(24, True))
        p.drawText(pix.rect(), Qt.AlignCenter, "A")
        p.end()
        self.setWindowIcon(QIcon(pix))
        self.tray = QSystemTrayIcon(QIcon(pix), self)
        menu = QMenu()
        act_show = QAction("显示主界面", self)
        act_quit = QAction("退出程序", self)
        act_show.triggered.connect(self._restore_from_tray)
        act_quit.triggered.connect(self.quit_app)
        menu.addAction(act_show)
        menu.addSeparator()
        menu.addAction(act_quit)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda reason: self._restore_from_tray()
            if reason == QSystemTrayIcon.DoubleClick else None)
        self.tray.show()

    def _restore_from_tray(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def close_to_tray(self):
        if self.tray is not None:
            self.hide()
            self.tray.showMessage(APP, "已最小化到系统托盘，隧道继续在后台运行",
                                  QSystemTrayIcon.Information, 1600)
        else:
            self.showMinimized()

    def closeEvent(self, event):
        if self._quitting:
            event.accept()
            return
        event.ignore()
        self.close_to_tray()

    def toggle_max(self):
        if self.isMaximized():
            self.showNormal()
        else:
            self.showMaximized()

    def quit_app(self):
        self._quitting = True
        self._disconnect()
        if self._cert_worker:
            self._cert_worker.stop()
        if self.tray is not None:
            self.tray.hide()
        self.close()
        QApplication.quit()

    # ---------------- 提示与时钟 ----------------
    def toast(self, text):
        self.toast_lab.setText(text)
        self.toast_lab.adjustSize()
        self.toast_lab.move(int((self.backdrop.width() - self.toast_lab.width()) / 2),
                            self.backdrop.height() - 56)
        self.toast_lab.show()
        self.toast_lab.raise_()
        self._toast_timer.start(1700)

    def _tick_clock(self):
        if hasattr(self, "lbl_time"):
            self.lbl_time.setText(time.strftime("%H:%M"))
        if self._region_done and not self._region_applied:
            self._region_applied = True
            self._refresh_access()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "toast_lab") and self.toast_lab.isVisible():
            self.toast_lab.move(int((self.backdrop.width() - self.toast_lab.width()) / 2),
                                self.backdrop.height() - 56)

    # ---------------- 登录页 ----------------
    def _build_login(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 26)
        lay.setAlignment(Qt.AlignCenter)
        card = QFrame()
        card.setObjectName("glassCard")
        card.setFixedWidth(460)
        _shadow(card, 30, 10, 40)
        c = QVBoxLayout(card)
        c.setContentsMargins(34, 26, 34, 22)
        c.setSpacing(10)

        brand = QHBoxLayout()
        brand.setAlignment(Qt.AlignCenter)
        logo = QLabel("A")
        logo.setFixedSize(34, 34)
        logo.setAlignment(Qt.AlignCenter)
        logo.setStyleSheet("background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #ff8a1f, stop:1 #ffa94d);"
                           "color: #fff; border-radius: 9px; font-size: 16px; font-weight: bold;")
        brand.addWidget(logo)
        brand.addWidget(_label("antipole", "brandName"))
        brand.addWidget(_label("安全接入客户端", "brandSub"))
        c.addLayout(brand)
        c.addSpacing(2)

        ava_row = QHBoxLayout()
        ava_row.setAlignment(Qt.AlignCenter)
        ava = QPushButton(str(self.cfg.get("nick") or "A")[:1].upper())
        ava.setObjectName("avatar")
        ava.setFixedSize(72, 72)
        ava.setFocusPolicy(Qt.NoFocus)
        ava_row.addWidget(ava)
        c.addLayout(ava_row)
        self.login_avatar = ava

        self.login_lock = _label("客户端账号", "subText")
        self.login_lock.setAlignment(Qt.AlignCenter)
        c.addWidget(self.login_lock)

        self.ed_server = QLineEdit(self.cfg.get("server", ""))
        self.ed_server.setPlaceholderText("接入地址，如 [abgp.2008828.xyz]:18281")
        self.ed_token = QLineEdit(self.cfg.get("token", ""))
        self.ed_token.setPlaceholderText("UserID（隧道令牌）")
        self.ed_token.setEchoMode(QLineEdit.Password)
        self.ed_maps = QLineEdit(str(self.cfg.get("maps", DEFAULT_MAPS)).replace("\n", " "))
        self.ed_maps.setPlaceholderText("端口映射，默认 22 80 443 8080 8443")
        for w in (self.ed_server, self.ed_token, self.ed_maps):
            c.addWidget(w)

        row = QHBoxLayout()
        self.chk_remember = QCheckBox("记住我")
        self.chk_remember.setChecked(bool(self.cfg.get("remember", True)))
        row.addWidget(self.chk_remember)
        row.addStretch(1)
        hint = _label("账号由管理员分配", "hintText")
        row.addWidget(hint)
        c.addLayout(row)

        btn = QPushButton("登 入")
        btn.setObjectName("primary")
        btn.setFixedHeight(44)
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(self._login_clicked)
        c.addWidget(btn)
        c.addSpacing(4)

        foot = QLabel("默认映射常用端口（22、80、443、8080、8443）；53 等敏感端口默认关闭")
        foot.setObjectName("hintText")
        foot.setAlignment(Qt.AlignCenter)
        c.addWidget(foot)

        lay.addWidget(card)
        return page

    def _login_clicked(self):
        server = self.ed_server.text().strip()
        token = self.ed_token.text().strip()
        maps_text = self.ed_maps.text().strip()
        if not server or not token:
            QMessageBox.warning(self, APP, "接入地址与 UserID 不能为空")
            return
        try:
            items = self._parse_maps(maps_text)
        except ValueError as e:
            QMessageBox.warning(self, APP, str(e))
            return
        self.cfg["server"] = server
        self.cfg["token"] = token
        self.cfg["maps"] = "\n".join(items) if items else DEFAULT_MAPS
        self.cfg["remember"] = bool(self.chk_remember.isChecked())
        self._save_cfg()
        self.login_avatar.setText((self.cfg.get("nick") or "A")[:1].upper())
        self._refresh_maps()
        self.start_connect(from_login=True)

    def _parse_maps(self, text):
        raw = str(text or "").replace(",", " ").split()
        items = []
        for part in raw:
            self.client.parse_map(part)          # 校验格式，失败抛 ValueError
            if part not in items:
                items.append(part)
        return items

    # ---------------- 登录中页 ----------------
    def _build_loading(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 40)
        lay.setAlignment(Qt.AlignCenter)
        self.spinner = Spinner()
        lay.addWidget(self.spinner, 0, Qt.AlignHCenter)
        title = _label("稍等… 正在登入", "h1")
        title.setAlignment(Qt.AlignCenter)
        lay.addWidget(title)
        lay.addSpacing(12)

        card = QFrame()
        card.setObjectName("glassCard")
        card.setFixedWidth(560)
        _shadow(card, 24, 8, 30)
        c = QVBoxLayout(card)
        c.setContentsMargins(24, 16, 24, 18)
        c.setSpacing(10)
        cap = _label("连接状态", "subText")
        cap.setAlignment(Qt.AlignCenter)
        c.addWidget(cap)
        steps_row = QHBoxLayout()
        steps_row.setAlignment(Qt.AlignCenter)
        self._step_labels = []
        self._step_names = ("解析地址", "建立隧道", "验证身份")
        for i, text in enumerate(self._step_names):
            if i:
                line = QLabel("———")
                line.setObjectName("hintText")
                steps_row.addWidget(line)
            lab = QLabel(f"●  {text}")
            lab.setObjectName("subText")
            self._step_labels.append(lab)
            steps_row.addWidget(lab)
        c.addLayout(steps_row)
        c.addSpacing(4)
        self.loading_msg = _label("", "hintText", wrap=True)
        self.loading_msg.setAlignment(Qt.AlignCenter)
        c.addWidget(self.loading_msg)
        self.loading_back = QPushButton("返回修改")
        self.loading_back.setObjectName("ghost")
        self.loading_back.setCursor(Qt.PointingHandCursor)
        self.loading_back.clicked.connect(self.show_login)
        self.loading_back.hide()
        c.addWidget(self.loading_back, 0, Qt.AlignHCenter)
        lay.addWidget(card)
        lay.addSpacing(10)
        lay.addWidget(_label("长时间无响应时请检查网络后重试", "hintText"), 0, Qt.AlignHCenter)
        return page

    def _set_loading_step(self, active):
        for i, lab in enumerate(self._step_labels):
            name = self._step_names[i]
            if i < active:
                lab.setText(f"✓  {name}")
                lab.setStyleSheet("color:#0369a1; font-size:12px; font-weight:bold;")
            elif i == active:
                lab.setText(f"●  {name}")
                lab.setStyleSheet("color:#ea6a0a; font-size:12px; font-weight:bold;")
            else:
                lab.setText(f"●  {name}")
                lab.setStyleSheet("color:#94a3b8; font-size:12px; font-weight:bold;")

    def _show_loading(self):
        self.stack.setCurrentWidget(self.loading_page)
        self.title_bar.set_title("antipole 客户端")
        self.loading_msg.setText("")
        self.loading_back.hide()
        self._set_loading_step(0)
        self.spinner.start()

    def show_login(self):
        self._disconnect()
        self.stack.setCurrentWidget(self.login_page)
        self.title_bar.set_title("antipole 客户端")
        self.ed_server.setText(self.cfg.get("server", ""))
        self.ed_token.setText(self.cfg.get("token", ""))
        self.ed_maps.setText(str(self.cfg.get("maps", DEFAULT_MAPS)).replace("\n", " "))
        self.login_avatar.setText((self.cfg.get("nick") or "A")[:1].upper())
        self.login_lock.setText("客户端账号")

    # ---------------- 主框架 ----------------
    def _build_main(self):
        frame = QWidget()
        lay = QHBoxLayout(frame)
        lay.setContentsMargins(14, 0, 14, 14)
        lay.setSpacing(14)

        side = QFrame()
        side.setObjectName("sidePanel")
        side.setFixedWidth(190)
        sv = QVBoxLayout(side)
        sv.setContentsMargins(12, 18, 12, 14)
        sv.setSpacing(6)
        self.avatar_btn = QPushButton("A")
        self.avatar_btn.setObjectName("avatar")
        self.avatar_btn.setFixedSize(64, 64)
        self.avatar_btn.setCursor(Qt.PointingHandCursor)
        self.avatar_btn.setToolTip("返回主页面")
        self.avatar_btn.clicked.connect(lambda: self.navigate("home"))
        sv.addWidget(self.avatar_btn, 0, Qt.AlignHCenter)
        self.side_nick = _label(self.cfg.get("nick") or "alice", "subText")
        self.side_nick.setAlignment(Qt.AlignCenter)
        sv.addWidget(self.side_nick)
        sv.addSpacing(8)

        self.nav_buttons = {}
        nav_items = (("home", "主页面"), ("dns", "DNS 与证书"), ("tunnel", "端口映射"),
                     ("access", "接入网络"), ("settings", "设置"), ("help", "帮助"))
        for key, label in nav_items:
            btn = QPushButton(label)
            btn.setObjectName("nav")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda checked=False, k=key: self.navigate(k))
            self.nav_buttons[key] = btn
            sv.addWidget(btn)
        sv.addStretch(1)
        foot_line = QFrame()
        foot_line.setFixedHeight(1)
        foot_line.setStyleSheet("background: #e6eefb; border: none;")
        sv.addWidget(foot_line)
        for key, label in (("status", "运行状态"), ("topology", "清洗拓扑")):
            btn = QPushButton(label)
            btn.setObjectName("nav")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda checked=False, k=key: self.navigate(k))
            self.nav_buttons[key] = btn
            sv.addWidget(btn)
        quit_btn = QPushButton("退出程序")
        quit_btn.setObjectName("nav")
        quit_btn.setCursor(Qt.PointingHandCursor)
        quit_btn.setStyleSheet("color:#ea6a0a;")
        quit_btn.clicked.connect(self.quit_app)
        sv.addWidget(quit_btn)
        lay.addWidget(side)

        content_frame = QFrame()
        content_frame.setObjectName("glassPanel")
        cv = QVBoxLayout(content_frame)
        cv.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }"
                             "QScrollArea > QWidget > QWidget { background: transparent; }")
        self.pages = QStackedWidget()
        scroll.setWidget(self.pages)
        cv.addWidget(scroll)
        self.home_page = self._build_home()
        self.dns_page = self._build_dns()
        self.tunnel_page = self._build_tunnel()
        self.access_page = self._build_access()
        self.settings_page = self._build_settings()
        self.status_page = self._build_status()
        self.topology_page = self._build_topology()
        self.help_page = self._build_help()
        for w in (self.home_page, self.dns_page, self.tunnel_page, self.access_page,
                  self.settings_page, self.status_page, self.topology_page, self.help_page):
            self.pages.addWidget(w)
        lay.addWidget(content_frame, 1)
        return frame

    def _page_shell(self, title, subtitle=""):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(12)
        head = QHBoxLayout()
        head.addWidget(_label(title, "h1"))
        if subtitle:
            sub = _label(subtitle, "hSub")
            sub.setContentsMargins(8, 6, 0, 0)
            head.addWidget(sub, 0, Qt.AlignBottom)
        head.addStretch(1)
        lay.addLayout(head)
        return w, lay, head

    # ---------------- 主页面 ----------------
    def _stat_card(self, key, val_text, val_style="cardVal", sub=""):
        card = QFrame()
        card.setObjectName("rowCard")
        card.setStyleSheet("QFrame#rowCard { background: #ffffff; border: 1px solid #dcebfa; border-radius: 14px; }")
        v = QVBoxLayout(card)
        v.setContentsMargins(16, 12, 16, 12)
        v.setSpacing(4)
        v.addWidget(_label(key, "cardKey"))
        val = _label(val_text, val_style)
        v.addWidget(val)
        sublab = _label(sub, "hintText")
        v.addWidget(sublab)
        return card, val, sublab

    def _build_home(self):
        w, lay, head = self._page_shell("欢迎回来！", "点击头像随时返回主页面")
        self.home_pill = _label("未连接", "pillWarn")
        head.addWidget(self.home_pill)
        stats = QHBoxLayout()
        stats.setSpacing(12)
        c1, self.lbl_home_state, self.lbl_home_ipsub = self._stat_card("连接状态", "未连接", "cardVal", "公网地址：-")
        c2, self.lbl_home_rate, self.lbl_home_ratesub = self._stat_card("实时速率", "↑ -  ↓ -", "cardValSkySm", "每 10 秒刷新")
        c3, self.lbl_home_active, self.lbl_home_activesub = self._stat_card("活跃连接", "0", "cardValOrg", "端口映射：-")
        c4, self.lbl_home_total, self.lbl_home_totalsub = self._stat_card("累计流量", "-", "cardValSm", "SLA：-")
        for c in (c1, c2, c3, c4):
            stats.addWidget(c, 1)
        lay.addLayout(stats)
        self.world_map = WorldMapWidget()
        lay.addWidget(self.world_map)
        foot = QHBoxLayout()
        foot.setSpacing(18)
        foot.addWidget(_label("当前网速：", "subText"))
        self.lbl_foot_speed = _label("-", "subText")
        self.lbl_foot_speed.setStyleSheet("color:#ea6a0a; font-weight:bold;")
        foot.addWidget(self.lbl_foot_speed)
        foot.addWidget(_label("当前公网地址：", "subText"))
        self.lbl_foot_addr = _label(self._ip6, "subText")
        self.lbl_foot_addr.setStyleSheet("color:#0369a1; font-family: Consolas; font-weight:bold;")
        foot.addWidget(self.lbl_foot_addr)
        copy_btn = QPushButton("复制")
        copy_btn.setObjectName("ghost")
        copy_btn.setCursor(Qt.PointingHandCursor)
        copy_btn.clicked.connect(lambda: self._copy(self.lbl_foot_addr.text(), "已复制公网地址"))
        foot.addWidget(copy_btn)
        foot.addStretch(1)
        foot.addWidget(_label("时间：", "subText"))
        self.lbl_time = _label("", "subText")
        self.lbl_time.setStyleSheet("color:#0369a1; font-weight:bold;")
        foot.addWidget(self.lbl_time)
        self.home_conn_btn = QPushButton("连接")
        self.home_conn_btn.setObjectName("primary")
        self.home_conn_btn.setCursor(Qt.PointingHandCursor)
        self.home_conn_btn.clicked.connect(self._toggle_connection)
        foot.addWidget(self.home_conn_btn)
        lay.addLayout(foot)
        lay.addWidget(_label("配置保存在程序同目录 antipole-tunnel-gui.json，下次打开自动回填", "hintText"))
        lay.addStretch(1)
        return w

    # ---------------- DNS 与证书 ----------------
    def _build_dns(self):
        w, lay, head = self._page_shell("DNS 与证书", "证书安全存放于本地 certs 目录")
        card = QFrame()
        card.setObjectName("glassCard")
        cv = QVBoxLayout(card)
        cv.setContentsMargins(20, 18, 20, 18)
        cv.setSpacing(10)

        self.cert_status_labels = {}
        row_defs = (("crt", "HTTPS 证书（tls.crt）", "未生成"),
                    ("key", "TLS 私钥（tls.key）", "未生成"))
        for key, label_text, default in row_defs:
            row = QFrame()
            row.setObjectName("rowCard")
            rl = QHBoxLayout(row)
            rl.setContentsMargins(14, 10, 14, 10)
            lab = _label(label_text, "rowLab")
            lab.setFixedWidth(170)
            rl.addWidget(lab)
            val = _label(default, "rowValMuted")
            rl.addWidget(val, 1)
            self.cert_status_labels[key] = val
            btn = QPushButton("打开目录")
            btn.setObjectName("ghost")
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(self._open_cert_dir)
            rl.addWidget(btn)
            cv.addWidget(row)

        row = QFrame()
        row.setObjectName("rowCard")
        rl = QHBoxLayout(row)
        rl.setContentsMargins(14, 10, 14, 10)
        lab = _label("证书申请域名", "rowLab")
        lab.setFixedWidth(170)
        rl.addWidget(lab)
        self.ed_domain = QLineEdit(self.cfg.get("domain", ""))
        self.ed_domain.setPlaceholderText("如 www.example.com，需先添加 AAAA 指向本账号公网地址")
        rl.addWidget(self.ed_domain, 1)
        self.cert_btn = QPushButton("一键申请 HTTPS 证书")
        self.cert_btn.setObjectName("primary")
        self.cert_btn.setCursor(Qt.PointingHandCursor)
        self.cert_btn.clicked.connect(self._request_cert)
        rl.addWidget(self.cert_btn)
        cv.addWidget(row)

        row = QFrame()
        row.setObjectName("rowCard")
        rl = QHBoxLayout(row)
        rl.setContentsMargins(14, 10, 14, 10)
        self.chk_renew = QCheckBox("证书自动续期")
        self.chk_renew.setChecked(bool(self.cfg.get("renew", False)))
        self.chk_renew.setFixedWidth(170)
        rl.addWidget(self.chk_renew)
        rl.addWidget(_label("剩余不足", "subText"))
        self.ed_renew_days = QLineEdit(str(self.cfg.get("renew_days", 30)))
        self.ed_renew_days.setFixedWidth(64)
        rl.addWidget(self.ed_renew_days)
        rl.addWidget(_label("天时自动重签（连接期间每 12 小时检查一次）", "subText"))
        rl.addStretch(1)
        btn = QPushButton("打开证书目录")
        btn.setObjectName("ghost")
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(self._open_cert_dir)
        rl.addWidget(btn)
        cv.addWidget(row)

        lay.addWidget(card)
        lay.addWidget(_label("域名需先添加 AAAA 记录指向本账号公网地址；证书申请与续期均经当前隧道完成",
                             "hintText"))
        lay.addStretch(1)
        return w

    def _refresh_certs(self):
        certs = base_dir() / "certs"
        crt = certs / "tls.crt"
        key = certs / "tls.key"
        for name, path in (("crt", crt), ("key", key)):
            lab = self.cert_status_labels.get(name)
            if not lab:
                continue
            if path.is_file():
                mtime = time.strftime("%m-%d %H:%M", time.localtime(path.stat().st_mtime))
                extra = ""
                if name == "crt":
                    try:
                        days = self.client.cert_days_left(path)
                        extra = f"，剩余 {days:.0f} 天"
                    except Exception:
                        pass
                lab.setText(f"{path.name}{extra}，更新于 {mtime}")
                lab.setObjectName("rowVal")
            else:
                lab.setText("未生成")
                lab.setObjectName("rowValMuted")
            lab.style().unpolish(lab)
            lab.style().polish(lab)

    def _open_cert_dir(self):
        target = base_dir() / "certs"
        try:
            target.mkdir(exist_ok=True)
        except OSError:
            pass
        if hasattr(os, "startfile"):
            os.startfile(str(target))

    def _sync_cert_cfg(self):
        """把证书页上的域名、自动续期开关与阈值同步进配置。"""
        if hasattr(self, "ed_domain"):
            self.cfg["domain"] = self.ed_domain.text().strip()
        if hasattr(self, "chk_renew"):
            self.cfg["renew"] = bool(self.chk_renew.isChecked())
        if hasattr(self, "ed_renew_days"):
            try:
                days = int(self.ed_renew_days.text().strip())
            except ValueError:
                days = 30
            self.cfg["renew_days"] = days if days > 0 else 30

    def _request_cert(self):
        if self._worker:
            QMessageBox.information(self, APP, "正在连接中，证书申请会单独建立连接，请先断开")
            return
        if self._cert_worker:
            QMessageBox.information(self, APP, "证书申请进行中，请稍候")
            return
        self._sync_cert_cfg()
        server = self.ed_server.text().strip() or self.cfg.get("server", "")
        token = self.ed_token.text().strip() or self.cfg.get("token", "")
        domain = self.ed_domain.text().strip()
        if not server or not token:
            QMessageBox.warning(self, APP, "请先填写接入地址与 UserID")
            return
        if not domain:
            QMessageBox.warning(self, APP, "请填写要申请证书的域名")
            return
        self.cfg["server"] = server
        self.cfg["token"] = token
        self.cfg["domain"] = domain
        self._save_cfg()
        self.cert_btn.setEnabled(False)
        self._append_log(f"[证书] 开始申请证书 {domain}（域名需已解析到本账号公网地址）")
        self._cert_worker = Worker(
            Options(server, token, [], cert=domain,
                    cert_dir=str(base_dir() / "certs")), self.events, mode="cert")
        self._cert_worker.start()
        self.toast("正在申请证书，请稍候")

    # ---------------- 端口映射 ----------------
    def _build_tunnel(self):
        w, lay, head = self._page_shell("端口映射", "公网端口与本机端口一一对应")
        self.tunnel_pill = _label("已配置 0 条", "pill")
        head.addWidget(self.tunnel_pill)
        btn_cfg = QPushButton("查看配置")
        btn_cfg.setObjectName("ghost")
        btn_cfg.setCursor(Qt.PointingHandCursor)
        btn_cfg.clicked.connect(self._show_config_modal)
        head.addWidget(btn_cfg)
        self.tunnel_bar = QFrame()
        self.tunnel_bar.setFixedHeight(8)
        self.tunnel_bar.setStyleSheet("background: #edf3fa; border-radius: 4px;")
        self.tunnel_bar.setMaximumWidth(280)
        lay.addWidget(self.tunnel_bar)
        self.lbl_tunnel_hint = _label("", "hintText")
        lay.addWidget(self.lbl_tunnel_hint)

        self.map_list = QVBoxLayout()
        self.map_list.setSpacing(8)
        lay.addLayout(self.map_list)

        add_card = QFrame()
        add_card.setObjectName("glassCard")
        al = QHBoxLayout(add_card)
        al.setContentsMargins(16, 12, 16, 12)
        al.setSpacing(10)
        self.ed_new_map = QLineEdit()
        self.ed_new_map.setPlaceholderText("本机端口，如 8080 或 127.0.0.1:9000")
        al.addWidget(self.ed_new_map, 1)
        btn_add = QPushButton("添加映射")
        btn_add.setObjectName("primary")
        btn_add.setCursor(Qt.PointingHandCursor)
        btn_add.clicked.connect(self._add_map)
        al.addWidget(btn_add)
        lay.addWidget(add_card)
        lay.addWidget(_label("未指定时用默认端口 22 80 443 8080 8443；53、179 及隧道自身端口等敏感端口默认关闭；修改后需断开重连生效",
                             "hintText"))
        lay.addStretch(1)
        return w

    def _refresh_maps(self):
        while self.map_list.count():
            item = self.map_list.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        items = self._map_items()
        self.tunnel_pill.setText(f"已配置 {len(items)} 条")
        self.lbl_tunnel_hint.setText(f"默认映射常用端口；当前 {len(items)} 条" +
                                      ("，已连接时修改需重连生效" if self._connected else ""))
        max_len = max(1, len(items), 8)
        self.tunnel_bar.setFixedWidth(int(280 * min(len(items) / 8.0, 1.0)))
        for item in items:
            row = QFrame()
            row.setObjectName("rowCard")
            rl = QHBoxLayout(row)
            rl.setContentsMargins(14, 10, 14, 10)
            dot = QLabel("●")
            dot.setStyleSheet("color:" + ("#0ea5e9" if self._connected else "#94a3b8") + "; font-size:11px;")
            rl.addWidget(dot)
            tag = _label("已生效" if self._connected else "待连接", "tag" if self._connected else "tagOff")
            rl.addWidget(tag)
            val = _label(self._map_desc(item), "rowVal")
            val.setStyleSheet("font-family: Consolas; font-weight: bold;")
            rl.addWidget(val, 1)
            btn_copy = QPushButton("复制")
            btn_copy.setObjectName("ghost")
            btn_copy.setCursor(Qt.PointingHandCursor)
            btn_copy.clicked.connect(lambda checked=False, it=item: self._copy(it, "已复制映射"))
            rl.addWidget(btn_copy)
            btn_del = QPushButton("删除")
            btn_del.setObjectName("danger")
            btn_del.setCursor(Qt.PointingHandCursor)
            btn_del.clicked.connect(lambda checked=False, it=item: self._del_map(it))
            rl.addWidget(btn_del)
            self.map_list.addWidget(row)

    def _map_desc(self, item):
        try:
            local_ip, local_port = self.client.parse_map(item)
        except ValueError:
            return item
        addr = self._ip6 if (self._connected and self._ip6 != "-") else "公网地址"
        local = f"{local_ip}:{local_port}"
        return f"[{addr}]:{local_port}  ←  本机 {local}"

    def _add_map(self):
        text = self.ed_new_map.text().strip()
        if not text:
            return
        try:
            _ip, port = self.client.parse_map(text)
        except ValueError as e:
            QMessageBox.warning(self, APP, str(e))
            return
        if port in SENSITIVE_PORTS:
            QMessageBox.warning(self, APP, f"端口 {port} 属于敏感端口或隧道自身端口，服务端默认禁止映射")
            return
        items = self._map_items()
        if text in items:
            self.toast("该映射已存在")
            return
        items.append(text)
        self._set_maps(items)
        self.ed_new_map.clear()
        self.toast("已添加映射" + ("，重连后生效" if self._connected else ""))

    def _del_map(self, item):
        items = [x for x in self._map_items() if x != item]
        self._set_maps(items)
        self._refresh_maps()
        self.toast("已删除映射")

    def _show_config_modal(self):
        maps = "\n".join(f"map = {m}" for m in self._map_items())
        text = (f"server = {self.cfg.get('server', '')}\n"
                f"token  = {self.cfg.get('token', '')}\n"
                f"{maps}\n"
                f"retry  = 5\nping   = 15\nstats  = 10")
        box = QMessageBox(self)
        box.setWindowTitle("当前配置")
        box.setText("隧道配置（不包含证书文件路径）")
        box.setDetailedText(text)
        copy_btn = box.addButton("复制配置", QMessageBox.ActionRole)
        box.addButton("关闭", QMessageBox.RejectRole)
        box.exec_()
        if box.clickedButton() is copy_btn:
            self._copy(text, "配置已复制")

    # ---------------- 接入网络 ----------------
    def _build_access(self):
        w, lay, head = self._page_shell("接入网络", "关键信息免点击直接可见")
        self.access_pill = _label("地区检测中", "pill")
        head.addWidget(self.access_pill)
        btn_recheck = QPushButton("重新检测地区")
        btn_recheck.setObjectName("ghost")
        btn_recheck.setCursor(Qt.PointingHandCursor)
        btn_recheck.clicked.connect(self._recheck_region)
        head.addWidget(btn_recheck)
        card = QFrame()
        card.setObjectName("glassCard")
        cv = QVBoxLayout(card)
        cv.setContentsMargins(20, 18, 20, 18)
        cv.setSpacing(10)

        def add_row(label_text, value_text="", copy_value=None):
            row = QFrame()
            row.setObjectName("rowCard")
            rl = QHBoxLayout(row)
            rl.setContentsMargins(14, 12, 14, 12)
            lab = _label(label_text, "rowLab")
            lab.setFixedWidth(170)
            rl.addWidget(lab)
            val = _label(value_text, "rowVal")
            val.setStyleSheet("font-family: Consolas; font-weight: bold;")
            rl.addWidget(val, 1)
            if copy_value is not None:
                btn = QPushButton("复制")
                btn.setObjectName("ghost")
                btn.setCursor(Qt.PointingHandCursor)
                btn.clicked.connect(lambda checked=False: self._copy(copy_value(), "已复制"))
                rl.addWidget(btn)
            cv.addWidget(row)
            return row, val

        _r, self.lbl_acc_server = add_row("接入地址", self.cfg.get("server", "-"),
                                          lambda: self.cfg.get("server", ""))
        _r, self.lbl_acc_ip = add_row("公网地址（静态 /128）", "-",
                                      lambda: self.lbl_acc_ip.text())
        _r, self.lbl_acc_token = add_row("UserID（隧道令牌）", self._mask(str(self.cfg.get("token", ""))),
                                         lambda: str(self.cfg.get("token", "")))
        _r, self.lbl_acc_maps = add_row("端口映射", "", None)
        self.acc_vless_row, self.lbl_acc_vless = add_row(
            "您的 Vless 地址", str(self.cfg.get("vless", "") or "未配置（本地配置可填写 vless 字段）"),
            lambda: str(self.cfg.get("vless", "")))
        lay.addWidget(card)

        warn = QFrame()
        warn.setObjectName("warnCard")
        wl = QVBoxLayout(warn)
        wl.setContentsMargins(18, 14, 18, 14)
        wl.setSpacing(6)
        wl.addWidget(_label("!  您的所在地不允许该项服务？", "warnTitle"))
        body = _label(
            "“您的国家/地区不支持此项服务，因此，我们拒绝为您启用它！"
            "请不要尝试通过代理等方式取得权限，否则您将违反 TOS，我们将直接删除您的帐号。”",
            "warnBody", wrap=True)
        wl.addWidget(body)
        self.lbl_region_basis = _label("地区判断依据：检测中", "warnNote", wrap=True)
        wl.addWidget(self.lbl_region_basis)
        wl.addWidget(_label("如认为判断有误，可联系支持申诉复核", "warnNote", wrap=True))
        self.acc_warn_frame = warn
        warn.hide()
        lay.addWidget(warn)
        lay.addWidget(_label("接入信息会随连接状态实时刷新；UserID、映射端口与 Vless 地址保存在本地配置文件中",
                             "hintText"))
        lay.addStretch(1)
        return w

    def _recheck_region(self):
        self._region_done = False
        self._region_applied = False
        self.access_pill.setText("地区检测中")
        self.access_pill.setObjectName("pill")
        self.access_pill.style().unpolish(self.access_pill)
        self.access_pill.style().polish(self.access_pill)
        threading.Thread(target=self._detect_region_bg, daemon=True).start()

    def _refresh_access(self):
        self.lbl_acc_server.setText(self.cfg.get("server", "-") or "-")
        self.lbl_acc_ip.setText(self._ip6 if self._connected else "-")
        self.lbl_acc_token.setText(self._mask(str(self.cfg.get("token", ""))))
        self.lbl_acc_maps.setText(f"{len(self._map_items())} 条（" + "、".join(self._map_items()) + "）")
        vless = str(self.cfg.get("vless", "") or "")
        self.lbl_acc_vless.setText(vless or "未配置（本地配置可填写 vless 字段）")
        region = self._region or {}
        restricted = bool(region.get("restricted"))
        if self._region_done:
            self.access_pill.setText("地区受限" if restricted else "地区正常")
            self.access_pill.setObjectName("pillWarn" if restricted else "pill")
            self.access_pill.style().unpolish(self.access_pill)
            self.access_pill.style().polish(self.access_pill)
            self.acc_vless_row.setVisible(not restricted)
            self.acc_warn_frame.setVisible(restricted)
            sig = region.get("signals", {})
            parts = []
            for key, name in (("ip", "IP 国别"), ("webrtc", "WebRTC"), ("dns", "DNS 与浏览器")):
                item = sig.get(key, {})
                parts.append(f"{name}：{item.get('detail', '未检测')}")
            self.lbl_region_basis.setText("地区判断依据（三路取多数）：" + "；".join(parts))

    # ---------------- 设置 ----------------
    def _build_settings(self):
        w, lay, head = self._page_shell("设置")
        btn_logout = QPushButton("退出登入")
        btn_logout.setObjectName("outlineBtn")
        btn_logout.setCursor(Qt.PointingHandCursor)
        btn_logout.clicked.connect(self.show_login)
        head.addWidget(btn_logout)
        btn_save = QPushButton("保 存")
        btn_save.setObjectName("primary")
        btn_save.setCursor(Qt.PointingHandCursor)
        btn_save.clicked.connect(self._save_settings)
        head.addWidget(btn_save)

        card = QFrame()
        card.setObjectName("glassCard")
        cv = QVBoxLayout(card)
        cv.setContentsMargins(20, 18, 20, 18)
        cv.setSpacing(10)
        cv.addWidget(_label("账户信息", "subText"))

        def field(label_text, widget):
            row = QFrame()
            row.setObjectName("rowCard")
            rl = QHBoxLayout(row)
            rl.setContentsMargins(14, 10, 14, 10)
            lab = _label(label_text, "rowLab")
            lab.setFixedWidth(170)
            rl.addWidget(lab)
            rl.addWidget(widget, 1)
            cv.addWidget(row)

        self.ed_set_ip = QLineEdit(self._ip6 if self._connected else "未连接")
        self.ed_set_ip.setReadOnly(True)
        field("您的 IP / 公网地址", self.ed_set_ip)
        self.ed_set_account = QLineEdit(self.cfg.get("server", ""))
        self.ed_set_account.setPlaceholderText("接入地址")
        field("您的接入地址", self.ed_set_account)
        self.ed_set_nick = QLineEdit(self.cfg.get("nick", "alice"))
        field("您的昵称及签名", self.ed_set_nick)
        self.ed_set_bg = QLineEdit(self.cfg.get("bg", ""))
        self.ed_set_bg.setPlaceholderText("本地图片路径或 https 背景图地址（留空用默认渐变）")
        field("背景图地址", self.ed_set_bg)

        cv.addWidget(_label("偏好设置", "subText"))
        lang_row = QFrame()
        lang_row.setObjectName("rowCard")
        ll = QHBoxLayout(lang_row)
        ll.setContentsMargins(14, 10, 14, 10)
        lab = _label("语言", "rowLab")
        lab.setFixedWidth(170)
        ll.addWidget(lab)
        self.btn_lang_zh = QPushButton("ZH-CN")
        self.btn_lang_zh.setObjectName("seg")
        self.btn_lang_zh.setCheckable(True)
        self.btn_lang_en = QPushButton("EN")
        self.btn_lang_en.setObjectName("seg")
        self.btn_lang_en.setCheckable(True)
        self.btn_lang_zh.clicked.connect(lambda: self._set_lang("ZH-CN"))
        self.btn_lang_en.clicked.connect(lambda: self._set_lang("EN"))
        ll.addWidget(self.btn_lang_zh)
        ll.addWidget(self.btn_lang_en)
        ll.addStretch(1)
        cv.addWidget(lang_row)
        self._sync_lang_buttons()
        lay.addWidget(card)
        lay.addWidget(_label("修改后点击保存生效；中文界面为默认，EN 仅切换偏好标记", "hintText"))
        lay.addStretch(1)
        return w

    def _set_lang(self, lang):
        self.cfg["lang"] = lang
        self._sync_lang_buttons()

    def _sync_lang_buttons(self):
        lang = self.cfg.get("lang", "ZH-CN")
        self.btn_lang_zh.setChecked(lang == "ZH-CN")
        self.btn_lang_en.setChecked(lang == "EN")

    def _save_settings(self):
        self.cfg["server"] = self.ed_set_account.text().strip()
        self.cfg["nick"] = self.ed_set_nick.text().strip() or "alice"
        self.cfg["bg"] = self.ed_set_bg.text().strip()
        self._save_cfg()
        self.side_nick.setText(self.cfg["nick"])
        self.avatar_btn.setText(self.cfg["nick"][:1].upper())
        self.login_avatar.setText(self.cfg["nick"][:1].upper())
        self.ed_server.setText(self.cfg["server"])
        self._apply_bg(self.cfg["bg"])
        self.toast("设置已保存")

    def _apply_bg(self, source):
        self.backdrop.set_bg_source(source)
        pix = None
        src = (source or "").strip()
        if src and not src.lower().startswith("http"):
            path = Path(src)
            if path.is_file():
                pix = QPixmap(str(path))
        elif src.lower().startswith("http"):
            self._fetch_bg(src)
            return
        self.backdrop.set_bg_pixmap(pix)

    def _fetch_bg(self, url):
        req = QNetworkRequest(self._to_url(url))
        reply = self._net_mgr.get(req)
        reply.finished.connect(lambda: self._on_bg_fetched(reply))

    @staticmethod
    def _to_url(text):
        from PyQt5.QtCore import QUrl
        return QUrl(text)

    def _on_bg_fetched(self, reply):
        if reply.error() == QNetworkReply.NoError:
            pix = QPixmap()
            pix.loadFromData(reply.readAll())
            self.backdrop.set_bg_pixmap(pix)
        reply.deleteLater()

    # ---------------- 运行状态 ----------------
    def _build_status(self):
        w, lay, head = self._page_shell("欢迎回来！")
        self.status_pill = _label("未连接", "pillWarn")
        head.addWidget(self.status_pill)
        mini = QHBoxLayout()
        mini.setSpacing(12)
        c1, self.lbl_st_tunnel, _s1 = self._stat_card("会话状态", "未连接", "cardVal")
        c2, self.lbl_st_ip, _s2 = self._stat_card("公网地址", "-", "cardValSky")
        c3, self.lbl_st_active, _s3 = self._stat_card("活跃连接", "0", "cardVal")
        c4, self.lbl_st_sla, _s4 = self._stat_card("SLA", "-", "cardValOrg")
        for c in (c1, c2, c3, c4):
            mini.addWidget(c, 1)
        lay.addLayout(mini)

        bar = QHBoxLayout()
        self.btn_connect = QPushButton("连接")
        self.btn_connect.setObjectName("primary")
        self.btn_connect.setCursor(Qt.PointingHandCursor)
        self.btn_connect.clicked.connect(self._toggle_connection)
        bar.addWidget(self.btn_connect)
        btn_clear = QPushButton("清空日志")
        btn_clear.setObjectName("ghost")
        btn_clear.setCursor(Qt.PointingHandCursor)
        btn_clear.clicked.connect(self._clear_logs)
        bar.addWidget(btn_clear)
        btn_dir = QPushButton("打开证书目录")
        btn_dir.setObjectName("ghost")
        btn_dir.setCursor(Qt.PointingHandCursor)
        btn_dir.clicked.connect(self._open_cert_dir)
        bar.addWidget(btn_dir)
        bar.addStretch(1)
        bar.addWidget(_label(f"日志仅保留最近 {LOG_KEEP} 行，超出自动清除；数据更新间隔 10 秒", "hintText"))
        lay.addLayout(bar)

        self.log_box = QPlainTextEdit()
        self.log_box.setObjectName("logBox")
        self.log_box.setReadOnly(True)
        self.log_box.setMaximumBlockCount(LOG_KEEP)
        self.log_box.setMinimumHeight(300)
        lay.addWidget(self.log_box, 1)
        return w

    def _append_log(self, line):
        stamp = time.strftime("%H:%M:%S")
        entry = f"[{stamp}] {line}"
        self._logs.append(entry)
        if len(self._logs) > LOG_KEEP:
            self._logs = self._logs[-LOG_KEEP:]
        if hasattr(self, "log_box"):
            self.log_box.appendPlainText(entry)
            sb = self.log_box.verticalScrollBar()
            sb.setValue(sb.maximum())
        if hasattr(self, "loading_msg") and self._connecting:
            self.loading_msg.setText(line[:120])

    def _clear_logs(self):
        self._logs.clear()
        if hasattr(self, "log_box"):
            self.log_box.clear()

    # ---------------- 拓扑 / 帮助 ----------------
    def _build_topology(self):
        w, lay, head = self._page_shell("清洗集群架构", "四从一主、死端口引流、清洗份额可控")
        self.topo = TopologyWidget()
        lay.addWidget(self.topo, 1)
        lay.addWidget(_label("攻击流量吸附到子节点死端口，正常流量由 aBGP 转发至目标服务器；清洗份额受控，避免主节点过载",
                             "hintText"))
        return w

    def _build_help(self):
        w, lay, head = self._page_shell("帮助")
        card = QFrame()
        card.setObjectName("glassCard")
        cv = QVBoxLayout(card)
        cv.setContentsMargins(20, 18, 20, 18)
        cv.setSpacing(12)
        items = (
            ("登录与接入", "填写接入地址（IPv6:端口）与 UserID（隧道令牌），点登入后自动建立隧道并进入主页面。"),
            ("端口映射", "默认映射 22 80 443 8080 8443；53、179 等敏感端口默认不映射，可在端口映射页增删，重连后生效。"),
            ("DNS 与证书", "证书保存在程序同目录 certs 下；申请前需把域名 AAAA 记录指向本账号公网地址。"),
            ("清洗集群", "攻击流量被引导至各子节点死端口，正常流量经 aBGP 转发，清洗份额由主节点控制。"),
        )
        for title_text, body in items:
            box = QVBoxLayout()
            box.setSpacing(2)
            box.addWidget(_label(title_text, "rowVal"))
            box.addWidget(_label(body, "hintText", wrap=True))
            cv.addLayout(box)
        row = QHBoxLayout()
        btn_topo = QPushButton("打开清洗拓扑")
        btn_topo.setObjectName("ghost")
        btn_topo.setCursor(Qt.PointingHandCursor)
        btn_topo.clicked.connect(lambda: self.navigate("topology"))
        row.addWidget(btn_topo)
        btn_dns = QPushButton("前往 DNS 与证书")
        btn_dns.setObjectName("ghost")
        btn_dns.setCursor(Qt.PointingHandCursor)
        btn_dns.clicked.connect(lambda: self.navigate("dns"))
        row.addWidget(btn_dns)
        row.addStretch(1)
        cv.addLayout(row)
        lay.addWidget(card)
        lay.addWidget(_label("如遇到登录、端口映射或证书问题，请携带账号信息联系管理员", "hintText"))
        lay.addStretch(1)
        return w

    # ---------------- 导航与状态刷新 ----------------
    def navigate(self, key):
        mapping = {"home": self.home_page, "dns": self.dns_page, "tunnel": self.tunnel_page,
                   "access": self.access_page, "settings": self.settings_page,
                   "status": self.status_page, "topology": self.topology_page,
                   "help": self.help_page}
        page = mapping.get(key)
        if page is None:
            return
        self._cur_nav = key
        self.pages.setCurrentWidget(page)
        for k, btn in self.nav_buttons.items():
            btn.setChecked(k == key)
        titles = {"home": "antipole 主页面", "dns": "antipole DNS 与证书",
                  "tunnel": "antipole 端口映射", "access": "antipole 接入网络",
                  "settings": "antipole 设置", "status": "antipole 运行状态",
                  "topology": "antipole 清洗集群架构", "help": "antipole 帮助"}
        self.title_bar.set_title(titles.get(key, APP))
        if key == "dns":
            self._refresh_certs()
        elif key == "tunnel":
            self._refresh_maps()
        elif key == "access":
            self._refresh_access()

    def _copy(self, text, ok_msg="已复制"):
        if not text:
            return
        QApplication.clipboard().setText(str(text))
        self.toast(ok_msg)

    @staticmethod
    def _mask(text):
        if not text:
            return "-"
        if len(text) <= 8:
            return text[:2] + "••••••"
        return text[:4] + "••••••••" + text[-3:]

    def _refresh_all(self):
        self._refresh_maps()
        self._refresh_certs()
        self._refresh_access()
        self._refresh_connection_ui()

    def _refresh_connection_ui(self):
        connected = self._connected
        pill_text = "已连接" if connected else "未连接"
        for pill in (getattr(self, "home_pill", None), getattr(self, "status_pill", None)):
            if pill is not None:
                pill.setText(pill_text)
                pill.setObjectName("pill" if connected else "pillWarn")
                pill.style().unpolish(pill)
                pill.style().polish(pill)
        if hasattr(self, "lbl_home_state"):
            self.lbl_home_state.setText("已连接" if connected else "未连接")
            addr = self._ip6 if connected else "-"
            self.lbl_home_ipsub.setText(f"公网地址：{addr}")
            self.lbl_foot_addr.setText(addr)
            self.lbl_st_tunnel.setText("运行中" if connected else "未连接")
            self.lbl_st_ip.setText(addr)
            self.ed_set_ip.setText(addr)
            self.btn_connect.setText("断开" if connected else "连接")
            self.btn_connect.setObjectName("outlineBtn" if connected else "primary")
            self.btn_connect.style().unpolish(self.btn_connect)
            self.btn_connect.style().polish(self.btn_connect)
            self.home_conn_btn.setText("断开" if connected else "连接")
            self.home_conn_btn.setObjectName("outlineBtn" if connected else "primary")
            self.home_conn_btn.style().unpolish(self.home_conn_btn)
            self.home_conn_btn.style().polish(self.home_conn_btn)
        self._refresh_access()

    def _focus_worker(self, from_login):
        """创建并启动 run 模式的 Worker。"""
        self._sync_cert_cfg()
        server = str(self.cfg.get("server", "")).strip()
        token = str(self.cfg.get("token", "")).strip()
        items = self._map_items() or DEFAULT_MAPS.replace("\n", " ").split()
        try:
            maps = [self.client.parse_map(x) for x in items]
        except ValueError as e:
            QMessageBox.warning(self, APP, str(e))
            return False
        renew_domain = self.cfg.get("domain", "").strip() if self.cfg.get("renew") else ""
        if self.cfg.get("renew") and not renew_domain:
            QMessageBox.warning(self, APP, "已勾选自动续期，请填写证书域名")
            return False
        try:
            renew_days = max(1, int(self.cfg.get("renew_days", 30)))
        except (TypeError, ValueError):
            renew_days = 30
        self._logs = []
        if hasattr(self, "log_box"):
            self.log_box.clear()
        self._connecting = True
        self._connected = False
        self._ip6 = "-"
        self._worker = Worker(Options(
            server, token, maps,
            cert_domain=renew_domain or None,
            cert_renew_days=renew_days,
            cert_dir=str(base_dir() / "certs")), self.events)
        self._worker.start()
        return True

    def start_connect(self, from_login=False):
        if self._worker:
            self.toast("已在连接中")
            return
        if self._cert_worker:
            QMessageBox.information(self, APP, "证书申请进行中，请稍候再连接")
            return
        if not str(self.cfg.get("server", "")).strip() or not str(self.cfg.get("token", "")).strip():
            self.show_login()
            return
        if from_login or self.stack.currentWidget() is self.login_page:
            self._show_loading()
        self._set_loading_step(0)
        if not self._focus_worker(from_login):
            if self.stack.currentWidget() is self.loading_page:
                self.show_login()
            return
        self._set_loading_step(1)
        QTimer.singleShot(600, lambda: self._set_loading_step(2))

    def _disconnect(self):
        worker = self._worker
        if worker:
            worker.stop()
            self._worker = None
        self._connected = False
        self._connecting = False
        self._ip6 = "-"
        self.spinner.stop()
        self._refresh_connection_ui()

    def _toggle_connection(self):
        if self._worker:
            self._disconnect()
            self.toast("已断开连接")
        else:
            self.start_connect(from_login=False)

    # ---------------- 消息泵 ----------------
    def _pump(self):
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "log":
                    self._handle_log(payload)
                elif kind == "state":
                    self._handle_state(payload)
        except queue.Empty:
            pass
        self._sync_stats_labels()

    def _handle_log(self, line):
        self._append_log(line)
        if "已连接 " in line and "静态地址" in line and not self._cert_worker:
            ip = line.split("静态地址")[-1].strip()
            self._ip6 = ip
            self._connected = True
            self._connecting = False
            self._refresh_connection_ui()
            if self.stack.currentWidget() is self.loading_page:
                self._set_loading_step(3)
                self.spinner.stop()
                QTimer.singleShot(360, self._enter_main)
        if "映射就绪：" in line or "映射失败：" in line or "证书已更新" in line or "证书已保存" in line:
            self._refresh_maps()
            self._refresh_certs()
        if line.startswith("[状态]"):
            self._parse_status(line)
        if ("认证失败" in line or "连接失败" in line) and self._connecting:
            self._connecting = False
            if self.stack.currentWidget() is self.loading_page:
                self.spinner.stop()
                self.loading_msg.setText(line)
                self.loading_back.show()

    def _parse_status(self, line):
        m = re.search(r"映射 (\d+) 个\s+活跃连接 (\d+)\s+上行 (\S+)\s+下行 (\S+)\s+"
                      r"累计 ↑(\S+) ↓(\S+)(?:\s+RTT (\S+))?\s+SLA ([\d.]+)%", line)
        if not m:
            return
        self._stats = {
            "active": m.group(2),
            "up": m.group(3),
            "down": m.group(4),
            "total": f"↑{m.group(5)}  ↓{m.group(6)}",
            "rtt": m.group(7) or "",
            "sla": m.group(8) + "%",
            "rate": f"↑ {m.group(3)}  ↓ {m.group(4)}",
        }

    def _sync_stats_labels(self):
        s = self._stats
        if hasattr(self, "lbl_home_rate"):
            self.lbl_home_rate.setText(s.get("rate", "↑ -  ↓ -"))
            rtt = s.get("rtt", "")
            self.lbl_home_ratesub.setText("每 10 秒刷新" + (f" · RTT {rtt}" if rtt else ""))
            self.lbl_home_active.setText(s.get("active", "-"))
            self.lbl_home_activesub.setText(f"端口映射：{len(self._map_items())} 个")
            self.lbl_home_total.setText(s.get("total", "-"))
            self.lbl_home_totalsub.setText(f"SLA：{s.get('sla', '-')}")
            self.lbl_foot_speed.setText(s.get("up", "-") + " / " + s.get("down", "-"))
            self.lbl_st_active.setText(s.get("active", "0"))
            self.lbl_st_sla.setText(s.get("sla", "-"))

    def _handle_state(self, payload):
        if payload == "stopped":
            was_connecting = self._connecting
            was_manual = self._worker is None
            self._worker = None
            self._connected = False
            self._connecting = False
            self.spinner.stop()
            self._refresh_connection_ui()
            if was_connecting and self.stack.currentWidget() is self.loading_page:
                if not self.loading_msg.text().strip():
                    self.loading_msg.setText("连接失败，请检查接入地址、UserID 与网络后重试")
                self.loading_back.show()
            elif not was_manual and self.stack.currentWidget() is self.main_frame:
                self.toast("连接已断开")
        elif payload == "cert-done":
            self._cert_worker = None
            self.cert_btn.setEnabled(True)
            self._refresh_certs()
            self.toast("证书申请结束")

    def _enter_main(self):
        self._refresh_all()
        self.stack.setCurrentWidget(self.main_frame)
        self.navigate("home")


def run_gui():
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication(sys.argv)
    app.setApplicationName(APP)
    app.setFont(_font(10))
    app.setStyleSheet(QSS)

    try:
        client = load_client()
    except Exception as e:                        # noqa: BLE001
        QMessageBox.critical(None, APP, f"初始化失败：{e}")
        return 1
    win = MainWindow(client)
    win.show()
    return app.exec_()


if __name__ == "__main__":
    if "--check" in sys.argv:
        module = load_client()
        print(f"{APP} v{__version__} 自检通过")
        print(f"  客户端模块 : {module.__file__}")
        print(f"  配置目录   : {base_dir()}")
        print(f"  映射解析   : {module.parse_map('8080')} / {module.parse_map('127.0.0.1:9000')}")
        nets = _load_cn_networks()
        print(f"  地区判断   : 中国 IP 段 {len(nets)} 条，"
              f"1.0.1.1={'中国' if _is_cn_ip('1.0.1.1') else '非中国'}，"
              f"8.8.8.8={'中国' if _is_cn_ip('8.8.8.8') else '非中国'}")
        sys.exit(0)
    sys.exit(run_gui())
