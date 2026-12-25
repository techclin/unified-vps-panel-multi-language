#!/usr/bin/env python3
"""Account and service manager for unified-vps-panel.

The panel edition of techclin/vps-autoscript: the same stack and this
same manager, plus the HTTPS web panel in web_panel.py (port 2083, first
visit guarded by a one-time setup code; see web_panel_control below). State,
service and environment names keep the vps-autoscript spelling on
purpose, so do not install both scripts on one VPS.

Original code. One JSON state file is the source of truth; the Xray config
is rendered from that state, tested with the xray binary when present, and
only then moved into place. No licence or IP check and no phone-home; the
only unasked network call is a cached city/ISP lookup for the menu
dashboard, refreshed in the background at most weekly and switched off
with VPS_AUTOSCRIPT_NO_GEO=1.

Layout this file expects (created by install.sh):

  HAProxy  TCP mode, TLS 443/8443/2096/2087 and HTTP 80/8080/8880. The
           reserved paths are recognised from the first request line and
           routed with PROXY protocol v2 to the loopback Xray WebSocket
           inbounds (/vmess 10001, /vless 10002, /trojan 10003, /ss
           10004) and the SSH/OpenVPN WebSocket proxies (/ssh-ws 10015,
           /ovpn-ws 10012); ACME and the tokenised downloads go to nginx
           on 127.0.0.1:10080, and every other payload, however malformed
           or pipelined, goes to the SSH payload proxy on 10016, which
           answers one 101 to an app that waits, no response at
           all to an app that pipelines its SSH banner, and bridges
           Dropbear (143) either way.
  nginx    gRPC on 443/80 behind HAProxy (loopback h2c 10008, by HTTP/2
           preface) and over TLS on 2053 (/vmess-grpc 10005, /vless-grpc
           10006, /trojan-grpc 10007), ACME webroot and client downloads.
  Xray     the inbounds above, Shadowsocks direct on 8388 (TCP/UDP), and
           a loopback StatsService API on 127.0.0.1:10085.
  SSH      OpenSSH 22/2222/2223, Dropbear 109/143, stunnel 445/777,
           OpenVPN TCP/UDP 1194, badvpn-udpgw on 127.0.0.1:7100/7200/7300.
  Hysteria Hysteria2 (QUIC) direct on UDP 443, UDP 20000-30000 redirected
           to 443 for port hopping, and a UDP 53 multiplexer sending
           non-DNS traffic to Hysteria and DNSTT TXT queries for the
           delegated zone to dnstt-server on 127.0.0.1:10053, whose
           upstream is OpenSSH on 127.0.0.1:2223. Hysteria's stats API is
           loopback-only on 127.0.0.1:10014.

Environment overrides (used by the local tests, harmless in production):
VPS_AUTOSCRIPT_STATE, VPS_AUTOSCRIPT_XRAY_CONFIG, VPS_AUTOSCRIPT_XRAY_BIN,
VPS_AUTOSCRIPT_XRAY_ACCESS_LOG, VPS_AUTOSCRIPT_ETC_DIR,
VPS_AUTOSCRIPT_DOWNLOAD_TOKEN, VPS_AUTOSCRIPT_TELEGRAM_ENV,
VPS_AUTOSCRIPT_WEBROOT, VPS_AUTOSCRIPT_SYSTEMD_DIR, VPS_AUTOSCRIPT_SHADOW,
VPS_AUTOSCRIPT_AUTO_REBOOT, VPS_AUTOSCRIPT_LOCALTIME,
VPS_AUTOSCRIPT_TIMEZONE_FILE,
and VPS_AUTOSCRIPT_TEST=1, which drops the root requirement and skips
system-mutating commands (systemctl, useradd, certbot and friends) so the
state/config logic can be unit-tested in a temp directory.
"""
import argparse
import base64
import contextlib
import datetime
import fcntl
import getpass
import grp
import hashlib
import html
import io
import ipaddress
import json
import math
import os
import pwd
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import unicodedata
import uuid
try:
    import zoneinfo
except ImportError:  # Python 3.7/3.8: Debian 10, Ubuntu 20.04
    zoneinfo = None
import importlib.util


def _load_i18n():
    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in (os.path.join(here, "i18n.py"),
                      "/usr/local/lib/vps-autoscript/i18n.py"):
        if os.path.isfile(candidate):
            spec = importlib.util.spec_from_file_location("vps_i18n", candidate)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise ImportError("i18n.py is missing; rerun the installer")


i18n = _load_i18n()
t = i18n.t
_ = i18n.t

TEST_MODE = os.environ.get("VPS_AUTOSCRIPT_TEST") == "1"
ETC_DIR = os.environ.get("VPS_AUTOSCRIPT_ETC_DIR", "/etc/vps-autoscript")
STATE_PATH = os.environ.get("VPS_AUTOSCRIPT_STATE", f"{ETC_DIR}/state.json")
XRAY_CONFIG = os.environ.get("VPS_AUTOSCRIPT_XRAY_CONFIG",
                             "/usr/local/etc/xray/config.json")
XRAY_BIN = os.environ.get("VPS_AUTOSCRIPT_XRAY_BIN", "/usr/local/bin/xray")
XRAY_API = os.environ.get("VPS_AUTOSCRIPT_XRAY_API", "127.0.0.1:10085")
ACCESS_LOG = os.environ.get("VPS_AUTOSCRIPT_XRAY_ACCESS_LOG",
                            "/var/log/vps-autoscript/xray-access.log")
DOWNLOAD_TOKEN_PATH = os.environ.get("VPS_AUTOSCRIPT_DOWNLOAD_TOKEN",
                                     f"{ETC_DIR}/download-token")
TELEGRAM_ENV = os.environ.get("VPS_AUTOSCRIPT_TELEGRAM_ENV",
                              f"{ETC_DIR}/telegram.env")
TLS_DIR = os.environ.get("VPS_AUTOSCRIPT_TLS_DIR", f"{ETC_DIR}/tls")
TLS_REFRESH = os.environ.get(
    "VPS_AUTOSCRIPT_TLS_REFRESH", "/usr/local/lib/vps-autoscript/tls-refresh.sh")
WEBROOT = os.environ.get("VPS_AUTOSCRIPT_WEBROOT", "/var/www/html")
SYSTEMD_DIR = os.environ.get("VPS_AUTOSCRIPT_SYSTEMD_DIR", "/etc/systemd/system")
SHADOW_PATH = os.environ.get("VPS_AUTOSCRIPT_SHADOW", "/etc/shadow")
AUTH_LOG = os.environ.get("VPS_AUTOSCRIPT_AUTH_LOG", "/var/log/auth.log")
DANTE_LOG = os.environ.get("VPS_AUTOSCRIPT_DANTE_LOG",
                           "/var/log/vps-autoscript/danted.log")
OPENVPN_PENDING = os.environ.get(
    "VPS_AUTOSCRIPT_OPENVPN_PENDING",
    "/run/vps-autoscript/openvpn-pending.json")
OPENVPN_MGMT = {"tcp": 10020, "udp": 10021}
SLOWDNS_SETUP = os.environ.get(
    "VPS_AUTOSCRIPT_SLOWDNS_SETUP",
    "/usr/local/lib/vps-autoscript/slowdns-setup.sh")
REPO_RAW = os.environ.get(
    "VPS_AUTOSCRIPT_RAW",
    "https://raw.githubusercontent.com/techclin/unified-vps-panel-multi-language/main")
# Released versions. install.sh is the only place SCRIPT_VERSION lives;
# it writes VERSION_FILE after a successful verification, and the panels
# only ever read that marker plus the released versions.json on main.
# A release installer is fetched from its exact commit under
# REPO_RAW_BASE, never from a branch, so the file checked is the file
# that was released.
EDITION = "unified-vps-panel-multi-language"
# Display names are proper nouns: never translated, and never used as
# internal edition/state/service identifiers.
DISPLAY_NAME = "UNIFIED VPS GLOBAL"
BRAND_NAME = "© TECHCLIN"
REPO_RAW_BASE = os.environ.get(
    "VPS_AUTOSCRIPT_RAW_BASE",
    "https://raw.githubusercontent.com/techclin/"
    "unified-vps-panel-multi-language").rstrip("/")
VERSIONS_URL = os.environ.get("VPS_AUTOSCRIPT_VERSIONS_URL",
                              f"{REPO_RAW_BASE}/main/versions.json")
VERSION_FILE = os.environ.get("VPS_AUTOSCRIPT_VERSION_FILE",
                              f"{ETC_DIR}/version.json")
STATE_VERSION = 2   # the state.json format this code writes
OPENVPN_STATUS_LOGS = os.environ.get(
    "VPS_AUTOSCRIPT_OPENVPN_STATUS",
    "/var/log/openvpn-tcp-status.log,/var/log/openvpn-udp-status.log").split(",")
OPENVPN_SERVER_DIR = os.environ.get("VPS_AUTOSCRIPT_OPENVPN_DIR",
                                    "/etc/openvpn/server")
LIB_DIR = os.environ.get("VPS_AUTOSCRIPT_LIB_DIR",
                         "/usr/local/lib/vps-autoscript")
# The Ports menu's saved choice, beside state.json but never in it:
# the installer applies it before any account state exists, and a
# rerun or update must preserve a closed box exactly as found.
PORTS_STATE_PATH = os.environ.get("VPS_AUTOSCRIPT_PORTS_STATE",
                                  f"{ETC_DIR}/ports.json")
UFW_DEFAULT_PATH = os.environ.get("VPS_AUTOSCRIPT_UFW_DEFAULT",
                                  "/etc/default/ufw")
NAT_SCRIPT_PATH = os.environ.get("VPS_AUTOSCRIPT_NAT_SCRIPT",
                                 f"{LIB_DIR}/nat.sh")
HYSTERIA_CONFIG = os.environ.get("VPS_AUTOSCRIPT_HYSTERIA_CONFIG",
                                 f"{ETC_DIR}/hysteria.yaml")
HYSTERIA_BIN = os.environ.get("VPS_AUTOSCRIPT_HYSTERIA_BIN",
                              f"{LIB_DIR}/hysteria")
HYSTERIA_UNIT = "vps-autoscript-hysteria"
HYSTERIA_STATS = os.environ.get("VPS_AUTOSCRIPT_HYSTERIA_STATS",
                                "127.0.0.1:10014")
UDP53_CONFIG = os.environ.get("VPS_AUTOSCRIPT_UDP53_CONFIG",
                              f"{ETC_DIR}/udp53.json")
UDP53_UNIT = "vps-autoscript-udp53"
OPENVPN_DNS_UNIT = "vps-autoscript-openvpn-dns"
DNSTT_BIN = os.environ.get("VPS_AUTOSCRIPT_DNSTT_BIN",
                           f"{LIB_DIR}/dnstt-server")
DNSTT_DIR = os.environ.get("VPS_AUTOSCRIPT_DNSTT_DIR", f"{ETC_DIR}/dnstt")
DNSTT_ENV = os.environ.get("VPS_AUTOSCRIPT_DNSTT_ENV", f"{ETC_DIR}/dnstt.env")
DNSTT_UNIT = "vps-autoscript-dnstt"
# dnstt-server's -mtu is the largest DNS response payload it will send,
# and it does not clamp per query: a resolver advertising less than
# -mtu gets FORMERR and no tunnel. 1232 is upstream's default (the DNS
# Flag Day size) and the largest choice offered -- never raised here,
# because a few percent where every resolver allows it is not worth a
# tunnel that stops working on carrier resolvers. But a real resolver
# class advertises exactly 1231 -- 6,805 FORMERR'd queries on one live
# box at 1232 -- so 1231 is this project's default: working through
# that class costs 1 byte of effective MTU (932 to 931, measured on
# the pinned binary). 1024 and 512 are slower compatibility fallbacks
# only, in this order on every panel.
#
# Migration: published v1.0.1 has no dnstt.mtu in state (its setup
# wrote only domain/tns/enabled, and it passed no -mtu at all), so
# missing/invalid -> 1231 covers real users, fresh setup included.
# An explicit valid 1232/1024/512 is preserved: the selector was
# never published before this build, but setup in an unreleased
# v1.0.2 build could auto-write 1232, and that is indistinguishable
# from a deliberate 1232, so explicit values are never overridden.
DNSTT_MTUS = (1231, 1232, 1024, 512)
DNSTT_DEFAULT_MTU = 1231
DNSTT_MTU_OPTIONS = ((1231, "1231 · default"), (1232, "1232"),
                      (1024, "1024"), (512, "512"))
DNSTT_MTU_NOTE = ("1231 is the default because it works with resolvers "
                  "that advertise 1231. 1232 carries 1 byte more per "
                  "response, but queries from those resolvers are "
                  "rejected; 1024 and 512 are slower compatibility "
                  "fallbacks. Clients need no matching setting. A "
                  "short t. domain helps upload, and using several "
                  "resolvers at once is a phone-app setting, not a "
                  "server one. A change while DNSTT is on restarts "
                  "DNSTT.")
# No trailing full stop: the login screens add one, as for every note.
DNSTT_SHARED_NOTE = ("DNSTT lands on OpenSSH, so only OpenSSH sessions "
                     "are shown. Public OpenSSH on 22/2222 is included; "
                     "the route a session arrived by is not separated")
OPENSSH_COMMS = ("sshd", "sshd-session")
PAYLOAD_UNIT = "vps-autoscript-ssh-payload"
BANNER_PATH = os.environ.get("VPS_AUTOSCRIPT_BANNER", f"{ETC_DIR}/banner.txt")
BANNER_SAVED_PATH = os.environ.get(
    "VPS_AUTOSCRIPT_BANNER_SAVED", f"{ETC_DIR}/banner.saved.txt")
BANNER_PLAIN_PATH = os.environ.get(
    "VPS_AUTOSCRIPT_BANNER_PLAIN", f"{ETC_DIR}/banner.plain.txt")
SSH_ACCOUNTING_PATH = os.environ.get(
    "VPS_AUTOSCRIPT_SSH_ACCOUNTING", f"{ETC_DIR}/ssh-accounting.json")
AUTO_REBOOT_PATH = os.environ.get(
    "VPS_AUTOSCRIPT_AUTO_REBOOT", f"{ETC_DIR}/auto-reboot.json")
LOCALTIME_PATH = os.environ.get("VPS_AUTOSCRIPT_LOCALTIME",
                                "/etc/localtime")
TIMEZONE_PATH = os.environ.get("VPS_AUTOSCRIPT_TIMEZONE_FILE",
                               "/etc/timezone")
# Official Ookla Speedtest CLI 1.2.0, x86_64 static build. Proprietary,
# under Ookla's own terms (not GPL, never bundled in this repo): the
# installer downloads it from Ookla, and a first test retries the same
# download if that one failed. Both hashes are pinned -- the tarball as
# downloaded, and the binary inside it -- and install.sh carries the
# same two, so update all of them together.
SPEEDTEST_BIN = os.environ.get("VPS_AUTOSCRIPT_SPEEDTEST_BIN",
                               f"{LIB_DIR}/speedtest")
SPEEDTEST_CACHE = os.environ.get("VPS_AUTOSCRIPT_SPEEDTEST_CACHE",
                                 f"{ETC_DIR}/speedtest-last.json")
# None means speedtest-history.json beside the cache, so an overridden
# cache takes its history with it.
SPEEDTEST_HISTORY = os.environ.get("VPS_AUTOSCRIPT_SPEEDTEST_HISTORY")
SPEEDTEST_HISTORY_MAX = 20
SPEEDTEST_TIMEOUT = 120  # seconds, the hard stop for one test
SPEEDTEST_URL = ("https://install.speedtest.net/app/cli/"
                 "ookla-speedtest-1.2.0-linux-x86_64.tgz")
SPEEDTEST_SHA256 = "5690596c54ff9bed63fa3732f818a05dbc2db19ad36ed68f21ca5f64d5cfeeb7"
SPEEDTEST_BIN_SHA256 = "31f1124c5ab8acdae6b9fe1741e704df420f9f2e7d429679fabe62075453c051"
# Web panel (web_panel.py). The environment names are web_panel.py's own
# contract, mirrored here so the menu can report and control the panel
# without importing it: web_panel.py imports this file, so an import
# back would be circular. Everything here talks to it by subprocess.
WEB_PANEL_UNIT = "vps-autoscript-web-panel"
WEB_PANEL_AUTH = os.environ.get("VPS_AUTOSCRIPT_PANEL_AUTH",
                                f"{ETC_DIR}/web-panel.json")
try:
    WEB_PANEL_PORT = int(os.environ.get("VPS_AUTOSCRIPT_PANEL_PORT", "2083"))
except ValueError:
    WEB_PANEL_PORT = 2083
if not 1 <= WEB_PANEL_PORT <= 65535:
    WEB_PANEL_PORT = 2083
# The default SSH connection banner. Tunnel apps (DarkTunnel, HTTP
# Injector and friends) render the server message as Android HTML:
# plain newlines collapse into one paragraph -- proven in DarkTunnel,
# where a boxed unicode banner ran together with no colour -- so every
# line ends in <br> and colours are <font> tags, bright on a dark log.
# No box frame: proportional phone fonts break it. OpenSSH (admin,
# terminal) gets banner.plain.txt instead, the same text with the tags
# stripped, regenerated on every banner change. A rerun never
# overwrites an operator's own banner; only the exact old defaults
# (the one-liner and the boxed one, by hash) are upgraded.
DEFAULT_BANNER = """<font color="#00E5FF"><b>✦ UNIFIED VPS GLOBAL ✦</b></font><br>
<font color="#B388FF"><b>© TECHCLIN</b></font><br>
<font color="#B388FF"><b>Premium Tunnel Server · techclin</b></font><br>
<font color="#00E5FF">━━━━━━━━━━━━━━━━━━━━</font><br>
<font color="#00E676"><b>✓ Welcome — you are connected!</b></font><br>
<br>
<font color="#FFD600"><b>⚠ SERVER RULES</b></font><br>
<font color="#FF5252"><b>✘</b></font> <font color="#FFFFFF">No hacking or cracking</font><br>
<font color="#FF5252"><b>✘</b></font> <font color="#FFFFFF">No DDoS or port scanning</font><br>
<font color="#FF5252"><b>✘</b></font> <font color="#FFFFFF">No spam, fraud or abuse</font><br>
<font color="#FF5252"><b>✘</b></font> <font color="#FFFFFF">No illegal activity</font><br>
<font color="#FF5252"><b>✘</b></font> <font color="#FFFFFF">No sharing / multi-login abuse</font><br>
<br>
<font color="#FF5252"><b>Abuse = account banned without warning or refund.</b></font><br>
<font color="#00E5FF">━━━━━━━━━━━━━━━━━━━━</font><br>
<font color="#40C4FF"><b>💬 Telegram group</b></font><br>
<font color="#00E5FF"><b>https://t.me/+KfbiD7eYYME5Y2Y0</b></font><br>
<br>
<font color="#00E676"><b>Enjoy your connection! 🚀</b></font><br>
"""
OLD_DEFAULT_BANNER = "Authorised tunnel accounts only.\n"
OLD_BOXED_BANNER_SHA256 = (
    "855f78afba61b423aec06c52162478ad2c57b9faf35722e2f8bebfb1b27cb01d")

# The default banner in every panel language: same HTML, colours and
# lines, only the words change. A custom operator banner is never
# replaced or machine-translated on a language switch.
_BANNER_TEXT = {
 "es": ("Servidor túnel prémium · techclin","✓ ¡Bienvenido, estás conectado!","⚠ NORMAS DEL SERVIDOR","Nada de hackeo ni cracking","Nada de DDoS ni escaneo de puertos","Nada de spam, fraude o abuso","Nada de actividades ilegales","Nada de compartir / abuso de multi-login","Abuso = cuenta baneada sin aviso ni reembolso.","💬 Grupo de Telegram","¡Disfruta tu conexión! 🚀"),
 "id": ("Server Tunnel Premium · techclin","✓ Selamat datang — Anda terhubung!","⚠ ATURAN SERVER","Dilarang hacking atau cracking","Dilarang DDoS atau port scanning","Dilarang spam, penipuan, atau penyalahgunaan","Dilarang aktivitas ilegal","Dilarang berbagi / penyalahgunaan multi-login","Penyalahgunaan = akun diblokir tanpa peringatan atau pengembalian dana.","💬 Grup Telegram","Selamat menikmati koneksi Anda! 🚀"),
 "ms": ("Pelayan Terowong Premium · techclin","✓ Selamat datang — anda telah bersambung!","⚠ PERATURAN PELAYAN","Tiada penggodaman atau cracking","Tiada DDoS atau imbasan port","Tiada spam, penipuan atau penyalahgunaan","Tiada aktiviti menyalahi undang-undang","Tiada perkongsian / penyalahgunaan multi-login","Penyalahgunaan = akaun diharamkan tanpa amaran atau bayaran balik.","💬 Kumpulan Telegram","Selamat menikmati sambungan anda! 🚀"),
 "fr": ("Serveur tunnel premium · techclin","✓ Bienvenue — vous êtes connecté !","⚠ RÈGLES DU SERVEUR","Pas de piratage ni de cracking","Pas de DDoS ni de scan de ports","Pas de spam, de fraude ou d'abus","Pas d'activité illégale","Pas de partage / abus de multi-connexion","Abus = compte banni sans avertissement ni remboursement.","💬 Groupe Telegram","Bonne connexion ! 🚀"),
 "pt-BR": ("Servidor de túnel premium · techclin","✓ Bem-vindo — você está conectado!","⚠ REGRAS DO SERVIDOR","Nada de hacking ou cracking","Nada de DDoS ou varredura de portas","Nada de spam, fraude ou abuso","Nada de atividade ilegal","Nada de compartilhamento / abuso de multi-login","Abuso = conta banida sem aviso ou reembolso.","💬 Grupo do Telegram","Aproveite sua conexão! 🚀"),
 "ru": ("Премиум туннельный сервер · techclin","✓ Добро пожаловать — вы подключены!","⚠ ПРАВИЛА СЕРВЕРА","Никакого взлома или крекинга","Никаких DDoS или сканирования портов","Никакого спама, мошенничества или злоупотреблений","Никакой незаконной деятельности","Никакой передачи аккаунта / злоупотребления мульти-входом","Злоупотребление = аккаунт заблокирован без предупреждения и возврата.","💬 Группа в Telegram","Приятного подключения! 🚀"),
 "ar": ("خادم نفق مميز · techclin","✓ مرحبًا — أنت متصل!","⚠ قواعد الخادم","لا اختراق ولا كسر حماية","لا هجمات DDoS ولا مسح للمنافذ","لا رسائل مزعجة ولا احتيال ولا إساءة","لا نشاط غير قانوني","لا مشاركة / إساءة استخدام تسجيلات دخول متعددة","الإساءة = حظر الحساب دون تحذير أو استرداد.","💬 مجموعة Telegram","استمتع باتصالك! 🚀"),
 "tr": ("Premium Tünel Sunucusu · techclin","✓ Hoş geldiniz — bağlandınız!","⚠ SUNUCU KURALLARI","Hackleme veya kırma yok","DDoS veya port tarama yok","Spam, dolandırıcılık veya kötüye kullanım yok","Yasadışı faaliyet yok","Paylaşım / çoklu giriş kötüye kullanımı yok","Kötüye kullanım = uyarısız ve iadesiz hesap yasağı.","💬 Telegram grubu","Bağlantınızın tadını çıkarın! 🚀"),
 "ur": ("پریمیم ٹنل سرور · techclin","✓ خوش آمدید — آپ منسلک ہیں!","⚠ سرور کے قواعد","کوئی ہیکنگ یا کریکنگ نہیں","کوئی DDoS یا پورٹ اسکیننگ نہیں","کوئی اسپام، دھوکہ دہی یا غلط استعمال نہیں","کوئی غیر قانونی سرگرمی نہیں","کوئی اشتراک / ملٹی لاگ اِن غلط استعمال نہیں","غلط استعمال = بغیر انتباہ یا واپسی کے اکاؤنٹ بند۔","💬 Telegram گروپ","اپنے کنکشن سے لطف اٹھائیں! 🚀"),
 "hi": ("प्रीमियम टनल सर्वर · techclin","✓ स्वागत है — आप कनेक्ट हैं!","⚠ सर्वर के नियम","हैकिंग या क्रैकिंग नहीं","DDoS या पोर्ट स्कैनिंग नहीं","स्पैम, धोखाधड़ी या दुरुपयोग नहीं","कोई अवैध गतिविधि नहीं","साझा करना / मल्टी-लॉगिन दुरुपयोग नहीं","दुरुपयोग = बिना चेतावनी या रिफ़ंड के खाता प्रतिबंधित।","💬 Telegram समूह","अपने कनेक्शन का आनंद लें! 🚀"),
 "zh-CN": ("高级隧道服务器 · techclin","✓ 欢迎 — 已连接！","⚠ 服务器规则","禁止黑客或破解行为","禁止 DDoS 或端口扫描","禁止垃圾信息、欺诈或滥用","禁止任何非法活动","禁止共享 / 多重登录滥用","滥用 = 不经警告直接封号，概不退款。","💬 Telegram 群组","祝您连接愉快！ 🚀"),
 "ko": ("프리미엄 터널 서버 · techclin","✓ 환영합니다 — 연결되었습니다!","⚠ 서버 규칙","해킹이나 크래킹 금지","DDoS나 포트 스캔 금지","스팸, 사기, 남용 금지","불법 활동 금지","공유 / 다중 로그인 남용 금지","남용 시 경고나 환불 없이 계정이 정지됩니다.","💬 Telegram 그룹","즐거운 연결 되세요! 🚀"),
 "ja": ("プレミアムトンネルサーバー · techclin","✓ ようこそ — 接続しました！","⚠ サーバールール","ハッキングやクラッキング禁止","DDoSやポートスキャン禁止","スパム、詐欺、悪用禁止","違法行為禁止","共有 / 多重ログインの悪用禁止","悪用した場合は警告も返金もなくアカウント停止となります。","💬 Telegram グループ","快適な接続を！ 🚀"),
}


def default_banner(code=None, _legacy=False):
    lang = i18n.normalize_lang(code or i18n.get_language())
    if lang == "en" or lang not in _BANNER_TEXT:
        if not _legacy:
            return DEFAULT_BANNER
        return DEFAULT_BANNER.replace(
            "✦ UNIFIED VPS GLOBAL ✦", "✦ VPS-AUTOSCRIPT ✦").replace(
            '<font color="#B388FF"><b>© TECHCLIN</b></font><br>\n', "")
    a = _BANNER_TEXT[lang]
    rule = '<font color="#FF5252"><b>✘</b></font> <font color="#FFFFFF">%s</font><br>'
    return "\n".join([
        ('<font color="#00E5FF"><b>✦ VPS-AUTOSCRIPT ✦</b></font><br>'
         if _legacy else
         '<font color="#00E5FF"><b>✦ UNIFIED VPS GLOBAL ✦</b></font><br>'),
        *([] if _legacy else
          ['<font color="#B388FF"><b>© TECHCLIN</b></font><br>']),
        f'<font color="#B388FF"><b>{a[0]}</b></font><br>',
        '<font color="#00E5FF">━━━━━━━━━━━━━━━━━━━━</font><br>',
        f'<font color="#00E676"><b>{a[1]}</b></font><br>', '<br>',
        f'<font color="#FFD600"><b>{a[2]}</b></font><br>',
        *[rule % line for line in a[3:8]], '<br>',
        f'<font color="#FF5252"><b>{a[8]}</b></font><br>',
        '<font color="#00E5FF">━━━━━━━━━━━━━━━━━━━━</font><br>',
        f'<font color="#40C4FF"><b>{a[9]}</b></font><br>',
        '<font color="#00E5FF"><b>https://t.me/+KfbiD7eYYME5Y2Y0</b></font><br>',
        '<br>', f'<font color="#00E676"><b>{a[10]}</b></font><br>', ''])


def _is_known_default_banner(text):
    return _is_old_default_banner(text) or any(
        text in (default_banner(lang["code"]),
                 default_banner(lang["code"], _legacy=True))
        for lang in i18n.LANGUAGES)

SS_METHOD = "aes-256-gcm"
# Xray protocols only. Hysteria2 is a separate daemon with its own
# accounts, config and stats API, and deliberately does not live here.
PROTOCOLS = {
    "vmess": {"ws_port": 10001, "path": "/vmess",
              "grpc_port": 10005, "grpc_service": "vmess-grpc"},
    "vless": {"ws_port": 10002, "path": "/vless",
              "grpc_port": 10006, "grpc_service": "vless-grpc"},
    "trojan": {"ws_port": 10003, "path": "/trojan",
               "grpc_port": 10007, "grpc_service": "trojan-grpc"},
    "shadowsocks": {"ws_port": 10004, "path": "/ss",
                    "grpc_port": None, "grpc_service": None},
}
ALIASES = {"ss": "shadowsocks", "shadow-socks": "shadowsocks",
           "hy2": "hysteria", "hysteria2": "hysteria"}
# Units the installer always provides, plus ones whose exact name depends
# on packaging (Ubuntu's stunnel is stunnel4) and which are only reported
# or restarted when the unit actually exists.
SERVICES = ["ssh", "dropbear", "haproxy", "nginx", "xray", "ssh-ws",
            "ovpn-ws", "openvpn-server@server-tcp",
            "openvpn-server@server-udp", "danted", "vnstat", "fail2ban",
            "chrony", HYSTERIA_UNIT, UDP53_UNIT, PAYLOAD_UNIT, OPENVPN_DNS_UNIT]
OPTIONAL_SERVICES = ["stunnel4", "stunnel", "vps-autoscript-stunnel",
                     "vps-autoscript-udpgw@7100", "vps-autoscript-udpgw@7200",
                     "vps-autoscript-udpgw@7300", "badvpn-udpgw@7100",
                     "badvpn-udpgw@7200", "badvpn-udpgw@7300",
                     "vps-autoscript-nat", "vps-autoscript-telegram",
                     "vps-autoscript-enforce.timer",
                     "vps-autoscript-prune.timer",
                     "vps-autoscript-reboot.timer",
                     "vps-autoscript-backup.timer",
                     "vps-autoscript-autobackup.timer", "iodine",
                     "vps-autoscript-slowdns", "udp-custom", DNSTT_UNIT, WEB_PANEL_UNIT]
# Always-on ports only. The web panel (2083) is deliberately absent: the
# owner may switch it off, and a disabled panel is not a fault.
# system_info and ports_report say so separately.
EXPECTED_TCP_PORTS = [22, 80, 109, 143, 443, 445, 777, 1080, 1081, 1194, 2053, 2087,
                      2096, 2222, 2223, 3128, 8080, 8388, 8443, 8880]
# Every port this script serves to the internet, the installer's
# PUBLIC_TCP/PUBLIC_UDP exactly (2083, the web panel, included even
# when the owner has switched it off: closing the rest must never
# lock the panel out). Loopback backends are absent on purpose.
PUBLIC_TCP_PORTS = (22, 80, 109, 143, 443, 445, 777, 1080, 1081, 1194, 2053,
                    2083, 2087, 2096, 2222, 2223, 3128, 8080, 8388, 8443, 8880)
PUBLIC_UDP_PORTS = (53, 443, 1194, 8388)
# Hysteria2 hopping: incoming UDP here is redirected to 443 by NAT,
# so a specific-port choice there could never mean what it says.
HOPPING_PORTS = (20000, 30000)
# The Ports menu, one registry for terminal, Telegram and web alike:
# (stable untranslated id, English catalogue key), in menu order.
PORTS_OPTIONS = (
    ("view", "View current ports"),
    ("open-all", "Open all ports not used by the script"),
    ("close-all", "Close all ports not used by the script"),
    ("open", "Open a specific port"),
    ("close", "Close a specific port"),
)
PORTS_NOTE = ("Incoming TCP + UDP together. Outgoing always stays "
              "open, or tunnels and updates would break.")
PORTS_CLOSE_ALL_WARNING = ("Other apps will become unreachable. "
                           "Script ports stay open.")
NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{1,30}$")
DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")
ACCOUNT_DEFAULTS = {"quota_bytes": 0, "ip_limit": 0, "used_bytes": 0,
                    "last_counter": 0, "disabled": False,
                    "disabled_reason": ""}
GB = 1024 ** 3  # quotas are sold in "GB"; count 1 GB as 1024 MiB, openly


# --- Dropbear version menu -------------------------------------------------
# Default is 2019.78 (Clinton: more stable in his tests); the
# distro package stays selectable as "latest" in the menu, and an
# explicit saved choice is never overridden. Picking a release downloads
# its tarball from the Dropbear site, checks the pinned SHA-256 below
# (from upstream's signed SHA256SUM.asc), builds it on this box, caches
# the binary under LIB_DIR and points the dropbear unit at it with a
# systemd drop-in; the packaged binary and host keys are never touched,
# so switching back to Latest is removing the drop-in. The choice is
# saved in DROPBEAR_STATE_PATH and reapplied by the installer on every
# rerun/update, so it survives updates and reboots. Old releases miss
# later security fixes (2019.78 predates the Terrapin fix and has no
# ed25519 host key; 2024.84-2025.88 carry CVE-2025-14282), so every
# surface shows DROPBEAR_OLD_WARNING and asks for a typed RUN first.
DROPBEAR_RELEASES = (
    ("2013.62", "c6656302bbcc54b0a9c361f505822f6994039117ec32d2897ead3364da079ffa"),
    ("2014.66", "ab3fe2670a517cc0bbe398ff5d15e9ca12cd14f2fc18930a8111ae2baa64ab76"),
    ("2015.71", "376214169c0e187ee9f48ae1a99b3f835016ad5b98ede4bfd1cf581deba783af"),
    ("2016.74", "2720ea54ed009af812701bcc290a2a601d5c107d12993e5d92c0f5f81f718891"),
    ("2017.75", "6cbc1dcb1c9709d226dff669e5604172a18cf5dbf9a201474d5618ae4465098c"),
    ("2018.76", "f2fb9167eca8cf93456a5fc1d4faf709902a3ab70dd44e352f3acbc3ffdaea65"),
    ("2019.78", "525965971272270995364a0eb01f35180d793182e63dd0b0c3eb0292291644a4"),
    ("2020.81", "48235d10b37775dbda59341ac0c4b239b82ad6318c31568b985730c788aac53b"),
    ("2022.83", "bc5a121ffbc94b5171ad5ebe01be42746d50aa797c9549a4639894a16749443b"),
    ("2024.85", "86b036c433a69d89ce51ebae335d65c47738ccf90d13e5eb0fea832e556da502"),
    ("2024.86", "e78936dffc395f2e0db099321d6be659190966b99712b55c530dd0a1822e0a5e"),
    ("2025.88", "783f50ea27b17c16da89578fafdb6decfa44bb8f6590e5698a4e4d3672dc53d4"),
    ("2025.89", "0d1f7ca711cfc336dc8a85e672cab9cfd8223a02fe2da0a4a7aeb58c9e113634"),
    ("2026.95", "931b8ed5e8f5493951af656bf0e52164e7cc49a073f8942fabb580472680ad36"),
)
DROPBEAR_VERSIONS = tuple(v for v, _sha in DROPBEAR_RELEASES)
# 2011.54/2012.55 excluded: only group1/group14-sha1 + ssh-rsa,
# modern clients refuse them by default (lockout risk).
# Menu grouping (Clinton: "list everything grouped"): Latest (system)
# first, then every older release, then every newer one. The split is
# fixed so all panels/editions list identically on every OS.
DROPBEAR_DEFAULT_CHOICE = "2019.78"
DROPBEAR_OLDER_VERSIONS = tuple(
    v for v in DROPBEAR_VERSIONS if v <= "2020.81")
DROPBEAR_NEWER_VERSIONS = tuple(
    v for v in DROPBEAR_VERSIONS if v > "2020.81")


def dropbear_groups():
    """[(heading, [versions...]), ...] in menu order."""
    return [("Older versions", list(reversed(DROPBEAR_OLDER_VERSIONS))),
            ("Newer versions", list(DROPBEAR_NEWER_VERSIONS))]
DROPBEAR_URLS = ("https://matt.ucc.asn.au/dropbear/releases/"
                 "dropbear-{version}.tar.bz2",
                 "https://dropbear.nl/mirror/releases/"
                 "dropbear-{version}.tar.bz2")
DROPBEAR_STATE_PATH = os.environ.get(
    "VPS_AUTOSCRIPT_DROPBEAR_STATE", f"{ETC_DIR}/dropbear-version.json")
DROPBEAR_CACHE_DIR = os.environ.get(
    "VPS_AUTOSCRIPT_DROPBEAR_DIR", f"{LIB_DIR}/dropbear-versions")
DROPBEAR_DROPIN = os.environ.get(
    "VPS_AUTOSCRIPT_DROPBEAR_DROPIN",
    f"{SYSTEMD_DIR}/dropbear.service.d/override-vps-autoscript.conf")
DROPBEAR_LEGACY_DROPIN = os.environ.get(
    "VPS_AUTOSCRIPT_DROPBEAR_LEGACY_DROPIN",
    f"{SYSTEMD_DIR}/dropbear.service.d/override-2019.78.conf")
DROPBEAR_DEFAULTS = os.environ.get(
    "VPS_AUTOSCRIPT_DROPBEAR_DEFAULTS", "/etc/default/dropbear")
DROPBEAR_OLD_WARNING = (
    "Old Dropbear versions miss later security fixes. Very old "
    "versions (2018 and earlier) are unsafe and some apps may not "
    "connect at all. 2019.78 has no ed25519 host key, so apps may "
    "ask to accept a new host key once. 2019.78 is the default "
    "because it is more stable in our tests, but Latest (system) "
    "is safer.")
try:
    _db_t = t  # Global edition: the i18n catalogue lookup
except NameError:
    def _db_t(message, **kwargs):
        text = str(message)
        for key, value in kwargs.items():
            text = text.replace("{" + key + "}", str(value))
        return text


def _dropbear_read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def _dropbear_saved_choice():
    raw = _dropbear_read(DROPBEAR_STATE_PATH)
    if raw:
        try:
            choice = json.loads(raw).get("choice")
        except ValueError:
            choice = None
        if choice == "latest" or choice in DROPBEAR_VERSIONS:
            return choice
    return None


def _dropbear_fallback_from():
    raw = _dropbear_read(DROPBEAR_STATE_PATH)
    if raw:
        try:
            value = json.loads(raw).get("fallback_from")
        except ValueError:
            value = None
        if value in DROPBEAR_VERSIONS:
            return value
    return None


def _dropbear_fallback_chain(choice):
    """[choice, next version up, Latest] -- the install-time chain.

    2019.78 failing goes to 2020.81, then to the system Latest;
    an explicit choice is always tried first, then its next-up."""
    chain = [choice]
    if choice in DROPBEAR_VERSIONS:
        index = DROPBEAR_VERSIONS.index(choice)
        if index + 1 < len(DROPBEAR_VERSIONS):
            chain.append(DROPBEAR_VERSIONS[index + 1])
    if "latest" not in chain:
        chain.append("latest")
    return chain


def _dropbear_dropin_choice(path):
    text = _dropbear_read(path) or ""
    match = re.search(r"dropbear-(\d{4}\.\d+)", text)
    if match and match.group(1) in DROPBEAR_VERSIONS:
        return match.group(1)
    return None


def dropbear_choice():
    """Explicit saved choice, else a drop-in already on the box (the
    manual 2019.78 override included), else the 2019.78 default.
    An explicit Latest/other choice is preserved on update/rerun."""
    return (_dropbear_saved_choice()
            or _dropbear_dropin_choice(DROPBEAR_DROPIN)
            or _dropbear_dropin_choice(DROPBEAR_LEGACY_DROPIN)
            or DROPBEAR_DEFAULT_CHOICE)


def _dropbear_banner(port=143, timeout=3):
    try:
        with socket.create_connection(("127.0.0.1", port),
                                      timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(128).decode("utf-8", "replace").strip()
    except OSError:
        return ""
    return data


def dropbear_running_version():
    match = re.search(r"dropbear_(\d{4}\.\d+)", _dropbear_banner())
    return match.group(1) if match else ""


def dropbear_system_version():
    try:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f=${Version}", "dropbear"],
            capture_output=True, text=True, timeout=10)
        version = result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        version = ""
    match = re.match(r"(\d{4}\.\d+)", version)
    return match.group(1) if match else version


def dropbear_status():
    choice = dropbear_choice()
    return {"choice": choice, "default": DROPBEAR_DEFAULT_CHOICE,
            "fallback_from": _dropbear_fallback_from(),
            "running": dropbear_running_version(),
            "system": dropbear_system_version(),
            "versions": list(DROPBEAR_VERSIONS),
            "groups": [(heading, versions)
                       for heading, versions in dropbear_groups()]}


def _dropbear_cache_binary(version):
    return os.path.join(DROPBEAR_CACHE_DIR, version, "dropbear")


def _dropbear_manual_binary(version):
    for candidate in (f"/usr/local/sbin/dropbear-{version}",
                      f"/usr/local/bin/dropbear-{version}"):
        if os.access(candidate, os.X_OK):
            return candidate
    return None


def _dropbear_run(cmd, timeout=900):
    print("+ " + " ".join(str(part) for part in cmd), flush=True)
    result = subprocess.run(cmd, capture_output=True, text=True,
                            timeout=timeout)
    if result.stdout:
        print(result.stdout[-4000:], flush=True)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[-800:]
        die(f"command failed ({result.returncode}): "
            f"{' '.join(map(str, cmd))}"
            + (f"\n{detail}" if detail else ""))
    return result


ARCHIVE_SOURCES_NAME = "vps-autoscript-archive.list"
_ARCHIVED_DEBIAN = {"10": ("buster", "buster/updates"),
                    "11": ("bullseye", "bullseye-security")}


def _ensure_archived_debian_sources(
        os_release_path="/etc/os-release",
        sources_list="/etc/apt/sources.list",
        sources_dir="/etc/apt/sources.list.d"):
    """Debian 10/11 only: make the archive suites actually usable.

    A provider mirror is the trap (Linode ships mirrors.linode.com
    bullseye + bullseye-updates with the security suite commented
    out): rewriting *.debian.org hosts never touches it, the security
    suite is missing entirely, and libc6-dev then lags the installed
    libc6 (2.31-13+deb11u11 vs u14), so build-essential is
    uninstallable and the Dropbear 2019.78 default build falls back
    to the distro version. Add any archive suite still missing --
    main, updates and security -- in our own sources file, whatever
    mirror the provider shipped. Said out loud, any previous file
    backed up, provider sources kept. Returns True when our file
    was created or changed (apt lists then need a refresh)."""
    values = {}
    for line in (_dropbear_read(os_release_path) or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"')
    if values.get("ID") != "debian":
        return False
    archived = _ARCHIVED_DEBIAN.get(values.get("VERSION_ID", ""))
    if not archived:
        return False
    codename, security_suite = archived
    wanted = [
        (codename,
         "deb [check-valid-until=no] http://archive.debian.org/debian "
         f"{codename} main contrib non-free"),
        (codename + "-updates",
         "deb [check-valid-until=no] http://archive.debian.org/debian "
         f"{codename}-updates main contrib non-free"),
        (security_suite,
         "deb [check-valid-until=no] "
         "http://archive.debian.org/debian-security "
         f"{security_suite} main contrib non-free"),
    ]
    archive_list = os.path.join(sources_dir, ARCHIVE_SOURCES_NAME)
    existing = [sources_list]
    try:
        existing += [os.path.join(sources_dir, name)
                     for name in sorted(os.listdir(sources_dir))
                     if name.endswith((".list", ".sources"))]
    except OSError:
        pass
    present = set()
    for path in existing:
        if os.path.abspath(path) == os.path.abspath(archive_list):
            continue
        # Whole-file check: deb822 (.sources) puts URIs and Suites on
        # separate lines. Commented lines never count -- a commented
        # security suite is exactly the Linode trap.
        text = "\n".join(
            line for line in (_dropbear_read(path) or "").splitlines()
            if not line.strip().startswith("#"))
        if "archive.debian.org" not in text:
            continue
        words = set(text.replace(":", " ").split())
        present.update(suite for suite, _line in wanted
                       if suite in words)
    missing = [line for suite, line in wanted if suite not in present]
    if not missing:
        return False
    # Header wording matches install.sh byte for byte, so a file
    # the installer wrote is a no-op here, not a rewrite.
    content = ("# Added by vps-autoscript: Debian "
               f"{values.get('VERSION_ID')} is archived, and the\n"
               "# provider sources were missing archive.debian.org "
               "suites (without the\n"
               "# security suite, libc6-dev lags the installed libc6 "
               "and build tools\n"
               "# cannot install). Provider sources are kept; delete "
               "this file to undo.\n"
               + "\n".join(missing) + "\n")
    if _dropbear_read(archive_list) == content:
        return False
    try:
        os.makedirs(sources_dir, exist_ok=True)
        if os.path.isfile(archive_list):
            backup = archive_list + ".vps-autoscript.bak"
            if not os.path.exists(backup):
                shutil.copyfile(archive_list, backup)
        atomic_write(archive_list, content, 0o644)
    except OSError as exc:
        die(f"could not write {archive_list}: {exc}")
    print(f"Debian {values.get('VERSION_ID')} is archived: added "
          f"missing archive.debian.org suites in {archive_list} "
          "(provider mirror kept; any previous file kept as "
          f"{archive_list}.vps-autoscript.bak)", flush=True)
    return True


def _dropbear_ensure_build_deps():
    # cc+make alone are not enough: an update box can have both
    # (left by other builds) yet no zlib header, and configure then
    # dies with "zlib missing" and the default silently falls back.
    if (shutil.which("cc") and shutil.which("make")
            and os.path.isfile("/usr/include/zlib.h")):
        return
    print(_db_t("Installing build tools (build-essential, zlib and "
                "libtomcrypt/libtommath headers)"), flush=True)
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if _ensure_archived_debian_sources():
        # New archive suites: refresh the lists before installing,
        # or apt still resolves against the provider mirror alone.
        refreshed = subprocess.run(
            ["apt-get", "update"], capture_output=True, text=True,
            timeout=900, env=env)
        if refreshed.returncode != 0:
            die("apt-get update failed after adding the "
                "archive.debian.org suites: "
                + (refreshed.stderr or refreshed.stdout or "")[-500:])
    packages = ["build-essential", "zlib1g-dev", "libtomcrypt-dev",
                "libtommath-dev", "bzip2"]
    result = subprocess.run(
        ["apt-get", "install", "-y", "--no-install-recommends"] + packages,
        capture_output=True, text=True, timeout=900, env=env)
    if result.returncode != 0:
        subprocess.run(["apt-get", "update"], capture_output=True,
                       text=True, timeout=900, env=env)
        result = subprocess.run(
            ["apt-get", "install", "-y", "--no-install-recommends"]
            + packages, capture_output=True, text=True, timeout=900,
            env=env)
    if result.returncode != 0:
        die("could not install the build tools Dropbear needs: "
            + (result.stderr or result.stdout or "")[-500:])


def _dropbear_download(version, sha256, dest):
    last = ""
    for template in DROPBEAR_URLS:
        url = template.format(version=version)
        try:
            print(_db_t("Downloading Dropbear {p0} from {p1}",
                        p0=version, p1=url), flush=True)
            request = urllib.request.Request(
                url, headers={"User-Agent": "vps-autoscript"})
            with urllib.request.urlopen(request, timeout=120) as response, \
                    open(dest, "wb") as fh:
                shutil.copyfileobj(response, fh)
        except (OSError, urllib.error.URLError) as exc:
            last = str(exc)
            continue
        digest = hashlib.sha256()
        with open(dest, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        if digest.hexdigest() != sha256:
            die(_db_t("Dropbear {p0} download hash mismatch; "
                      "nothing was changed", p0=version))
        return
    die(_db_t("could not download Dropbear {p0}: {p1}",
              p0=version, p1=last))


def _dropbear_candidate_banner(binary, version):
    """Run the candidate on a loopback side port with the real host
    keys and read its banner, before it ever owns 109/143."""
    keys = []
    for keytype in ("rsa", "ecdsa", "ed25519"):
        path = f"/etc/dropbear/dropbear_{keytype}_host_key"
        if os.path.isfile(path):
            keys += ["-r", path]
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    proc = subprocess.Popen(
        [binary, "-F", "-E", "-p", f"127.0.0.1:{port}"] + keys,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _attempt in range(30):
            banner = _dropbear_banner(port, timeout=1)
            if banner:
                return banner
            if proc.poll() is not None:
                break
            time.sleep(0.2)
        return ""
    finally:
        proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(timeout=5)


def _dropbear_build(version):
    """Cached binary for version, built from the pinned tarball."""
    cached = _dropbear_cache_binary(version)
    if os.access(cached, os.X_OK):
        return cached
    manual = _dropbear_manual_binary(version)
    if manual:
        os.makedirs(os.path.dirname(cached), exist_ok=True)
        tmp = cached + ".tmp"
        shutil.copyfile(manual, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, cached)
        return cached
    sha256 = dict(DROPBEAR_RELEASES)[version]
    _dropbear_ensure_build_deps()
    work = tempfile.mkdtemp(prefix="dropbear-build-")
    try:
        tarball = os.path.join(work, f"dropbear-{version}.tar.bz2")
        _dropbear_download(version, sha256, tarball)
        with tarfile.open(tarball, "r:bz2") as archive:
            for member in archive.getmembers():
                target = os.path.realpath(os.path.join(work, member.name))
                if not target.startswith(os.path.realpath(work) + os.sep):
                    die("unsafe path in the Dropbear tarball")
            archive.extractall(work)
        source = os.path.join(work, f"dropbear-{version}")
        if not os.path.isdir(source):
            die(f"Dropbear {version} tarball has no source directory")
        configured = False
        for flags in (["--disable-pam", "--enable-bundled-libtom"],
                      ["--disable-pam"]):
            result = subprocess.run(
                ["./configure"] + flags, cwd=source, capture_output=True,
                text=True, timeout=300)
            if result.returncode == 0:
                configured = True
                break
        if not configured:
            die(f"Dropbear {version} configure failed: "
                + (result.stderr or result.stdout or "")[-500:])
        jobs = str(min(4, os.cpu_count() or 1))
        built = subprocess.run(["make", "-j" + jobs, "dropbear"],
                               cwd=source, capture_output=True, text=True,
                               timeout=900)
        if built.returncode != 0:
            built = subprocess.run(["make", "-j" + jobs], cwd=source,
                                   capture_output=True, text=True,
                                   timeout=900)
        binary = os.path.join(source, "dropbear")
        if built.returncode != 0 or not os.access(binary, os.X_OK):
            die(f"Dropbear {version} build failed: "
                + (built.stderr or built.stdout or "")[-500:])
        banner = _dropbear_candidate_banner(binary, version)
        if f"dropbear_{version}" not in banner:
            die(_db_t("built Dropbear {p0} did not answer with its "
                      "banner (got: {p1}); nothing was changed",
                      p0=version, p1=banner or "no answer"))
        os.makedirs(os.path.dirname(cached), exist_ok=True)
        tmp = cached + ".tmp"
        shutil.copyfile(binary, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, cached)
        return cached
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _dropbear_defaults():
    values = {}
    for line in (_dropbear_read(DROPBEAR_DEFAULTS) or "").splitlines():
        match = re.match(r'\s*([A-Z_]+)=(.*)$', line)
        if match:
            values[match.group(1)] = match.group(2).strip().strip('"')
    port = values.get("DROPBEAR_PORT") or "109"
    window = values.get("DROPBEAR_RECEIVE_WINDOW") or "524288"
    extra = values.get("DROPBEAR_EXTRA_ARGS") or (
        f"-p 143 -w -T 5 -K 60 -b {ETC_DIR}/banner.txt")
    return port, window, extra


def _dropbear_supported_flags(binary):
    """Flag letters the built binary's -h lists, or None if the probe
    fails (then nothing is filtered). Very old releases lack newer
    flags (-W/-K/-T and friends); passing one would stop the unit."""
    try:
        result = subprocess.run([binary, "-h"], capture_output=True,
                                text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (result.stdout or "") + (result.stderr or "")
    flags = set(re.findall(r"(?<![\w-])-([A-Za-z])\b", text))
    return flags or None


def _dropbear_filter_args(binary, args):
    supported = _dropbear_supported_flags(binary)
    if not supported:
        return args
    takes_value = {"p", "W", "T", "K", "b", "r", "P", "I", "J", "c"}
    tokens, kept, index = args.split(), [], 0
    while index < len(tokens):
        token = tokens[index]
        match = re.match(r"^-([A-Za-z])$", token)
        if match and match.group(1) not in supported:
            index += 2 if match.group(1) in takes_value else 1
            continue
        kept.append(token)
        index += 1
    return " ".join(kept)


def _dropbear_dropin_text(binary):
    port, window, extra = _dropbear_defaults()
    args = _dropbear_filter_args(
        binary, f"-EF -p {port} -W {window} {extra}")
    return ("# Managed by the Dropbear version menu; switching back to\n"
            "# Latest removes this file. Host keys are untouched.\n"
            "[Service]\n"
            "Type=simple\n"
            "KillMode=control-group\n"
            "ExecStart=\n"
            f"ExecStart={binary} {args}\n")


def _dropbear_snapshot():
    return {path: _dropbear_read(path) for path in
            (DROPBEAR_DROPIN, DROPBEAR_LEGACY_DROPIN,
             DROPBEAR_STATE_PATH)}


def _dropbear_restore(snapshot):
    for path, content in snapshot.items():
        if content is None:
            with contextlib.suppress(OSError):
                os.unlink(path)
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            atomic_write(path, content, 0o644)


def _dropbear_leftover_listeners(proc_root="/proc", ports=(109, 143)):
    """Pids of dropbear processes listening on our ports.

    Identified by the listening socket itself (via /proc/net/tcp{,6}
    inodes), not by name/parent: session children share the
    listener's name and command line, and only the listener blocks
    the unit from binding 109/143."""
    inodes = set()
    for name in ("net/tcp", "net/tcp6"):
        try:
            with open(os.path.join(proc_root, name),
                      encoding="utf-8") as fh:
                lines = fh.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 10 or fields[3] != "0A":  # LISTEN
                continue
            try:
                port = int(fields[1].rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            if port in ports:
                inodes.add(fields[9])
    pids = []
    if not inodes:
        return pids
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return pids
    for entry in entries:
        if not entry.isdigit():
            continue
        base = os.path.join(proc_root, entry)
        try:
            with open(os.path.join(base, "comm"),
                      encoding="utf-8") as fh:
                if fh.read().strip() != "dropbear":
                    continue
            fds = os.listdir(os.path.join(base, "fd"))
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(os.path.join(base, "fd", fd))
            except OSError:
                continue
            match = re.fullmatch(r"socket:\[(\d+)\]", target)
            if match and match.group(1) in inodes:
                pids.append(int(entry))
                break
    return pids


def _dropbear_kill_leftover_listeners(proc_root="/proc"):
    """Kill dropbear listeners the unit does not own.

    A pre-systemd (sysv) Dropbear daemon can outlive updates: the
    unit then fails to bind 109/143 ("Address already in use"),
    verification fails and the update never completes, while the
    old daemon keeps serving. Call only after stopping the unit,
    so any listener left is by definition not the unit's. Only
    the listener dies; established sessions are its children and
    may survive, though the restart that follows can drop them."""
    killed = []
    for sig in (signal.SIGTERM, signal.SIGKILL):
        pids = _dropbear_leftover_listeners(proc_root)
        if not pids:
            break
        for pid in pids:
            with contextlib.suppress(OSError):
                os.kill(pid, sig)
                killed.append(pid)
        for _attempt in range(25):
            if not _dropbear_leftover_listeners(proc_root):
                break
            time.sleep(0.2)
    return killed


def _dropbear_restart_and_verify(expected):
    _dropbear_run(["systemctl", "daemon-reload"], timeout=60)
    # Stop first, then clear any leftover sysv listener still
    # holding 109/143, or the unit can never bind them.
    subprocess.run(["systemctl", "stop", "dropbear"],
                   capture_output=True, text=True, timeout=60)
    _dropbear_kill_leftover_listeners()
    subprocess.run(["systemctl", "reset-failed", "dropbear"],
                   capture_output=True, text=True, timeout=60)
    _dropbear_run(["systemctl", "restart", "dropbear"], timeout=120)
    banner = ""
    for _attempt in range(20):
        banner = _dropbear_banner(143, timeout=2)
        if banner and _dropbear_banner(109, timeout=2):
            break
        time.sleep(0.5)
    match = re.search(r"dropbear_(\d{4}\.\d+)", banner)
    running = match.group(1) if match else ""
    wanted = (dropbear_system_version() if expected == "latest"
              else expected)
    if not running or (wanted and running != wanted):
        die(_db_t("Dropbear did not come up as {p0} "
                  "(banner: {p1})", p0=wanted or expected,
                  p1=banner or "no answer"))
    return running


def dropbear_switch(choice, restart=True):
    """Switch to latest or a pinned release; auto-revert on failure."""
    if choice != "latest" and choice not in DROPBEAR_VERSIONS:
        die(_db_t("unknown Dropbear version {p0}; choose latest or "
                  "one of: {p1}", p0=choice,
                  p1=", ".join(DROPBEAR_VERSIONS)))
    snapshot = _dropbear_snapshot()
    try:
        if choice == "latest":
            for path in (DROPBEAR_DROPIN, DROPBEAR_LEGACY_DROPIN):
                with contextlib.suppress(OSError):
                    os.unlink(path)
        else:
            binary = _dropbear_build(choice)
            os.makedirs(os.path.dirname(DROPBEAR_DROPIN), exist_ok=True)
            atomic_write(DROPBEAR_DROPIN, _dropbear_dropin_text(binary),
                         0o644)
            with contextlib.suppress(OSError):
                os.unlink(DROPBEAR_LEGACY_DROPIN)
        os.makedirs(os.path.dirname(DROPBEAR_STATE_PATH), exist_ok=True)
        atomic_write(DROPBEAR_STATE_PATH,
                     json.dumps({"choice": choice}, indent=2) + "\n",
                     0o600)
        running = (_dropbear_restart_and_verify(choice) if restart
                   else dropbear_running_version())
    except BaseException as exc:
        _dropbear_restore(snapshot)
        if restart:
            with contextlib.suppress(Exception):
                _dropbear_run(["systemctl", "daemon-reload"], timeout=60)
                _dropbear_run(["systemctl", "restart", "dropbear"],
                              timeout=120)
        if isinstance(exc, ManageError):
            die(_db_t("Dropbear switch failed and was reverted: {p0}",
                      p0=str(exc)))
        raise
    print(_db_t("Dropbear {p0} is running on 109/143",
                p0=running or choice))
    return running or choice


def dropbear_apply(restart=True):
    """Apply the explicit choice, else the 2019.78 default, with a
    fallback chain: chosen/default first, then the next version up
    (2019.78 -> 2020.81), then Latest (system) last. The installer
    calls this on every rerun; an explicit choice is tried first and
    never silently overridden -- a fallback is printed, saved as
    fallback_from in the state, and the menu shows the actual
    version running. The install never breaks on Dropbear."""
    choice = dropbear_choice()
    # A fallback result is not an explicit choice (an explicit
    # switch clears fallback_from): retry the default on every
    # install, or one missing build dep permanently demotes the
    # box to Latest even after the dep is fixed.
    if (_dropbear_fallback_from() == DROPBEAR_DEFAULT_CHOICE
            and choice != DROPBEAR_DEFAULT_CHOICE):
        choice = DROPBEAR_DEFAULT_CHOICE
    chain = _dropbear_fallback_chain(choice)
    last_error = None
    for attempt in chain:
        try:
            running = dropbear_switch(attempt, restart=restart)
        except ManageError as exc:
            last_error = exc
            # The exception detail is the diagnosis (apt's libc6-dev
            # lag, a download hash, a banner that never came): log
            # it, never swallow it behind "could not be set up".
            print(_warn(_db_t(
                "Dropbear {p0} could not be set up; trying the "
                "next version", p0=attempt) + f": {exc}"), flush=True)
            continue
        if attempt != choice:
            print(_warn(_db_t(
                "Dropbear fallback: {p0} failed, {p1} is running "
                "instead", p0=choice, p1=attempt)), flush=True)
            with contextlib.suppress(OSError):
                os.makedirs(os.path.dirname(DROPBEAR_STATE_PATH),
                            exist_ok=True)
                atomic_write(
                    DROPBEAR_STATE_PATH,
                    json.dumps({"choice": attempt,
                                "fallback_from": choice},
                               indent=2) + "\n", 0o600)
        return running
    raise last_error

def start_dropbear_job(choice, surface="panel"):
    return start_system_job("dropbear-version",
                            {"choice": choice}, surface=surface)


def _dropbear_group_menu(status, heading, versions):
    """One divided group; returns a version or None for Back."""
    print(_head(_db_t(heading)))
    for number, version in enumerate(versions, 1):
        label = (f"{version} · {_db_t('default')}"
                 if version == DROPBEAR_DEFAULT_CHOICE else version)
        print(f"  {_num(str(number).rjust(2))}  {label}"
              + ("  ● current" if status["choice"] == version else ""))
    print(f"  {_num(' 0')}  {_db_t('Back')}")
    index = _choose([(version, "") for version in versions])
    return None if index is None else versions[index]


def _dropbear_version_menu(state):
    while True:
        status = dropbear_status()
        print(_head(_db_t("Dropbear version")))
        print(_db_t("Current: {p0} (running {p1}; system package {p2})",
                    p0=status["choice"],
                    p1=status["running"] or "?",
                    p2=status["system"] or "?"))
        if status.get("fallback_from"):
            print(_warn(_db_t(
                "Dropbear fallback: {p0} failed, {p1} is running "
                "instead", p0=status["fallback_from"],
                p1=status["choice"])))
        print(_dim(_db_t(DROPBEAR_OLD_WARNING)))
        groups = dropbear_groups()
        actions = ["latest", DROPBEAR_DEFAULT_CHOICE, "older", "newer"]
        labels = [
            _head(_db_t("Latest (system)")),
            f"{DROPBEAR_DEFAULT_CHOICE} · {_db_t('default')}",
            f"{_db_t(groups[0][0])} ›",
            f"{_db_t(groups[1][0])} ›",
        ]
        for number, (action, label) in enumerate(
                zip(actions, labels), 1):
            print(f"  {_num(str(number).rjust(2))}  {label}"
                  + ("  ● current"
                     if status["choice"] == action else ""))
        print(f"  {_num(' 0')}  {_db_t('Back')}")
        index = _choose([(action, "") for action in actions])
        if index is None:
            return
        choice = actions[index]
        if choice in ("older", "newer"):
            heading, versions = groups[0 if choice == "older" else 1]
            choice = _dropbear_group_menu(status, heading, versions)
            if choice is None:
                continue
        if choice == status["choice"]:
            print(_db_t("Already on {p0}", p0=choice))
            return
        if choice != "latest":
            print(_warn("  " + _db_t(DROPBEAR_OLD_WARNING)))
        if _ask(_db_t("Type RUN to switch Dropbear to {p0}",
                      p0=choice)) != "RUN":
            print(_db_t("Not switched"))
            return
        dropbear_switch(choice)
        return


def dropbear_version_cli(action=None, yes=False, restart=True):
    if action in (None, "status"):
        status = dropbear_status()
        print(_db_t("Dropbear choice: {p0}", p0=status["choice"]))
        print(_db_t("Running: {p0}", p0=status["running"] or "unknown"))
        print(_db_t("System package: {p0}",
                    p0=status["system"] or "unknown"))
        print(_db_t("Available: latest (system), {p0} (default {p1})",
                    p0=", ".join(DROPBEAR_VERSIONS),
                    p1=DROPBEAR_DEFAULT_CHOICE))
        for heading, versions in dropbear_groups():
            print(f"{_db_t(heading)}: {', '.join(versions)}")
        print(_db_t(DROPBEAR_OLD_WARNING))
        return status
    if action == "apply":
        return dropbear_apply(restart=restart)
    choice = action
    if choice != "latest" and choice not in DROPBEAR_VERSIONS:
        die(_db_t("usage: menu dropbear-version "
                  "[status|apply|latest|{p0}] [--yes]",
                  p0="|".join(DROPBEAR_VERSIONS)))
    if not yes:
        if choice != "latest":
            print(_warn("  " + _db_t(DROPBEAR_OLD_WARNING)))
        if not sys.stdin.isatty() or _ask(
                _db_t("Type RUN to switch Dropbear to {p0}",
                      p0=choice)) != "RUN":
            die(_db_t("not switched: use menu dropbear-version {p0} "
                      "--yes", p0=choice))
    return dropbear_switch(choice, restart=restart)


# --- System & Tools: one registry for every surface -------------------
# (stable untranslated id, exact terminal label, exact terminal hint, kind)
# Order is the terminal numbering. Panels render this list, never a copy,
# so names and order cannot drift between surfaces. Labels, hints and
# details below are English catalogue keys, translated with t() at
# render time; ids, kinds and job-record keys stay English for good.
SYSTEM_TOOLS = (
    ("service-status", "Service status", "", "read"),
    ("restart-services", "Restart services", "", "job"),
    ("ports", "Ports", "", "action"),
    ("system-information", "System information", "", "read"),
    ("bandwidth", "Bandwidth", "vnstat", "read"),
    ("speedtest", "Speedtest (Ookla)", "official", "speedtest"),
    ("speedtest-history", "Speedtest history", "last 20", "read"),
    ("change-domain", "Change domain", "", "job"),
    ("fix-tls-certificate", "Fix TLS certificate", "", "job"),
    ("renew-tls-certificate", "Renew TLS certificate", "", "job"),
    ("cloudflare-dns", "Cloudflare DNS", "your token", "secret"),
    ("clear-cache", "Clear cache", "", "job"),
    ("clear-logs", "Clear logs", "", "job"),
    ("speed-limit", "Speed limit", "tc", "action"),
    ("autokill-multi-login", "Autokill multi-login", "", "action"),
    ("quic-block", "QUIC block", "Xray streaming", "action"),
    ("slowdns", "SlowDNS", "status/setup", "action"),
    ("update-script", "Update script", "from GitHub", "job"),
    ("uninstall", "Uninstall", "danger", "danger"),
)
# The 19 in four short groups, one registry for terminal, Telegram and
# web alike: (stable untranslated id, English catalogue key, first and
# last terminal number). Groups only page the list above; numbers,
# names, hints, order and backends never change with the paging.
SYSTEM_TOOL_GROUPS = (
    ("status-performance", "Status & performance", 1, 7),
    ("domain-tls", "Domain & TLS", 8, 11),
    ("maintenance-controls", "Maintenance & controls", 12, 17),
    ("script-danger", "Script & danger", 18, 19),
)
SYSTEM_JOBS_DIR = os.environ.get("VPS_AUTOSCRIPT_SYSTEM_JOBS",
                                 f"{ETC_DIR}/system-jobs")
UNINSTALL_LOG_PATH = os.environ.get(
    "VPS_AUTOSCRIPT_UNINSTALL_LOG", "/root/vps-autoscript-uninstall.log")
AUTOKILL_NOTE = ("This is the whole enforce timer, not only multi-login: "
                 "it also accounts traffic, disables expired and "
                 "over-quota accounts, enforces Xray IP, Hysteria device, "
                 "OpenVPN and SOCKS limits, and repairs the speed limit. "
                 "The separate SSH session watcher keeps running.")
# Shared consequence wording, so a confirmation says the same thing on
# every panel. Panels add only what is true of their own medium (a web
# session ending, a bot going quiet).
SYSTEM_TOOL_DETAILS = {
    "restart-services": ("Restart the tunnel services? Live connections "
                         "drop briefly."),
    "change-domain": ("A certificate for the new domain is issued first, "
                      "then the proxies, Xray, Hysteria and OpenVPN client "
                      "files are repointed. Every client link changes with "
                      "the domain, so reissue them. A DNSTT zone under the "
                      "old domain is left alone."),
    "fix-tls-certificate": ("Force a fresh Let's Encrypt certificate, even "
                            "if the current one is fine. This spends "
                            "Let's Encrypt rate-limit budget, so it is for a "
                            "broken certificate, not routine renewal. "
                            "Proxies reload and TLS services restart."),
    "renew-tls-certificate": ("Ask Certbot to renew what is near expiry "
                              "(usually nothing), then refresh the TLS "
                              "bundle and reload the proxies either way."),
    "cloudflare-dns": ("Point this server's domain A record at this "
                       "server, DNS only (not proxied, which would break "
                       "most of these protocols), TTL 120. The token is "
                       "used for this one run only and is never stored or "
                       "logged. Use a scoped Zone DNS edit token."),
    "clear-cache": ("Clean the apt cache, vacuum the journal to 7 days and "
                    "drop the page cache. Dropping the page cache is "
                    "cosmetic: the kernel would reclaim that memory on "
                    "demand, and the next reads are slower."),
    "clear-logs": ("Truncate this project's logs and vacuum the journal to "
                   "1 day. That is the evidence needed when something is "
                   "wrong, and the Xray access log also feeds online and "
                   "IP-limit checks. System logs are not erased."),
    "speed-limit": ("A tc cap on the whole network interface, both ways, "
                    "not per account: it also caps the panels, updates and "
                    "Speedtest. A very low value can make SSH and the "
                    "panels painful."),
    "autokill-multi-login": AUTOKILL_NOTE,
    "update-script": ("Check the released versions on GitHub, update to "
                      "the latest, repair this version, or roll back to a "
                      "previous one. The exact installer for a release is "
                      "downloaded and its SHA-256 checked first; nothing "
                      "runs until you confirm. Installing keeps accounts "
                      "and settings, takes a backup first, and restarts "
                      "most services."),
    "uninstall": ("This deletes every account, the state and this "
                  "project's configs and units. Packages and root SSH "
                  "stay, as do UFW rules and the Let's Encrypt "
                  "certificate. Backups under the config directory go "
                  "with it, so download a backup first if you want one."),
}


class ManageError(Exception):
    pass


def die(msg):
    raise ManageError(msg)


def _web_panel_configured():
    """A panel password has been set. Cheap on purpose (the dashboard
    asks on every redraw): web_panel.py writes this file atomically and
    is the one that judges its contents, in its own status and serve."""
    try:
        return os.path.getsize(WEB_PANEL_AUTH) > 0
    except OSError:
        return False


def _web_panel_url(state):
    scheme = ("http" if os.environ.get("VPS_AUTOSCRIPT_PANEL_NO_TLS", "")
              .lower() in ("1", "true", "yes") else "https")
    return f"{scheme}://{state['domain']}:{WEB_PANEL_PORT}"


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def system_run(cmd, check=True, **kwargs):
    """Run a system-mutating command; a no-op success in test mode."""
    if TEST_MODE:
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return subprocess.run(cmd, check=check, **kwargs)


def atomic_write(path, content, mode=0o600):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def normalize_kind(kind):
    kind = ALIASES.get((kind or "").strip().lower(),
                       (kind or "").strip().lower())
    if kind not in ("ssh", "hysteria") and kind not in PROTOCOLS:
        die(t('kind must be ssh, vmess, vless, trojan, shadowsocks (ss) or hysteria (hy2)'))
    return kind


def check_name(name):
    if not NAME_RE.match(name or ""):
        die(t('name must be lowercase letters, digits, - or _ (2-31 chars)'))
    return name


def expiry_date(days, start=None):
    if days <= 0:
        die(t('days must be a positive number'))
    return ((start or datetime.date.today())
            + datetime.timedelta(days=days)).isoformat()


def is_expired(account, today=None):
    return datetime.date.fromisoformat(account["expiry"]) < (
        today or datetime.date.today())


def is_active(account):
    return not account.get("disabled") and not is_expired(account)


def email_label(account):
    """Unique Xray stats/log identity: names may repeat across protocols."""
    return f"{account['protocol']}-{account['name']}"


def gb_to_bytes(quota_gb):
    if quota_gb is None:
        return 0
    if quota_gb < 0:
        die(t('quota must not be negative (0 means unlimited)'))
    return int(round(quota_gb * GB))


def format_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024


def read_banner():
    """(enabled, text). Disabled means an empty live file; the text the
    operator had is kept beside it so enabling restores it."""
    try:
        text = open(BANNER_PATH, encoding="utf-8").read()
    except OSError:
        text = ""
    if text.strip():
        return True, text
    try:
        return False, open(BANNER_SAVED_PATH, encoding="utf-8").read()
    except OSError:
        return False, default_banner()


def _check_banner(text):
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    if not text.strip():
        die(t('banner must not be empty; use disable instead'))
    if len(text.encode("utf-8")) > 4096:
        die(t('banner is too long (4096 bytes max; phone apps truncate more)'))
    if any(ord(c) < 32 and c not in "\n\t" for c in text):
        die(t('banner must not contain control characters or ANSI escapes'))
    # HTML is the point (<br>, <font color>, <b>), but nothing that
    # loads or runs anything in an app that renders it.
    if re.search(r"<\s*(script|iframe|img|object|embed|form|input|style|"
                 r"link|meta|video|audio)\b|\bon\w+\s*=|javascript:",
                 text, re.I):
        die(t('banner may use <br>, <font color>, <b> and <i>, not scripts, images or event handlers'))
    return text if text.endswith("\n") else text + "\n"


def banner_plain(text):
    """The banner as a terminal should see it: <br> becomes a newline,
    every other tag is stripped, entities are unescaped."""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"<br\s*/?>[ \t]*\n?", "\n", text, flags=re.I)
    text = re.sub(r"</(p|div|h[1-6])\s*>[ \t]*\n?", "\n", text, flags=re.I)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    lines = [line.rstrip() for line in text.split("\n")]
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines) + "\n" if lines else ""


def _is_old_default_banner(text):
    return (text == OLD_DEFAULT_BANNER or hashlib.sha256(
        text.encode("utf-8")).hexdigest() == OLD_BOXED_BANNER_SHA256)


def ensure_banner():
    """Installer entry point: fresh box or an exact old default gets the
    current default, a custom or disabled banner is kept (a disabled
    old default is upgraded in its saved text, still disabled), and the
    plain OpenSSH copy is always regenerated. No service restart here:
    the installer restarts SSH and Dropbear right after."""
    try:
        current = open(BANNER_PATH, encoding="utf-8").read()
    except OSError:
        current = None
    if current is None or _is_known_default_banner(current):
        current = default_banner()
        atomic_write(BANNER_PATH, current, 0o644)
    elif not current.strip():  # disabled: upgrade only an old default
        try:
            saved = open(BANNER_SAVED_PATH, encoding="utf-8").read()
        except OSError:
            saved = ""
        if _is_known_default_banner(saved):
            atomic_write(BANNER_SAVED_PATH, default_banner(), 0o644)
    atomic_write(BANNER_PLAIN_PATH,
                 banner_plain(current) if current.strip() else "", 0o644)
    return current


def set_banner(text):
    """Write the live banner. OpenSSH reads it per connection; Dropbear
    caches it at startup (proven live), so its listener is restarted.
    The Ubuntu unit stops by pidfile with KillMode=process, so live
    Dropbear sessions survive."""
    text = _check_banner(text)
    atomic_write(BANNER_PATH, text, 0o644)
    atomic_write(BANNER_PLAIN_PATH, banner_plain(text), 0o644)
    _reload_banner()
    return text


def _reload_banner():
    if not TEST_MODE and unit_exists("dropbear"):
        system_run(["systemctl", "restart", "dropbear"], check=False)


def banner_action(action, text=None):
    if action in ("show", "view", "status"):
        enabled, current = read_banner()
        print(t('banner {p0} ({p1})', p0='enabled' if enabled else 'DISABLED', p1=BANNER_PATH))
        print(t('(colours show in SSH tunnel apps; this is the plain text)'))
        print(banner_plain(current), end="")
        return current
    if action == "ensure":
        return ensure_banner()
    if action == "reset":
        text = set_banner(default_banner())
        print(t('banner reset to the default'))
        return text
    if action == "disable":
        _enabled, current = read_banner()
        atomic_write(BANNER_SAVED_PATH, _check_banner(current), 0o644)
        atomic_write(BANNER_PATH, "", 0o644)
        atomic_write(BANNER_PLAIN_PATH, "", 0o644)
        _reload_banner()
        print(t('banner disabled (text kept; enable restores it)'))
        return ""
    if action == "enable":
        _enabled, current = read_banner()
        set_banner(current or default_banner())
        print(t('banner enabled'))
        return current
    if action in ("set", "edit"):
        set_banner(text)
        print(t('banner updated; new SSH connections see it at once'))
        return text
    die(t('banner action must be show, set, reset, enable, disable or ensure'))


def check_limit(ip_limit):
    if ip_limit is None:
        return 0
    if ip_limit < 0:
        die(t('ip limit must not be negative (0 means unlimited)'))
    return int(ip_limit)


# --------------------------------------------------------------------------
# Terminal UI: one theme, boxed dashboards, no dependencies
#
# Everything here is presentation only. Colour is used only on a real
# terminal (NO_COLOR and TERM=dumb switch it off), boxes are sized to the
# terminal and capped at 80 columns so a phone SSH client and a wide
# desktop both get the same tidy panel, and slow lookups are cached or
# done in the background so the menu opens instantly on a 1 vCPU box.
# --------------------------------------------------------------------------

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_UI_CACHE = {}


def _colour():
    return (sys.stdout.isatty() and "NO_COLOR" not in os.environ
            and os.environ.get("TERM", "") != "dumb")


def _paint(text, *codes):
    if not _colour() or not codes:
        return str(text)
    return "\x1b[" + ";".join(str(c) for c in codes) + f"m{text}\x1b[0m"


# Theme: cyan frames, white headings, green "good", amber numbers, red
# only for things that are actually wrong.
def _frame(text):
    return _paint(text, 36)


def _head(text):
    return _paint(text, 1, 97)


def _accent(text):
    return _paint(text, 1, 36)


def _good(text):
    return _paint(text, 32)


def _warn(text):
    return _paint(text, 33)


def _bad(text):
    return _paint(text, 1, 31)


def _dim(text):
    return _paint(text, 90)


def _num(text):
    return _paint(text, 1, 33)


def _char_width(char):
    if unicodedata.combining(char) or char in "\u200d\ufe0f":
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def _vlen(text):
    """Terminal columns, not characters: CJK is double-width, Hindi
    combining marks and joiners take no column of their own."""
    return sum(_char_width(c) for c in _ANSI_RE.sub("", str(text)))


def _clip(text, width):
    text = str(text)
    if width <= 0:
        return ""
    if _vlen(text) <= width:
        return text
    out, used = [], 0
    for char in text:
        w = _char_width(char)
        if used + w > max(0, width - 1):
            break
        out.append(char); used += w
    return "".join(out).rstrip() + "…"


def _wrap(text, width, **kwargs):
    """textwrap for spaced languages; hard column wrapping for CJK and
    any line textwrap leaves too wide."""
    pieces = textwrap.wrap(str(text), width, **kwargs) or [""]
    out = []
    for piece in pieces:
        while _vlen(piece) > width:
            cut, used = 0, 0
            for i, char in enumerate(piece):
                w = _char_width(char)
                if used + w > width:
                    break
                cut, used = i + 1, used + w
            out.append(piece[:cut].rstrip()); piece = piece[cut:].lstrip()
        out.append(piece)
    return out


def _pad(text, width):
    return str(text) + " " * max(0, width - _vlen(text))


def _term_width():
    try:
        columns = shutil.get_terminal_size((80, 24)).columns
    except (OSError, ValueError):
        columns = 80
    return max(40, min(80, columns))


def _box(title, rows, width=None, style="round"):
    """A titled box. Rows are strings, already sized by the caller;
    anything still too long is wrapped rather than breaking the frame."""
    width = width or _term_width()
    inner = width - 4
    tl, tr, bl, br, hz, vt = (("╔", "╗", "╚", "╝", "═", "║")
                              if style == "double"
                              else ("╭", "╮", "╰", "╯", "─", "│"))
    label = f" {title} " if title else ""
    top = tl + hz + label + hz * max(0, width - 3 - _vlen(label)) + tr
    if title:
        top = (_frame(tl + hz) + " " + _head(title) + " "
               + _frame(hz * max(0, width - 5 - _vlen(title)) + tr))
    else:
        top = _frame(top)
    lines = [top]
    for row in rows:
        if row is None:
            lines.append(_frame("├" if style != "double" else "╠")
                         + _frame(hz * (width - 2))
                         + _frame("┤" if style != "double" else "╣"))
            continue
        pieces = [row]
        if _vlen(row) > inner and "\x1b[" not in str(row):
            pieces = _wrap(str(row), inner)
        for piece in pieces:
            if _vlen(piece) > inner:  # coloured and still long: hard clip
                piece = _clip(_ANSI_RE.sub("", str(piece)), inner)
            lines.append(f"{_frame(vt)} {_pad(piece, inner)} {_frame(vt)}")
    lines.append(_frame(bl + hz * (width - 2) + br))
    return lines


def _print_box(title, rows, width=None, style="round"):
    print("\n".join(_box(title, rows, width, style)))


def _kv(label, value, label_width=10):
    return f"{_dim(_pad(label, label_width))} {_head(value)}"


def _bar(fraction, width=12):
    fraction = max(0.0, min(1.0, fraction or 0.0))
    filled = int(round(fraction * width))
    colour = _bad if fraction >= 0.9 else _warn if fraction >= 0.75 else _good
    return colour("█" * filled) + _dim("░" * (width - filled))


def _clear():
    if sys.stdout.isatty() and os.environ.get("TERM", "") != "dumb":
        sys.stdout.write("\x1b[H\x1b[2J")


_BANNER_ART = [
    "██╗   ██╗██████╗ ███████╗",
    "██║   ██║██╔══██╗██╔════╝",
    "██║   ██║██████╔╝███████╗",
    "╚██╗ ██╔╝██╔═══╝ ╚════██║",
    " ╚████╔╝ ██║     ███████║",
    "  ╚═══╝  ╚═╝     ╚══════╝",
]


_TECHCLIN_ART = [
    "█████ ████  ███ █  █  ███ █    ███ █  █",
    "  █   ███  █    ████ █    █     █  ██ █",
    "  █   █    █    █  █ █    █     █  █ ██",
    "  █   ████  ███ █  █  ███ ████ ███ █  █",
]


def _banner(width=None):
    width = width or _term_width()
    badge_text = version_badge()
    badge = _accent(badge_text)
    protocols = "Xray · SSH · Hysteria2 · DNSTT"
    if width < 64:
        rows = [_head(BRAND_NAME), _head(DISPLAY_NAME), badge]
        if _vlen(protocols) <= width - 4:
            rows.append(_dim(protocols))
        return _box("", rows, width, style="double")
    room = width - 4 - 29
    if _vlen(badge_text) > room:
        badge = _accent(f"[ v? · {t('unknown')} ]")
    if width >= 74:
        side = [_head(("© " if i == 0 else "  ") + art)
                for i, art in enumerate(_TECHCLIN_ART)]
        if _vlen(DISPLAY_NAME) + 1 + _vlen(badge) <= room:
            side += [_head(DISPLAY_NAME) + " " + badge, _dim(protocols)]
        else:
            side += [_head(DISPLAY_NAME), badge]
    else:
        side = ["", _head(BRAND_NAME), _head(DISPLAY_NAME), badge,
                _dim(protocols) if _vlen(protocols) <= room else "", ""]
    rows = []
    for art, text in zip(_BANNER_ART, side):
        rows.append(_paint(_pad(art, 27), 1, 36) + "  " + text)
    return _box("", rows, width, style="double")

def _read_kv_file(path, sep=":"):
    data = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                key, mark, value = line.partition(sep)
                if mark:
                    data[key.strip()] = value.strip().strip('"')
    except OSError:
        pass
    return data


def _cpu_model():
    if "cpu" not in _UI_CACHE:
        model = _read_kv_file("/proc/cpuinfo").get("model name", "unknown")
        model = re.sub(r"\(R\)|\(TM\)|Processor|CPU|@.*$", "", model)
        _UI_CACHE["cpu"] = " ".join(model.split()) or "unknown"
    return _UI_CACHE["cpu"]


def _geo(ip):
    """City/ISP from a cache file; a stale cache refreshes in the
    background, so the menu never waits on the network. Set
    VPS_AUTOSCRIPT_NO_GEO=1 to switch the lookup off entirely."""
    if not ip or TEST_MODE or os.environ.get("VPS_AUTOSCRIPT_NO_GEO") == "1":
        return {}
    path = f"{ETC_DIR}/geo-cache.json"
    cached = {}
    try:
        with open(path, encoding="utf-8") as fh:
            cached = json.load(fh)
    except (OSError, ValueError):
        cached = {}
    fresh = (cached.get("ip") == ip
              and time.time() - cached.get("fetched", 0) < 7 * 86400)
    if not fresh and not _UI_CACHE.get("geo_started"):
        _UI_CACHE["geo_started"] = True

        def refresh():
            try:
                request = urllib.request.Request(
                    f"https://ipwho.is/{ip}",
                    headers={"User-Agent": "unified-vps-panel"})
                with urllib.request.urlopen(request, timeout=3) as response:
                    data = json.load(response)
                if data.get("success") is False:
                    return
                connection = data.get("connection") or {}
                atomic_write(path, json.dumps({
                    "ip": ip, "fetched": int(time.time()),
                    "city": data.get("city") or "",
                    "country": data.get("country") or "",
                    "isp": connection.get("isp") or connection.get("org")
                    or ""}), 0o644)
            except Exception:
                pass  # decoration only; never let it break the menu

        threading.Thread(target=refresh, daemon=True).start()
    return cached if cached.get("ip") == ip else {}


def _cert_days():
    path = f"{TLS_DIR}/fullchain.pem"
    try:
        stamp = os.path.getmtime(path)
    except OSError:
        return None
    if _UI_CACHE.get("cert_stamp") != stamp:
        _UI_CACHE["cert_stamp"] = stamp
        _UI_CACHE["cert_days"] = None
        if shutil.which("openssl"):
            try:
                result = subprocess.run(
                    ["openssl", "x509", "-in", path, "-noout", "-enddate"],
                    capture_output=True, text=True, timeout=5)
                value = result.stdout.strip().partition("=")[2]
                expiry = datetime.datetime.strptime(
                    " ".join(value.split()), "%b %d %H:%M:%S %Y %Z")
                _UI_CACHE["cert_days"] = (
                    expiry - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).days
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
    return _UI_CACHE.get("cert_days")


def _vnstat_totals():
    """(today rx, today tx, month rx, month tx) or None; one cheap call,
    cached for half a minute of menu redraws."""
    if TEST_MODE or not shutil.which("vnstat"):
        return None
    if time.time() - _UI_CACHE.get("vnstat_at", 0) < 30:
        return _UI_CACHE.get("vnstat")
    totals = None
    try:
        result = subprocess.run(["vnstat", "--json"], capture_output=True,
                                text=True, timeout=3)
        data = json.loads(result.stdout)
        # vnstat 1.x (Debian 10) reports KiB where 2.x reports bytes.
        version = str(data.get("vnstatversion") or data.get("version") or "")
        multiplier = 1024 if version.startswith("1.") else 1
        today = datetime.date.today()
        sums = [0, 0, 0, 0]
        for iface in data.get("interfaces", []):
            traffic = iface.get("traffic", {})
            for row in traffic.get("day", traffic.get("days", [])):
                date = row.get("date", {})
                if (date.get("year"), date.get("month"), date.get("day")) \
                        == (today.year, today.month, today.day):
                    sums[0] += row.get("rx", 0) * multiplier
                    sums[1] += row.get("tx", 0) * multiplier
            for row in traffic.get("month", traffic.get("months", [])):
                date = row.get("date", {})
                if (date.get("year"), date.get("month")) \
                        == (today.year, today.month):
                    sums[2] += row.get("rx", 0) * multiplier
                    sums[3] += row.get("tx", 0) * multiplier
        totals = tuple(sums)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        totals = None
    _UI_CACHE["vnstat"], _UI_CACHE["vnstat_at"] = totals, time.time()
    return totals


# (label, units that must all be active, units of which any one counts,
#  (protocol, port) sockets that must all be listening, runtime files that
#  must exist for daemons with no client port)
_STATUS_GROUPS = [
    ("HAProxy", ("haproxy",), (),
     tuple(("tcp", n) for n in (80, 443, 2087, 2096, 8080, 8443, 8880)), ()),
    ("nginx", ("nginx",), (), (("tcp", 2053), ("tcp", 10008), ("tcp", 10080)), ()),
    ("Xray", ("xray",), (),
     tuple(("tcp", n) for n in (8388, 10001, 10002, 10003, 10004, 10005,
                                10006, 10007, 10085)) + (("udp", 8388),), ()),
    # Socket-activated 24.04: ssh.service is inactive until the first
    # login after a boot, while ssh.socket holds the ports. Either unit
    # plus all three ports listening is green.
    ("SSH", (), ("ssh", "ssh.socket"),
     tuple(("tcp", n) for n in (22, 2222, 2223)), ()),
    ("Dropbear", ("dropbear",), (), (("tcp", 109), ("tcp", 143)), ()),
    ("WebSocket", ("ssh-ws", "ovpn-ws"), (),
     (("tcp", 10012), ("tcp", 10015)), ()),
    ("Payload", (PAYLOAD_UNIT,), (), (("tcp", 10016),), ()),
    ("OpenVPN", ("openvpn-server@server-tcp", "openvpn-server@server-udp"),
     (), (("tcp", 1194), ("udp", 1194)), ()),
    ("UDP gw", ("vps-autoscript-udpgw@7100", "vps-autoscript-udpgw@7200",
                "vps-autoscript-udpgw@7300"), (),
     tuple(("tcp", n) for n in (7100, 7200, 7300)), ()),
    ("SSH-SSL", (), ("vps-autoscript-stunnel", "stunnel4", "stunnel"),
     (("tcp", 445), ("tcp", 777)), ()),
    ("Proxy", ("danted", "vps-autoscript-proxy"), (),
     (("tcp", 1080), ("tcp", 1081), ("tcp", 3128)), ()),
    # No client port: the control socket proves fail2ban is serving, and
    # vnStat's database proves its daemon has somewhere live to record.
    ("Fail2ban", ("fail2ban",), (), (), ("/run/fail2ban/fail2ban.sock",)),
    ("vnStat", ("vnstat",), (), (), ("/var/lib/vnstat/vnstat.db",)),
    # UDP, specifically: TCP 443 is HAProxy and proves nothing here, and
    # the mux unit must be active as well as a UDP 53 socket existing
    # (systemd-resolved keeps one on 127.0.0.53 on every Ubuntu box).
    ("Hysteria", (HYSTERIA_UNIT,), (), (("udp", 443),), ()),
    ("UDP53", (UDP53_UNIT,), (), (("udp", 53),), ()),
]


def _status_groups(state=None):
    """Status groups, plus DNSTT only when it is switched on: an
    optional tunnel that was never set up is not a red failure."""
    groups = list(_STATUS_GROUPS)
    if state and state.get("dnstt", {}).get("enabled"):
        groups.append(("DNSTT", (DNSTT_UNIT, UDP53_UNIT), (),
                       (("udp", 53), ("udp", 10053)), ()))
    # Web panel dot once configured or actually running (an unconfigured
    # panel serving its setup page is up, not missing).
    if _web_panel_configured() or _unit_active(WEB_PANEL_UNIT):
        groups.append((t('Web panel'), (WEB_PANEL_UNIT,), (),
                       (("tcp", WEB_PANEL_PORT),), ()))
    return groups


def _status_file_exists(path):
    """Runtime-file proof for a status group. vnstat 2.x keeps one
    vnstat.db; vnstat 1.x (Debian 10) keeps one file per interface in
    the same directory, so either shape proves the daemon records."""
    if os.path.exists(path):
        return True
    if path != "/var/lib/vnstat/vnstat.db":
        return False
    try:
        names = os.listdir("/var/lib/vnstat")
    except OSError:
        return False
    return any(name and not name.startswith(".")
               and os.path.isfile(os.path.join("/var/lib/vnstat", name))
               for name in names)


def _service_states(state=None):
    """{label: 'green'/'amber'/'red'/None}.

    Green is functional, not merely a systemd word: every required unit
    must be active AND every key TCP/UDP socket for that service must be
    listening (or, for fail2ban/vnStat, its runtime socket/database must
    exist). Amber means something is up but the full check does not pass;
    red means none of it is up. One systemctl call plus one /proc socket
    scan keeps this fast on a 1 vCPU box.
    """
    groups = _status_groups(state)
    if TEST_MODE or not shutil.which("systemctl"):
        return {label: None for label, *_rest in groups}
    if (time.time() - _UI_CACHE.get("services_at", 0) < 5
            and set(_UI_CACHE.get("services", {}))
            == {label for label, *_rest in groups}):
        return _UI_CACHE["services"]
    units = []
    for _label, required, any_of, _ports, _files in groups:
        units += [u for u in required + any_of if u not in units]
    try:
        result = subprocess.run(["systemctl", "is-active", *units],
                                capture_output=True, text=True, timeout=5)
        lines = result.stdout.splitlines()
        active = {unit: (lines[i].strip() == "active"
                         if i < len(lines) else False)
                  for i, unit in enumerate(units)}
    except (OSError, subprocess.TimeoutExpired):
        active = {unit: False for unit in units}
    listening = listening_ports()
    states = {}
    for label, required, any_of, ports, files in groups:
        units_ok = (all(active.get(u) for u in required)
                    and (not any_of or any(active.get(u) for u in any_of)))
        ports_ok = all(port in listening[proto] for proto, port in ports)
        files_ok = all(_status_file_exists(path) for path in files)
        something_up = (any(active.get(u) for u in required + any_of)
                        or any(port in listening[proto]
                               for proto, port in ports)
                        or any(_status_file_exists(path) for path in files))
        states[label] = ("green" if units_ok and ports_ok and files_ok
                         else "amber" if something_up else "red")
    _UI_CACHE["services"], _UI_CACHE["services_at"] = states, time.time()
    return states

def service_status_data(state=None):
    """Functional services and the optional ones, for a panel.

    Only the functional groups _service_states checks -- never the raw
    unit list, where a disabled legacy unit (the package stunnel beside
    ours) reads as a failure it is not. Optional things are optional:
    DNSTT never set up, a web panel its owner switched off, and iodine
    SlowDNS off are not red without evidence they should be up.
    """
    states = dict(_service_states(state))
    optional = []
    if not (state or {}).get("dnstt", {}).get("enabled"):
        optional.append({"label": "DNSTT", "state": None})
    panel = t('Web panel')
    if panel in states and _web_panel_configured() \
            and not _unit_active(WEB_PANEL_UNIT) \
            and not _unit_enabled(WEB_PANEL_UNIT):
        states.pop(panel)          # switched off on purpose, not down
        optional.append({"label": panel, "state": None})
    elif panel not in states:
        optional.append({"label": panel, "state": None})
    optional.append({"label": "SlowDNS (iodine)",
                     "state": "green" if _unit_active(
                         "vps-autoscript-slowdns") else None})
    return {"services": [{"label": label, "state": value}
                         for label, value in states.items()],
            "optional": optional}


def _account_counts(state):
    counts = {"ssh": len(state["ssh"]),
              "hysteria": len(state.get("hysteria", []))}
    for proto in PROTOCOLS:
        counts[proto] = sum(1 for a in state["xray"]
                            if a["protocol"] == proto)
    return counts


def _online_count(state):
    """Cheap online headcount: SSH sessions, OpenVPN status files, the
    tail of the Xray access log and Hysteria's cached loopback device
    list."""
    try:
        names = {f"ssh-{name}" for name in ssh_sessions()}
        names |= {f"ssh-{name}" for _log, name, _addr in openvpn_clients()}
        labels = {email_label(a) for a in state["xray"] if is_active(a)}
        seen = parse_access_log(read_access_log_tail(256 * 1024))
        # Hysteria only knows devices, and its API is loopback, so one
        # short cached call stays cheap: refused at once when it is down.
        devices = _hysteria_devices_cached(state)
        active = {a["name"] for a in state.get("hysteria", [])
                  if is_active(a)}
        return (len(names) + len(labels & set(seen))
                + len(active & {n for n, c in devices.items() if c}))
    except Exception:
        return 0


def _human_uptime():
    try:
        with open("/proc/uptime", encoding="utf-8") as fh:
            seconds = int(float(fh.read().split()[0]))
    except (OSError, ValueError, IndexError):
        return "unknown"
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes = seconds // 60
    return (t('{p0}d {p1}h {p2}m', p0=days, p1=hours, p2=minutes) if days
            else t('{p0}h {p1}m', p0=hours, p1=minutes) if hours else f"{minutes}m")


def _compact_bytes(n):
    return (format_bytes(n).replace(" KiB", "K").replace(" MiB", "M")
            .replace(" GiB", "G").replace(" TiB", "T").replace(" B", "B"))


def _dashboard(state, width=None):
    width = width or _term_width()
    ip = server_ipv4() or "unknown"
    geo = _geo(ip if ip != "unknown" else None)
    place = ", ".join(p for p in (geo.get("city"), geo.get("country")) if p)
    os_release = _read_kv_file("/etc/os-release", "=")
    mem = {}
    for key, value in _read_kv_file("/proc/meminfo").items():
        try:
            mem[key] = int(value.split()[0]) * 1024
        except (ValueError, IndexError):
            pass
    ram_total = mem.get("MemTotal", 0)
    ram_used = ram_total - mem.get("MemAvailable", 0)
    disk = shutil.disk_usage("/")
    cert = _cert_days()
    traffic = _vnstat_totals()
    now = datetime.datetime.now()
    left = [
        (t('Domain'), state["domain"]),
        ("IPv4", ip),
        (t('Location'), place or "—"),
        ("ISP", geo.get("isp") or "—"),
        ("OS", os_release.get("PRETTY_NAME", "unknown")),
        (t('Kernel'), os.uname().release),
        (t('Time'), f"{i18n.format_day(now)} {now.year} · {now:%H:%M}"),
    ]
    bar_width = 8 if width >= 70 else 12
    right = [
        ("CPU", f"{_cpu_model()} ×{os.cpu_count() or 1}"),
        ("RAM", None),   # bars are built below, they carry colour
        (t('Disk'), None),
        (t('Uptime'), t('{p0} · load {p1}', p0=_human_uptime(), p1=f"{os.getloadavg()[0]:.2f}")),
        (t('Today'), f"↓ {format_bytes(traffic[0])}  ↑ "
                  f"{format_bytes(traffic[1])}" if traffic else "—"),
        (t('Month'), f"↓ {format_bytes(traffic[2])}  ↑ "
                  f"{format_bytes(traffic[3])}" if traffic else "—"),
        (t('Cert'), "—" if cert is None else
         t('{p0} day(s) left', p0=cert) if cert >= 0 else t("EXPIRED")),
    ]

    def render(label, value, room):
        if label == "RAM":
            text = (f"{_bar(ram_used / ram_total if ram_total else 0, bar_width)} "
                    f"{_compact_bytes(ram_used)}/{_compact_bytes(ram_total)}")
        elif label == t('Disk'):
            text = (f"{_bar(disk.used / disk.total if disk.total else 0, bar_width)} "
                    f"{_compact_bytes(disk.used)}/{_compact_bytes(disk.total)}")
        elif label == t('Cert') and cert is not None and cert < 14:
            text = _bad(value) if cert < 0 else _warn(value)
        else:
            text = _head(_clip(value, max(4, room - 9)))
        return f"{_dim(_pad(label, 8))} {text}"

    rows = []
    if width >= 70:
        column = (width - 6) // 2
        for (ll, lv), (rl, rv) in zip(left, right):
            rows.append(_pad(render(ll, lv, column), column) + _dim("│ ")
                        + render(rl, rv, column))
    else:
        rows = [render(label, value, width - 4)
                for label, value in left + right]
    lines = _banner(width)
    lines += _box(t('SERVER'), rows, width)

    states = _service_states(state)
    cells = []
    for label, *_rest in _status_groups(state):
        state_up = states.get(label)
        dot = (_dim("○") if state_up is None
               else _good("●") if state_up == "green"
               else _warn("●") if state_up == "amber" else _bad("●"))
        cells.append(f"{dot} {label}")
    per_row = 4 if width >= 74 else 3 if width >= 58 else 2
    cell_width = (width - 4) // per_row
    status_rows = []
    for i in range(0, len(cells), per_row):
        status_rows.append("".join(_pad(c, cell_width)
                                   for c in cells[i:i + per_row]).rstrip())
    lines += _box(t('SERVICES'), status_rows, width)

    counts = _account_counts(state)
    labels = (("ssh", "SSH"), ("vmess", "VMess"), ("vless", "VLESS"),
              ("trojan", "Trojan"), ("shadowsocks", "Shadowsocks"),
              ("hysteria", "Hysteria2"))
    strip = "  ".join(f"{_dim(label)} {_accent(counts[key])}"
                      for key, label in labels)
    online_now = _online_count(state)
    strip += f"  {_dim(t('Online'))} " + (_good(online_now) if online_now
                                        else _dim(online_now))
    if _vlen(strip) > width - 4:
        parts = [f"{label} {counts[key]}" for key, label in labels]
        parts.append(t('Online {p0}', p0=online_now))
        strip = _wrap("  ·  ".join(parts), width - 4)
    else:
        strip = [strip]
    lines += _box(t('ACCOUNTS'), strip, width)
    return lines


def _mini_header(state, title, width=None, note=""):
    width = width or _term_width()
    rows = [_head(title) + (_dim(f"   {note}") if note else "")]
    rows.append(_dim(_clip(f"{BRAND_NAME} · {DISPLAY_NAME} "
                           f"{version_badge()}  ·  {state['domain']}  ·  "
                           f"{server_ipv4() or ''}  ·  "
                           f"{i18n.format_day(datetime.datetime.now())} · {datetime.datetime.now():%H:%M}",
                           width - 4)))
    return _box("", rows, width, style="double")


def _menu_box(title, entries, width=None, back=None):
    back = t("Back") if back is None else back
    """entries: [(label, hint)] numbered from 1, plus 0. Two columns when
    the terminal is wide enough, one clean column on a phone."""
    width = width or _term_width()
    items = [(str(i), label, hint)
             for i, (label, hint) in enumerate(entries, 1)]

    def cell(number, label, hint, room):
        text = f"{_num(_pad(number.rjust(2), 2))}  {_head(label)}"
        if hint and _vlen(text) + 2 + _vlen(hint) <= room:
            text += _dim(f"  {hint}")
        return text

    rows = []
    if width >= 70 and len(items) > 6:
        column = (width - 6) // 2
        half = (len(items) + 1) // 2
        for i in range(half):
            row = _pad(cell(*items[i], column), column)
            if i + half < len(items):
                row += _dim("│ ") + cell(*items[i + half], column)
            rows.append(row.rstrip())
    else:
        rows = [cell(*item, width - 4) for item in items]
    rows += [None, cell("0", back, "", width - 4)]
    return _box(title, rows, width)


# --------------------------------------------------------------------------
# State
# --------------------------------------------------------------------------

LANGUAGE_PATH = os.path.join(ETC_DIR, "language")


def _preseed_language():
    try:
        with open(LANGUAGE_PATH, encoding="utf-8") as fh:
            code = fh.read().strip()
    except OSError:
        return None
    return i18n.normalize_lang(code) if i18n.is_supported(code) else None


def _saved_language():
    """State language if readable, else installer preseed, else English.
    Used before load_state so CLI help and early errors are translated."""
    try:
        with open(STATE_PATH, encoding="utf-8") as fh:
            code = json.load(fh).get("language")
        if i18n.is_supported(code):
            return i18n.normalize_lang(code)
    except (OSError, ValueError, AttributeError):
        pass
    return _preseed_language() or "en"


_banner_custom_kept = False


def banner_custom_kept():
    return _banner_custom_kept


def _banner_language_switch():
    """Default banner follows the language; a custom one is kept."""
    global _banner_custom_kept
    _banner_custom_kept = False
    try:
        current = open(BANNER_PATH, encoding="utf-8").read()
    except OSError:
        return
    if current.strip():
        if _is_known_default_banner(current):
            set_banner(default_banner())
        else:
            _banner_custom_kept = True
        return
    try:
        saved = open(BANNER_SAVED_PATH, encoding="utf-8").read()
    except OSError:
        return
    if saved.strip() and _is_known_default_banner(saved):
        atomic_write(BANNER_SAVED_PATH, default_banner(), 0o644)
    elif saved.strip():
        _banner_custom_kept = True


def set_language(state, code):
    if not i18n.is_supported(code):
        die(t("unknown language {p0}; choose one of: {p1}", p0=code,
              p1=", ".join(i18n.LANGUAGE_CODES)))
    state["language"] = i18n.set_language(code)
    save_state(state)
    _banner_language_switch()
    return state["language"]


def migrate_state(state):
    """Fill in fields v1 state files do not have; never drops accounts."""
    state.setdefault("ssh", [])
    state.setdefault("xray", [])
    state.setdefault("hysteria", [])
    if not isinstance(state.get("dnstt"), dict):
        state["dnstt"] = {}
    if not state.get("hysteria_stats_secret"):
        # Loopback-only API, but it can kick users and clear counters, so
        # it still gets a real secret. render_hysteria persists it before
        # any config carrying it is written.
        state["hysteria_stats_secret"] = secrets.token_urlsafe(32)
    for account in state["hysteria"]:
        account["protocol"] = "hysteria"
    for account in state["ssh"] + state["xray"] + state["hysteria"]:
        for key, default in ACCOUNT_DEFAULTS.items():
            account.setdefault(key, default)
    for account in state["xray"]:
        account["protocol"] = ALIASES.get(account["protocol"],
                                          account["protocol"])
    state.setdefault("speed_limit_mbps", 0)
    state.setdefault("rclone_remote", "")
    state.setdefault("telegram_notify", True)
    state["block_quic"] = bool(state.get("block_quic", False))
    if not i18n.is_supported(state.get("language")):
        state["language"] = _preseed_language() or "en"
    state["language"] = i18n.set_language(state["language"])
    try:
        current = int(state.get("version") or 0)
    except (TypeError, ValueError):
        current = 0
    # A newer format is kept, not silently claimed as ours: that is what
    # lets an older release be refused before it can misread this state.
    state["version"] = max(STATE_VERSION, current)
    return state


def load_state():
    try:
        with open(STATE_PATH, encoding="utf-8") as fh:
            return migrate_state(json.load(fh))
    except FileNotFoundError:
        die(t('no state file at {p0}; run install.sh first', p0=STATE_PATH))
    except json.JSONDecodeError as exc:
        die(t('state file {p0} is not valid JSON: {p1}', p0=STATE_PATH, p1=exc))


def save_state(state):
    atomic_write(STATE_PATH, json.dumps(state, indent=2) + "\n", 0o600)


def find_account(state, kind, name, required=True):
    kind = normalize_kind(kind)
    pool = (state["ssh"] if kind == "ssh"
            else state.get("hysteria", []) if kind == "hysteria"
            else [a for a in state["xray"] if a["protocol"] == kind])
    for account in pool:
        if account["name"] == name:
            return account
    if required:
        die(t('no {p0} account {p1}', p0=kind, p1=f"{name!r}"))
    return None


def new_account_fields(quota_gb=0, ip_limit=0):
    fields = dict(ACCOUNT_DEFAULTS)
    fields["quota_bytes"] = gb_to_bytes(quota_gb)
    fields["ip_limit"] = check_limit(ip_limit)
    return fields


def new_secret(protocol):
    if protocol in ("vmess", "vless"):
        return str(uuid.uuid4())
    return secrets.token_urlsafe(18)


# --------------------------------------------------------------------------
# Xray config rendering
# --------------------------------------------------------------------------

def _clients(state, protocol):
    clients = []
    for acct in state["xray"]:
        if acct["protocol"] != protocol or not is_active(acct):
            continue
        label = email_label(acct)
        if protocol == "vmess":
            clients.append({"id": acct["secret"], "alterId": 0,
                            "email": label, "level": 0})
        elif protocol == "vless":
            clients.append({"id": acct["secret"], "email": label, "level": 0})
        elif protocol == "trojan":
            clients.append({"password": acct["secret"], "email": label,
                            "level": 0})
        else:  # shadowsocks multi-user entries
            clients.append({"password": acct["secret"], "method": SS_METHOD,
                            "email": label, "level": 0})
    return clients


def _settings(protocol, clients, network="tcp"):
    if protocol == "shadowsocks":
        # Xray's schema requires a top-level method/password even in
        # multi-user mode, where (for non-2022 ciphers, with a method and
        # password on every user) that top-level password is ignored.
        # Make it a fresh unrecorded random value on every render, so it
        # can never become a known, unaccounted credential even on a
        # build that treats it as a real user.
        return {"network": network, "method": SS_METHOD,
                "password": secrets.token_urlsafe(32), "users": clients}
    settings = {"clients": clients}
    if protocol == "vless":
        settings["decryption"] = "none"
    return settings


def _inbound(tag, listen, port, protocol, settings, stream=None):
    # Sniffing stays on deliberately: a phone that sends an address it
    # resolved at home can pin a far-away CDN node, and resetting the
    # target to the sniffed name lets this box re-resolve it nearby.
    # That is only safe with the checked DNS in xray_config below --
    # sniffing with AsIs routing took IP targets out of reach of the
    # geoip:private rule. The cost is waiting for the client's first
    # data, which TLS/HTTP clients send at once anyway.
    inbound = {"tag": tag, "port": port, "protocol": protocol,
               "settings": settings,
               "sniffing": {"enabled": True,
                            "destOverride": ["http", "tls"]}}
    if listen:
        inbound["listen"] = listen
    if stream:
        inbound["streamSettings"] = stream
    return inbound


def xray_config(state):
    inbounds = [{
        # Loopback control plane for quota/IP accounting. The routing rule
        # below sends this inbound to Xray's own API handler.
        "tag": "api", "listen": "127.0.0.1", "port": 10085,
        "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1"},
    }]
    for proto, spec in PROTOCOLS.items():
        clients = _clients(state, proto)
        if proto == "shadowsocks" and not clients:
            # The one protocol that cannot be rendered empty: Xray demands
            # a password, so an "empty" Shadowsocks inbound would in fact
            # be a live account nobody owns or meters. Leave both SS
            # inbounds out until an account is active again, rather than
            # inventing a secret. VMess/VLESS/Trojan render fine with an
            # empty client list and are always present.
            continue
        # HAProxy sends PROXY protocol v2, so the WS inbounds must expect
        # it; that is also what gives the access log and the online-IP API
        # the real client address instead of 127.0.0.1.
        inbounds.append(_inbound(
            f"{proto}-ws", "127.0.0.1", spec["ws_port"], proto,
            _settings(proto, clients),
            {"network": "ws", "security": "none",
             "wsSettings": {"path": spec["path"],
                            "acceptProxyProtocol": True}}))
        if spec["grpc_port"]:
            # nginx grpc_passes here (2053 TLS, and 443/80 via the
            # loopback h2c server); no PROXY protocol on this leg.
            # nginx overwrites X-Forwarded-For with the real client
            # ($remote_addr, or HAProxy's PROXY v2 address), so
            # trusting that one header is what gives gRPC access logs
            # and IP limits the real address instead of loopback. The
            # inbound is loopback-only: the internet cannot write it.
            inbounds.append(_inbound(
                f"{proto}-grpc", "127.0.0.1", spec["grpc_port"], proto,
                _settings(proto, clients),
                {"network": "grpc", "security": "none",
                 "grpcSettings": {"serviceName": spec["grpc_service"]},
                 "sockopt": {"trustedXForwardedFor":
                             ["X-Forwarded-For"]}}))
        if proto == "shadowsocks":
            inbounds.append(_inbound(
                "shadowsocks-direct", None, 8388, proto,
                _settings(proto, clients, network="tcp,udp")))
    return {
        # The access log is load-bearing (online IPs and IP-limit
        # enforcement parse it) and written per connection, not per
        # packet, so it stays on at warning.
        "log": {"access": ACCESS_LOG, "loglevel": "warning"},
        # Checked DNS, closing a real hole: with no dns object and AsIs
        # routing a domain-form (or sniffed) target never matched the
        # geoip:private IP rule, and bare freedom dialed whatever the
        # OS resolver returned, private included. "localhost" is the
        # box's own system resolver and cache (no new public resolver,
        # and never 127.0.0.53 itself, whose queries the private rule
        # would block); UseIP keeps A and AAAA. IPIfNonMatch resolves
        # only when no earlier rule matched, and ForceIP dials through
        # that same checked module with no AsIs fallback on failure --
        # a name with any private answer is blocked, and a DNS failure
        # fails the connection instead of retrying unchecked. Happy
        # Eyeballs restores the family racing plain ForceIP would lose
        # (TCP only; 250 ms is upstream's documented recommendation).
        # No bufferSize or sockopt folklore: the defaults are sized
        # better than the copied tuning lists, and Go already sets
        # TCP_NODELAY. Verified against Xray 26.11.9, which rejects a
        # bad domainStrategy/happyEyeballs outright, so these keys are
        # really read; the installer refreshes Xray before rendering.
        "dns": {"servers": ["localhost"], "queryStrategy": "UseIP"},
        "api": {"tag": "api", "services": ["StatsService"]},
        "stats": {},
        "policy": {
            "levels": {"0": {"statsUserUplink": True,
                             "statsUserDownlink": True,
                             "statsUserOnline": True}},
            "system": {"statsInboundUplink": True,
                       "statsInboundDownlink": True,
                       "statsOutboundUplink": True,
                       "statsOutboundDownlink": True},
        },
        "inbounds": inbounds,
        "outbounds": [
            {"protocol": "freedom", "tag": "direct",
             "streamSettings": {"sockopt": {
                 "domainStrategy": "ForceIP",
                 "happyEyeballs": {"tryDelayMs": 250,
                                   "prioritizeIPv6": False,
                                   "interleave": 1,
                                   "maxConcurrentTry": 4}}}},
            # No blackhole outbound: Xray 26.12.22 deprecates it for
            # removal. Its replacement is a freedom outbound whose
            # firewall blocks every target, which is what the routing
            # rules below send private IPs (and optionally QUIC) to.
            {"protocol": "freedom", "tag": "blocked",
             "settings": {"firewall": [{"action": "block"}]}},
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": (
            # API first, always. The optional QUIC rule is Xray routing
            # only: it cannot touch the Hysteria2 server on UDP 443,
            # DNSTT, OpenVPN, SSH, DNS on UDP 53 or any other UDP port.
            [{"type": "field", "inboundTag": ["api"],
              "outboundTag": "api"}]
            + ([{"type": "field", "network": "udp", "port": "443",
                 "outboundTag": "blocked"}]
               if state.get("block_quic") else [])
            + [{"type": "field", "ip": ["geoip:private"],
                "outboundTag": "blocked"}])},
    }


def _ensure_log_dir():
    directory = os.path.dirname(ACCESS_LOG)
    if not directory:
        return
    os.makedirs(directory, exist_ok=True)
    # The official Xray unit runs unprivileged (user xray currently),
    # root-owned 0755 directory and would fail to start on the access log.
    # Only fix ownership when the directory is still root's, so an
    # installer that chose a dedicated user is left alone.
    if not TEST_MODE and os.stat(directory).st_uid == 0:
        try:
            nobody = pwd.getpwnam("nobody")
            os.chown(directory, nobody.pw_uid, nobody.pw_gid)
        except (KeyError, OSError):
            pass
    # Proven on a fresh VPS: "xray run -test" as root CREATES the access
    # log root-owned 0600, then the service (user xray) dies with
    # "permission denied" -- and Type=simple means systemctl restart
    # still returns 0. So create the file up front and keep it owned by
    # whoever owns the directory (the xray service user).
    if not TEST_MODE:
        try:
            fd = os.open(ACCESS_LOG, os.O_CREAT | os.O_APPEND, 0o640)
            os.close(fd)
            st = os.stat(directory)
            os.chown(ACCESS_LOG, st.st_uid, st.st_gid)
        except OSError:
            pass


def render_xray(state, restart=True):
    _ensure_log_dir()
    config = xray_config(state)
    directory = os.path.dirname(XRAY_CONFIG) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".config-",
                               suffix=".json", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(config, fh, indent=2)
            fh.write("\n")
        # Never swap in a config the binary itself rejects.
        if os.access(XRAY_BIN, os.X_OK):
            result = subprocess.run([XRAY_BIN, "run", "-test", "-config", tmp],
                                    capture_output=True, text=True, timeout=30)
            if result.returncode != 0:
                die(t('xray rejected the rendered config, keeping the old one:\n')
                    + (result.stdout + result.stderr).strip())
        # 0644, as in v1: the official unit runs unprivileged and must be able
        # to read it. The accounts in it are the reason the box should have
        # no other local users.
        _ensure_log_dir()  # -test may have created the log as root
        os.chmod(tmp, 0o644)
        os.replace(tmp, XRAY_CONFIG)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    if restart:
        system_run(["systemctl", "restart", "xray"])
        if not TEST_MODE:
            # Type=simple: restart returns 0 even if xray exits at once.
            time.sleep(1)
            if subprocess.run(["systemctl", "is-active", "--quiet", "xray"]).returncode:
                die(t('xray is not active after restart; see: journalctl -u xray'))



# --------------------------------------------------------------------------
# Hysteria2 config rendering and stats API
#
# A separate daemon from Xray, and the differences are worth spelling out
# because the menu must not pretend otherwise. Hysteria v2 has no hot
# reload, so every account change restarts it and drops live Hysteria
# connections for a second or two (certificates are the exception: they
# are re-read on each handshake). Its stats API counts devices, not IP
# addresses, and traffic that arrived through the UDP 53 multiplexer
# reaches it from loopback, so a per-account limit here can only ever be
# a device limit. sniGuard is disabled on the owner's explicit
# instruction: any SNI is accepted, every client link carries insecure=1
# and no certificate pin, which means clients do not verify the server
# certificate at all.
#
# No quic/bandwidth/congestion tuning is written, on purpose: the
# pinned v2.14.1 defaults (8 MB stream / 20 MB connection receive
# windows, BBR standard) are already far above a phone uplink's
# bandwidth-delay product, download is bounded by the client's own
# windows, and a fixed server bandwidth cannot know a carrier's
# current rate -- too low caps everyone, and Brutal is the client's
# choice to make. Restating the defaults would be churn sold as
# tuning. Hysteria2's gains here are the kernel UDP buffers and fq
# pacing, not its own config.
# --------------------------------------------------------------------------

def render_hysteria(state, restart=True):
    """Write hysteria.yaml from state; restart only a unit that exists.

    Returns True when the unit was restarted. During an early install the
    binary and unit may not be there yet, and in test mode there is no
    systemd to ask, so a missing unit is not an error: the config is
    written and the installer starts the daemon when it exists. A unit
    that exists but does not come back up is an error, said out loud.
    """
    if not state.get("hysteria_stats_secret"):
        state["hysteria_stats_secret"] = secrets.token_urlsafe(32)
    # Persist first: a config carrying a stats secret the state file does
    # not know would leave enforce unable to talk to the API it just made.
    save_state(state)
    users = {a["name"]: a["secret"] for a in state.get("hysteria", [])
             if is_active(a)}
    if not users:
        # Hysteria will not start with an empty userpass map. This user is
        # random, stored nowhere and replaced on the next render, so it
        # keeps the daemon up without being an account anybody can use.
        users = {"no-accounts-" + secrets.token_hex(6):
                 secrets.token_urlsafe(32)}
    # json.dumps for every string: a JSON string is a valid YAML string,
    # so a chosen password full of colons, hashes or quotes cannot break
    # out of its own line.
    lines = [
        "# Generated by vps-autoscript from its state file; edits here are",
        "# overwritten on the next account change.",
        "listen: :443",
        "tls:",
        f"  cert: {json.dumps(f'{TLS_DIR}/fullchain.pem')}",
        f"  key: {json.dumps(f'{TLS_DIR}/privkey.pem')}",
        "  sniGuard: disable",
        "auth:",
        "  type: userpass",
        "  userpass:",
    ]
    lines += [f"    {json.dumps(name)}: {json.dumps(password)}"
              for name, password in users.items()]
    lines += [
        "trafficStats:",
        f"  listen: {json.dumps(HYSTERIA_STATS)}",
        f"  secret: {json.dumps(state['hysteria_stats_secret'])}",
    ]
    # 0600 and the service runs as root: every account password is in here.
    atomic_write(HYSTERIA_CONFIG, "\n".join(lines) + "\n", 0o600)
    if not restart or TEST_MODE or not unit_exists(HYSTERIA_UNIT):
        return False
    system_run(["systemctl", "restart", HYSTERIA_UNIT])
    time.sleep(1)  # a simple unit can exit at once and still return 0
    if subprocess.run(["systemctl", "is-active", "--quiet",
                       HYSTERIA_UNIT]).returncode:
        die(t('{p0} is not active after restart; see: journalctl -u {p1}', p0=HYSTERIA_UNIT, p1=HYSTERIA_UNIT))
    return True


def _hysteria_api(state, path, payload=None, timeout=2):
    """Parsed JSON from Hysteria's loopback stats API, or None.

    Plain HTTP on 127.0.0.1 with the secret raw in Authorization (that is
    the API's own scheme, not a Bearer token). Enforce runs every minute,
    so a restarting or absent daemon degrades to "no data" quickly, never
    to a traceback and never to disabling anybody on a guess.
    """
    secret = state.get("hysteria_stats_secret")
    if TEST_MODE or not secret:
        return None
    headers = {"Authorization": secret}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"http://{HYSTERIA_STATS}{path}", data=data, headers=headers,
        method="POST" if payload is not None else "GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace").strip()
    except (OSError, ValueError):
        return None
    if not body:
        return {}
    try:
        return json.loads(body)
    except ValueError:
        return None


def _hysteria_devices(state, timeout=2):
    """{username: connected device count}, or None if the API is silent."""
    data = _hysteria_api(state, "/online", timeout=timeout)
    if not isinstance(data, dict):
        return None
    devices = {}
    for name, count in data.items():
        try:
            devices[str(name)] = max(int(count), 0)
        except (TypeError, ValueError):
            continue
    return devices


def _hysteria_devices_cached(state):
    """Dashboard version: five seconds of cache, {} when unavailable."""
    if not state.get("hysteria"):
        return {}
    if time.time() - _UI_CACHE.get("hysteria_at", 0) < 5:
        return _UI_CACHE.get("hysteria_devices", {})
    devices = _hysteria_devices(state, timeout=0.4) or {}
    _UI_CACHE["hysteria_devices"] = devices
    _UI_CACHE["hysteria_at"] = time.time()
    return devices


def _hysteria_kick(state, names):
    """Drop these users' Hysteria connections through the API."""
    names = [n for n in names if n]
    if not names:
        return True
    return _hysteria_api(state, "/kick", payload=names) is not None


# --------------------------------------------------------------------------
# Client links
# --------------------------------------------------------------------------

def _vmess_link(domain, acct, port, net, tls, path):
    payload = {"v": "2", "ps": acct["name"], "add": domain, "port": str(port),
               "id": acct["secret"], "aid": "0", "scy": "auto", "net": net,
               "type": "none", "host": domain, "path": path,
               "tls": "tls" if tls else "", "sni": domain if tls else ""}
    if net == "grpc" and tls:
        # h2 only, like the VLESS/Trojan gRPC links: 443 advertises
        # http/1.1 first, so a client offering both would negotiate
        # http/1.1. Older clients ignore the unknown JSON key.
        payload["alpn"] = "h2"
    return "vmess://" + base64.b64encode(
        json.dumps(payload).encode()).decode()


def _uri(scheme, secret, domain, port, query, name):
    return (f"{scheme}://{urllib.parse.quote(secret, safe='')}@{domain}:{port}"
            f"?{urllib.parse.urlencode(query)}"
            f"#{urllib.parse.quote(name, safe='')}")


def _ss_userinfo(secret):
    raw = f"{SS_METHOD}:{secret}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def links_for(state, acct):
    """[(label, link)] for every transport this account can actually use."""
    domain, proto, name = state["domain"], acct["protocol"], acct["name"]
    if proto == "hysteria":
        # User and password are percent-encoded separately, so a colon,
        # @ or slash in a chosen password cannot move the separator or
        # the host. insecure=1 on every link and no pinSHA256, on the
        # owner's instruction; the card says plainly what that costs.
        user = urllib.parse.quote(name, safe="")
        password = urllib.parse.quote(acct["secret"], safe="")
        query = urllib.parse.urlencode({"sni": domain, "insecure": "1"})
        return [
            (label, f"hysteria2://{user}:{password}@{domain}:{ports}/"
                    f"?{query}#{urllib.parse.quote(tag, safe='')}")
            for label, ports, tag in (
                (t('UDP 53 (DNS port, through the multiplexer)'), "53",
                 f"{name}-53"),
                (t('UDP 443 direct'), "443", f"{name}-443"),
                # 53 is deliberately not in the hopping set: it is the
                # multiplexer, not a redirect to 443.
                (t('Port hopping 443,20000-30000'), "443,20000-30000",
                 f"{name}-hopping"))]
    spec = PROTOCOLS[proto]
    links = []
    if proto == "shadowsocks":
        userinfo = _ss_userinfo(acct["secret"])
        for label, port, security in ((t('WS TLS 443'), 443, "tls"),
                                      (t('WS 80'), 80, "none")):
            query = {"type": "ws", "security": security, "host": domain,
                     "path": spec["path"]}
            if security == "tls":
                query["sni"] = domain
            links.append((label, f"ss://{userinfo}@{domain}:{port}?"
                                 f"{urllib.parse.urlencode(query)}"
                                 f"#{urllib.parse.quote(name, safe='')}"))
        links.append((t('direct 8388 TCP/UDP'),
                      f"ss://{userinfo}@{domain}:8388"
                      f"#{urllib.parse.quote(name, safe='')}"))
        return links
    for label, port, tls in ((t('WS TLS 443'), 443, True), (t('WS 80'), 80, False)):
        if proto == "vmess":
            links.append((label, _vmess_link(domain, acct, port, "ws", tls,
                                             spec["path"])))
            continue
        query = {"type": "ws", "security": "tls" if tls else "none",
                 "host": domain, "path": spec["path"]}
        if proto == "vless":
            query = {"encryption": "none", **query}
        if tls:
            query["sni"] = domain
        links.append((label, _uri(proto, acct["secret"], domain, port,
                                  query, name)))
    if spec["grpc_service"]:
        # Port-specific, unlike WS: 443 TLS and 80 plain are recognised
        # by the HTTP/2 preface behind HAProxy, 2053 is nginx TLS. No
        # gRPC on the other HAProxy ports, and 80 has no TLS at all.
        for label, port, tls in ((t('gRPC TLS 443'), 443, True), (t('gRPC 80'), 80, False),
                           (t('gRPC TLS 2053'), 2053, True)):
            if proto == "vmess":
                # VMess share JSON has no serviceName field; clients
                # read the gRPC service name out of "path".
                links.append((label,
                              _vmess_link(domain, acct, port, "grpc", tls,
                                          spec["grpc_service"])))
                continue
            query = {"type": "grpc",
                     "security": "tls" if tls else "none"}
            if tls:
                query["sni"] = domain
            query["serviceName"] = spec["grpc_service"]
            if tls:
                query["alpn"] = "h2"
            if proto == "vless":
                query = {"encryption": "none", **query}
            links.append((label, _uri(proto, acct["secret"], domain,
                                      port, query, name)))
    return links


def download_url(state):
    try:
        with open(DOWNLOAD_TOKEN_PATH, encoding="utf-8") as fh:
            token = fh.read().strip()
    except OSError:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_-]+", token or ""):
        return None
    return f"https://{state['domain']}/clients-{token}/"



def openvpn_payload(domain, port):
    """Exact injector payload for the 443/80 OpenVPN profiles.

    The any-payload proxy discards this block, answers one 101 to an
    app that waits, then bridges the raw OpenVPN stream that follows
    to OpenVPN TCP. 443 additionally needs the app's TLS wrap (SNI
    the domain, or the user's bug host); 80 is plain. The payload
    cannot ride inside the .ovpn itself: OpenVPN's http-proxy mode
    expects a 200 answer, and this proxy answers 101, so the payload
    is shown beside the download and as a comment in the file.
    """
    return (f"CONNECT {domain}:{port} HTTP/1.1[crlf]"
            f"Host: {domain}[crlf][crlf]")

def ssh_ws_payload(domain):
    """Exact injector payload for SSH WebSocket (/ssh-ws) on 443/80.

    HAProxy routes a first path of /ssh-ws to the SSH-WS proxy, which
    answers this keyless upgrade with one 101 and then bridges raw
    SSH (apps that add a real Sec-WebSocket-Key get true WebSocket
    framing instead). Same payload on both ports: 443 additionally
    needs the app's TLS wrap (SNI the domain, or the user's bug
    host); 80 is plain.
    """
    return (f"GET /ssh-ws HTTP/1.1[crlf]Host: {domain}[crlf]"
            "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]")


def ssh_any_payload(domain):
    """Exact any-payload example for SSH on 443/80.

    Every non-reserved first path goes to the any-payload proxy,
    which discards this block, answers one 101 to an app that waits
    (or nothing to one that pipelines its SSH banner), then bridges
    raw SSH. 443 needs the app's TLS wrap; 80 is plain.
    """
    return (f"GET / HTTP/1.1[crlf]Host: {domain}[crlf]"
            "Upgrade: websocket[crlf][crlf]")


def ensure_openvpn_client_files(state):
    """(Re)write the shared .ovpn files and their download index.

    The token directory deliberately has nginx autoindex off, so the
    directory URL shown to customers needs a real index.html; without
    one nginx correctly answers 403 even though the files exist. Account
    creation and the Client files screen call this, so a missing/stale
    index or profile repairs itself instead of waiting for a reinstall.
    """
    ca_path = os.path.join(OPENVPN_SERVER_DIR, "ca.crt")
    ta_path = os.path.join(OPENVPN_SERVER_DIR, "ta.key")
    if not (os.path.isfile(ca_path) and os.path.isfile(ta_path)):
        if TEST_MODE:
            return []
        die(t('OpenVPN PKI is missing (ca.crt/ta.key); rerun the installer to repair OpenVPN before creating this account'))
    with open(ca_path, encoding="utf-8") as fh:
        ca = fh.read().strip()
    with open(ta_path, encoding="utf-8") as fh:
        ta = fh.read().strip()
    if not ca or not ta:
        die(t('OpenVPN PKI is empty (ca.crt/ta.key); rerun the installer'))
    directory = os.path.join(ETC_DIR, "clients")
    os.makedirs(directory, exist_ok=True)
    written = []
    for filename, proto, port in (("client-tcp.ovpn", "tcp", 1194),
                                  ("client-udp.ovpn", "udp", 1194),
                                  ("client-443.ovpn", "tcp", 443),
                                  ("client-80.ovpn", "tcp", 80)):
        # Tunnel gateway for this protocol (see install.sh
        # write_openvpn subnets); the profile carries it as the
        # first/only DNS so it wins over app defaults.
        gateway = "10.8.0.1" if proto == "tcp" else "10.9.0.1"
        # Server-IP bypass route (see install.sh push): panel
        # traffic goes direct via the physical gateway, so it
        # loads even when the app/browser DNS bypasses the
        # tunnel resolver and the domain resolves to the
        # public IP the client core would drop inside the
        # tunnel. Omitted if the public IPv4 is unknown; the
        # server push still covers reconnects.
        # The domain's public A record is the address clients
        # resolve; the interface address can be private behind
        # NAT, so prefer DNS and fall back to the interface.
        try:
            public_ip = socket.gethostbyname(state["domain"])
        except OSError:
            public_ip = server_ipv4()
        bypass = (f"route {public_ip} 255.255.255.255 net_gateway\n"
                  if public_ip else "")
        # Explicit included routes for all IPv4 except the
        # server /32 (mirrors the server push in install.sh):
        # injector apps that ignore net_gateway exclusions
        # still never route the panel IP into the tunnel.
        routes = ""
        if public_ip:
            try:
                excluded = ipaddress.IPv4Network(public_ip + "/32")
                routes = "".join(
                    "route %s %s\n" % (net.network_address, net.netmask)
                    for net in ipaddress.IPv4Network(
                        "0.0.0.0/0").address_exclude(excluded))
            except ValueError:
                routes = ""
        header = ""
        if port in (443, 80):
            mode = ("TLS ON, SNI " + state["domain"]
                    + " (or your bug host)" if port == 443
                    else "TLS OFF / plain")
            header = (f"# OpenVPN {port} for injector apps: {mode}.\n"
                      "# Paste this payload in the app:\n"
                      f"# {openvpn_payload(state['domain'], port)}\n"
                      "# A plain OpenVPN app cannot use this file "
                      "without the payload;\n# use client-tcp.ovpn "
                      "or client-udp.ovpn there.\n")
        content = f"""{header}client
dev tun
proto {proto}
remote {state['domain']} {port}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
auth-user-pass
auth-nocache
cipher AES-256-GCM
# Panel is on the server's own public IP, and some client
# cores drop inner packets to that IP. allow-recursive-routing
# helps where the app honours it. The gateway DNS below is the
# reliable path: it resolves the domain inside the tunnel.
# It is the profile's only DNS entry on purpose -- clients
# accept at most 4 DNS servers total (profile + app defaults
# + pushed), and extra entries overflowed that limit in
# HTTP Custom, rejecting the gateway. pull-filter drops the
# server's identical pushed entry so it is not counted twice;
# older profiles without these lines still get the pushed one.
dhcp-option DNS {gateway}
pull-filter ignore "dhcp-option DNS"
{routes}allow-recursive-routing
{bypass}mssfix 1360
verb 3
<ca>
{ca}
</ca>
<tls-crypt>
{ta}
</tls-crypt>
"""
        path = os.path.join(directory, filename)
        atomic_write(path, content, 0o640)
        written.append(path)
    index = os.path.join(directory, "index.html")
    atomic_write(index, f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OpenVPN client files</title></head>
<body><h1>OpenVPN client files</h1>
<p>Download a profile, import it into your OpenVPN app, then sign in
with the username and password you were given.</p>
<ul>
<li><a href="client-udp.ovpn" download>client-udp.ovpn</a> (UDP 1194, recommended)</li>
<li><a href="client-tcp.ovpn" download>client-tcp.ovpn</a> (TCP 1194)</li>
<li><a href="client-443.ovpn" download>client-443.ovpn</a> (TCP 443, injector payload, TLS on)</li>
<li><a href="client-80.ovpn" download>client-80.ovpn</a> (TCP 80, injector payload, TLS off)</li>
</ul>
<p>443 payload (TLS on, SNI {html.escape(state['domain'])} or your bug host):<br>
<code>{html.escape(openvpn_payload(state['domain'], 443))}</code></p>
<p>80 payload (TLS off / plain):<br>
<code>{html.escape(openvpn_payload(state['domain'], 80))}</code></p>
</body></html>
""", 0o640)
    written.append(index)
    # nginx workers read through the unguessable token path; nobody else.
    try:
        gid = grp.getgrnam("www-data").gr_gid
    except KeyError:
        gid = None
    if gid is not None and os.geteuid() == 0:
        os.chown(directory, 0, gid)
        for path in written:
            os.chown(path, 0, gid)
    os.chmod(directory, 0o750)
    return written


def account_line(kind, acct):
    bits = [t("{p0} {p1}  expires {p2}", p0=f"{kind:<12}", p1=acct["name"], p2=acct["expiry"])]
    bits.append(_quota_compact(acct))
    if acct.get("ip_limit"):
        bits.append(t("limit {p0} {p1}", p0=acct["ip_limit"],
                      p1=t("device(s)") if kind == "hysteria"
                      else t("IP/session(s)")))
    if is_expired(acct):
        bits.append(t("EXPIRED"))
    if acct.get("disabled"):
        bits.append(t('DISABLED ({p0})', p0=acct.get('disabled_reason') or t('no reason')))
    return "  ".join(bits)


def _days_left(acct):
    try:
        return (datetime.date.fromisoformat(acct["expiry"])
                - datetime.date.today()).days
    except (ValueError, KeyError):
        return None


def _status_text(acct):
    if acct.get("disabled"):
        return t('DISABLED ({p0})', p0=acct.get('disabled_reason') or t('locked'))
    return t("EXPIRED") if is_expired(acct) else t("ACTIVE")


def _gb_num(n):
    """GB-first number: 2.35, 0.02, and 0.001 rather than a false 0.00
    for a few MiB of real traffic."""
    value = (n or 0) / GB
    return f"{value:.3f}" if 0 < value < 0.01 else f"{value:.2f}"


def _gb_total(n):
    """A quota the seller typed, without trailing zeros: 50, 0.5, 2.35."""
    return f"{(n or 0) / GB:.3f}".rstrip("0").rstrip(".") or "0"


def _percent_text(percent):
    if 0 < percent < 0.01:
        return "<0.01%"
    return (f"{percent:.2f}%" if 0 < percent < 0.1
            else f"{percent:.1f}%")


def _quota_display(acct):
    """(headline, fraction or None, detail) — the one quota wording both
    panels share. 0 is unlimited and stays unlimited: no invented cap,
    no fake percent, just the GB used so far."""
    used = acct.get("used_bytes", 0) or 0
    total = acct.get("quota_bytes", 0) or 0
    if not total:
        detail = (t('{p0} used · no cap', p0=format_bytes(used)) if used < GB
                  else t('no cap'))
        return t('{p0} GB / ∞ Unlimited', p0=_gb_num(used)), None, detail
    percent = 100 * used / total
    remaining = max(0, total - used)
    detail = (t('{p0} · {p1} GB left', p0=_percent_text(percent), p1=_gb_num(remaining) if remaining else '0')
              + (t(' · OVER') if used > total
                 else t(' · FULL') if used == total else ""))
    return (t('{p0} GB / {p1} GB', p0=_gb_num(used), p1=_gb_total(total)),
            used / total, detail)


def _quota_filled(fraction, width):
    """Bar cells: real traffic always shows a cell, and only a full or
    over quota shows a full bar."""
    if not fraction:
        return 0
    if fraction >= 1:
        return width
    return max(1, min(width - 1, int(round(fraction * width))))


def _quota_bar(fraction, width=12):
    filled = _quota_filled(fraction, width)
    colour = (_bad if fraction >= 0.9 else _warn if fraction >= 0.75
              else _good)
    return colour("█" * filled) + _dim("░" * (width - filled))


def _quota_text(acct):
    headline, fraction, detail = _quota_display(acct)
    if fraction is None:
        return f"{headline}  ({detail})"
    filled = _quota_filled(fraction, 12)
    return (f"{headline}  " + "█" * filled + "░" * (12 - filled)
            + f"  {detail}")


def _quota_compact(acct):
    """One short GB-first piece for lists: 2.35/50 GB (4.7%), 0.02 GB / ∞."""
    used = acct.get("used_bytes", 0) or 0
    total = acct.get("quota_bytes", 0) or 0
    if not total:
        return t('{p0} GB / ∞', p0=_gb_num(used))
    return (f"{_gb_num(used)}/{_gb_total(total)} GB "
            f"({_percent_text(100 * used / total)})")


def _quota_card_lines(acct, width):
    """Styled terminal card lines: GB headline, coloured bar, remaining."""
    headline, fraction, detail = _quota_display(acct)
    if fraction is None:
        return [_head(headline), _dim(f"∞ {detail}")]
    room = width - 4 - 15
    bar = _quota_bar(fraction)
    if room >= 14 + len(detail):
        return [_head(headline), f"{bar}  {_dim(detail)}"]
    percent, _, rest = detail.partition(" · ")
    return [_head(headline), f"{bar}  {_dim(percent)}", _dim(rest)]


def _expiry_text(acct):
    days = _days_left(acct)
    if days is None:
        return str(acct.get("expiry", "—"))
    return (t('{p0}  ({p1} day(s) left)', p0=acct['expiry'], p1=days) if days >= 0
            else t('{p0}  ({p1} day(s) ago)', p0=acct['expiry'], p1=-days))


def _detail_rows(pairs, width):
    rows = []
    for label, value in pairs:
        if value is None:
            rows.append(None)
            continue
        if isinstance(value, (list, tuple)):
            # Preformatted styled lines (the quota bar): wrapping or
            # repainting them would break their colours.
            rows.append(f"{_dim(_pad(label, 14))} {value[0]}")
            rows += [" " * 15 + line for line in value[1:]]
            continue
        room = width - 4 - 15
        pieces = _wrap(str(value), max(10, room),
                               break_long_words=True,
                               break_on_hyphens=False) or [""]
        rows.append(f"{_dim(_pad(label, 14))} {_head(pieces[0])}")
        rows += [" " * 15 + _head(piece) for piece in pieces[1:]]
    return rows


def _print_links(links):
    for label, link in links:
        print(f"\n  {_accent('▸')} {_head(label)}")
        # Deliberately unboxed and unwrapped: a link broken by a frame
        # is a link a customer cannot copy.
        print(link)


def show_xray(state, acct, created=False):
    width = _term_width()
    proto = acct["protocol"]
    spec = PROTOCOLS[proto]
    names = {"vmess": "VMESS", "vless": "VLESS", "trojan": "TROJAN",
             "shadowsocks": "SHADOWSOCKS"}
    pairs = [
        (t('Username'), acct["name"]),
        (t('Domain'), state["domain"]),
        ("UUID" if proto in ("vmess", "vless") else t('Password'),
         acct["secret"]),
    ]
    if proto == "vmess":
        pairs.append(("AlterId", "0"))
    if proto == "shadowsocks":
        pairs += [(t('Method'), SS_METHOD),
                  (t('Direct'), t('8388  TCP + UDP  (plain SIP002 link below)'))]
    pairs += [
        (t('Network'), "WebSocket" + (t(' + gRPC') if spec["grpc_service"]
                                   else "")),
        (t('WS path'), spec["path"]),
    ]
    if spec["grpc_service"]:
        pairs.append(("gRPC", "443 TLS · 80 · 2053 TLS"))
        pairs.append(("↳ service", spec["grpc_service"]))
    pairs += [
        (t('TLS ports'), "443 / 8443 / 2096 / 2087"),
        (t('Plain ports'), "80 / 8080 / 8880"),
        (t('Host / SNI'), state["domain"]),
        (None, None),
        (t('IP limit'), str(acct["ip_limit"]) if acct.get("ip_limit")
         else t("unlimited")),
        (t('Expires'), _expiry_text(acct)),
        (t('Quota'), _quota_card_lines(acct, width)),
        (t('Status'), _status_text(acct)),
    ]
    title = (t('{p0} ACCOUNT', p0=names[proto]) + (" CREATED" if created else ""))
    _print_box(title, _detail_rows(pairs, width), width, style="double")
    _print_links(links_for(state, acct))
    print(_dim(t('\n  WS links also answer on the other TLS/plain ports above — change only the port.')))
    if spec["grpc_service"]:
        print(_dim("  " + t('gRPC links are port-specific (443/80/2053); port 80 has no TLS.')))
    if proto == "shadowsocks":
        print(_dim(t('  WS links need a client that speaks Shadowsocks over WebSocket; 8388 works everywhere.')))


def show_ssh(state, acct, password=None, created=False):
    width = _term_width()
    domain = state["domain"]
    pairs = [
        (t('Username'), acct["name"]),
        (t('Password'), password or t('not stored — shown once at creation')),
        (t('Domain'), domain),
        ("IPv4", server_ipv4() or "—"),
        (None, None),
        ("OpenSSH", "22 / 2222 / 2223"),
        ("Dropbear", "109 / 143"),
        ("SSH-SSL", t('445 / 777  (stunnel)')),
        (t('SSH-WS TLS'), "443 / 8443 / 2096 / 2087"),
        (t('SSH-WS plain'), "80 / 8080 / 8880"),
        (t('WS path'), "/ssh-ws  (real WebSocket framing)"),
        (t('Any payload'), t('YES — any method/path/Host; 101 or no-response, both work')),
        (t('Host / SNI'), t('{p0}  (or any value, payload mode)', p0=domain)),
        ("OpenVPN", t('TCP + UDP 1194  ·  443 TLS  ·  80 plain  ·  WS /ovpn-ws')),
        ("SOCKS5", t('1080 TCP+UDP  (same username/password)')),
        ("SOCKS4", t('1081  (userid: username:password)')),
        (t("HTTP proxy"), t('3128  (same username/password, APN/browser)')),
        (t('UDP gateway'), t('127.0.0.1:7100 / 7200 / 7300  (in tunnel)')),
        (None, None),
        (t('Session limit'), str(acct["ip_limit"]) if acct.get("ip_limit")
         else t("unlimited")),
        (t('Expires'), _expiry_text(acct)),
        (t('Quota'), _quota_card_lines(acct, width)),
        (t('Status'), _status_text(acct)),
    ]
    _print_box(t('SSH / OPENVPN ACCOUNT') + (t(' CREATED') if created else ""),
               _detail_rows(pairs, width), width, style="double")
    print(_dim(t('\n  Injector payloads: anything works on the ports above — any method,')))
    print(_dim(t('  path, Host/SNI or headers, one block or several pipelined. For example:')))
    print(_dim('  ' + t('SSH-WS 443 payload (TLS ON, SNI {domain} or your bug host)', domain=domain)))
    print('  ' + ssh_ws_payload(domain))
    print(_dim('  ' + t('SSH-WS 80 payload (TLS OFF / plain)')))
    print('  ' + ssh_ws_payload(domain))
    print(_dim('  ' + t('SSH any-payload (443 TLS / 80 plain)')))
    print('  ' + ssh_any_payload(domain))
    print(_dim(t('  Wait for the 101, or start SSH straight away (no response) — both work.')))
    print(_dim(t('  Reserved first paths: /vmess /vless /trojan /ss /ssh-ws /ovpn-ws. On 80/443, a first line exactly PRI * HTTP/2.0 goes to gRPC, not SSH.')))
    print(_dim(t('  Same any-payload works for OpenVPN too (443/80); /ovpn-ws is real WebSocket framing.')))
    url = download_url(state)
    if url:
        try:
            ensure_openvpn_client_files(state)
        except ManageError as exc:
            print(_warn(t('\n  OpenVPN client files unavailable: {p0}', p0=exc)))
            return
        print(f"\n  {_accent('▸')} {_head(t('OpenVPN client files'))}")
        print(url)
        print(url + "client-udp.ovpn")
        print(url + "client-tcp.ovpn")
        print(url + "client-443.ovpn")
        print(url + "client-80.ovpn")
        print(t('OpenVPN 443 payload (TLS ON, SNI {domain} or your bug host)', domain=state["domain"]))
        print(openvpn_payload(state["domain"], 443))
        print(t('OpenVPN 80 payload (TLS OFF / plain)'))
        print(openvpn_payload(state["domain"], 80))


def show_hysteria(state, acct, created=False):
    width = _term_width()
    domain = state["domain"]
    pairs = [
        (t('Username'), acct["name"]),
        (t('Password'), acct["secret"]),
        (t('Auth (apps)'), f"{acct['name']}:{acct['secret']}"),
        (t('Domain'), domain),
        ("IPv4", server_ipv4() or "—"),
        (None, None),
        (t('UDP 53'), t('DNS port, through the multiplexer')),
        (t('UDP 443'), "direct"),
        (t('Hopping'), "443,20000-30000"),
        ("SNI", t('{p0}  (default; can be changed to any value)', p0=domain)),
        (t('Allow insecure'), t('ON  (insecure=1)')),
        (None, None),
        (t('Device limit'), str(acct["ip_limit"]) if acct.get("ip_limit")
         else t("unlimited")),
        (t('Expires'), _expiry_text(acct)),
        (t('Quota'), _quota_card_lines(acct, width)),
        (t('Status'), _status_text(acct)),
    ]
    _print_box(t('HYSTERIA2 ACCOUNT') + (t(' CREATED') if created else ""),
               _detail_rows(pairs, width), width, style="double")
    _print_links(links_for(state, acct))
    print(_dim(t('\n  Apps with one Authentication Password field need')))
    print(_dim(t('  username:password in that field, not the password alone.')))
    print(_dim(t('  Any SNI is accepted, so the SNI above can be changed to any value;')))
    print(_dim(t('  keep Allow Insecure ON. Insecure means no certificate verification,')))
    print(_dim(t('  so a man in the middle could impersonate this server.')))
    print(_dim(t('  UDP 53 is Hysteria on the DNS port, not DNS tunnelling. The limit')))
    print(_dim(t('  counts devices, not IPs: traffic proxied in on 53 hides the real')))
    print(_dim(t('  client IP from Hysteria. Account changes restart Hysteria (it has')))
    print(_dim(t('  no hot reload), so live Hysteria connections drop briefly.')))


def show_dnstt(state, acct, password=None, created=False):
    """Screenshot-ready DNSTT card for an ordinary SSH account.

    There is no separate DNSTT account list: dnstt-server lands on
    OpenSSH, so the same SSH username, password, expiry and session
    limit apply here, on payload/WS and on OpenVPN.
    """
    width = _term_width()
    info = state.get("dnstt", {})
    domain = info.get("domain") or t('not set up yet')
    pubkey = _dnstt_pubkey() or t('not set up yet')
    pairs = [
        (t('Username'), acct["name"]),
        (t('Password'), password or t('not stored — shown once at creation')),
        (t('Nameserver'), domain),
        (t('Public key'), pubkey),
        (None, None),
        (t('Transport'), t('DNSTT · DNS TXT · UDP 53')),
        (t('DNS resolver'), t('carrier DNS, or a public resolver')),
        (t('Upstream'), t('OpenSSH 127.0.0.1:2223')),
        (t('Account'), t('SSH — same login works on SSH/OpenVPN')),
        (None, None),
        (t('Session limit'), str(acct["ip_limit"]) if acct.get("ip_limit")
         else t("unlimited")),
        (t('Expires'), _expiry_text(acct)),
        (t('Quota'), _quota_card_lines(acct, width)),
        (t('Status'), _status_text(acct)),
    ]
    _print_box(t('DNSTT ACCOUNT') + (t(' CREATED') if created else ""),
               _detail_rows(pairs, width), width, style="double")
    if info.get("domain"):
        print(f"\n  {_accent('▸')} {_head(t('Nameserver (copy)'))}")
        print(domain)
        print(f"\n  {_accent('▸')} {_head(t('Public key (copy)'))}")
        print(pubkey)
        print(_dim(t('\n  Put the nameserver above in the app, not the tns. record name.')))
    else:
        print(_warn(t('\n  DNSTT is not set up yet — use Setup / reconfigure in the DNSTT menu. The SSH account itself already works.')))
    if info.get("domain") and not info.get("enabled"):
        print(_warn(t('  DNSTT is currently disabled on this server.')))


def show_account(state, kind, name):
    kind = normalize_kind(kind)
    acct = find_account(state, kind, name)
    if kind == "ssh":
        show_ssh(state, acct)
    elif kind == "hysteria":
        show_hysteria(state, acct)
    else:
        show_xray(state, acct)


def _member_rows(state, kind=None):
    rows = []
    if kind in (None, "ssh"):
        rows += [("ssh", a) for a in state["ssh"]]
    rows += [(a["protocol"], a) for a in state["xray"]
             if kind is None or a["protocol"] == kind]
    if kind in (None, "hysteria"):
        rows += [("hysteria", a) for a in state.get("hysteria", [])]
    return rows


def member_list(state, kind=None):
    width = _term_width()
    rows = _member_rows(state, kind)
    title = t('{p0} MEMBERS · {p1}', p0=(kind or 'ALL').upper(), p1=len(rows))
    if not rows:
        _print_box(title, [_dim(t('no accounts yet'))], width)
        return
    wide = width >= 70
    lines = []
    if wide:
        lines.append(_dim(t('{p0}{p1}{p2}{p3}STATUS', p0=f"{t('TYPE'):<13}", p1=f"{t('USERNAME'):<18}", p2=f"{t('EXPIRES'):<12}", p3=f"{t('USED / QUOTA'):<20}")))
        lines.append(None)
    for label, acct in rows:
        status = _status_text(acct)
        painted = (_good(status) if status == t("ACTIVE")
                       else _bad(_clip(status, 13)))
        if wide:
            quota = _clip(_quota_compact(acct), 19)
            lines.append(f"{_accent(_pad(label, 13))}"
                         f"{_head(_pad(_clip(acct['name'], 17), 18))}"
                         f"{acct['expiry']:<12}{quota:<20}{painted}")
        else:
            lines.append(f"{_accent(label)} {_head(acct['name'])}")
            lines.append(_dim(t('  expires {p0} · {p1} · {p2}', p0=acct['expiry'], p1=_quota_compact(acct), p2=status)))
    _print_box(title, lines, width)


def list_accounts(state, brief=False):
    if brief:
        member_list(state)
        return
    if not state["ssh"] and not state["xray"] and not state.get("hysteria"):
        print(t('no accounts yet'))
        return
    for acct in state["ssh"]:
        show_ssh(state, acct)
        print()
    for acct in state["xray"]:
        show_xray(state, acct)
        print()
    for acct in state.get("hysteria", []):
        show_hysteria(state, acct)
        print()


# --------------------------------------------------------------------------
# Account operations
# --------------------------------------------------------------------------

def check_password(password, system_account=False):
    if not password:
        die(t('password must not be empty'))
    if "\n" in password or "\r" in password or (system_account and ":" in password):
        die(t('password must not contain a newline')
            + (t(' or colon') if system_account else ""))
    return password


def add_xray(state, proto, name, days, quota_gb=0, ip_limit=0, password=None):
    proto = normalize_kind(proto)
    if proto == "ssh":
        die(t('use add-ssh for SSH accounts'))
    if proto == "hysteria":
        die(t('use add-hysteria for Hysteria2 accounts'))
    check_name(name)
    if find_account(state, proto, name, required=False):
        die(t('{p0} account {p1} already exists', p0=proto, p1=f"{name!r}"))
    if password and proto in ("vmess", "vless"):
        die(t('{p0} uses a generated UUID, not a password', p0=proto))
    secret = check_password(password) if password else new_secret(proto)
    acct = {"protocol": proto, "name": name, "secret": secret,
            "expiry": expiry_date(days),
            **new_account_fields(quota_gb, ip_limit)}
    state["xray"].append(acct)
    save_state(state)
    render_xray(state)
    show_xray(state, acct, created=True)
    notify(state, t('new {p0} account {p1}, expires {p2}', p0=proto, p1=name, p2=acct['expiry']))
    return acct


def add_hysteria(state, name, days, quota_gb=0, ip_limit=0, password=None):
    """One Hysteria2 userpass account.

    The menu always asks for a chosen password. On the command line an
    omitted --password generates one, exactly as add-ssh does, and it is
    printed on the card either way rather than chosen silently. A trial
    is the labelled automatic case. ip_limit is a device limit here (see
    the Hysteria section above); the field name is shared with the other
    accounts so state, backup and reports stay one shape.
    """
    check_name(name)
    if find_account(state, "hysteria", name, required=False):
        die(t('hysteria account {p0} already exists', p0=f"{name!r}"))
    password = check_password(password or secrets.token_urlsafe(12))
    acct = {"protocol": "hysteria", "name": name, "secret": password,
            "expiry": expiry_date(days),
            **new_account_fields(quota_gb, ip_limit)}
    state.setdefault("hysteria", []).append(acct)
    save_state(state)
    render_hysteria(state)
    show_hysteria(state, acct, created=True)
    notify(state, t('new hysteria account {p0}, expires {p1}', p0=name, p1=acct['expiry']))
    return acct


def add_ssh(state, name, days, password=None, ip_limit=0,
            presentation="ssh", quota_gb=0):
    check_name(name)
    if name == "root":
        die(t('refusing to manage the root account'))
    if find_account(state, "ssh", name, required=False):
        die(t('ssh account {p0} already exists', p0=f"{name!r}"))
    if not TEST_MODE:
        try:
            pwd.getpwnam(name)
            die(t('system user {p0} already exists', p0=f"{name!r}"))
        except KeyError:
            pass
    expiry = expiry_date(days)
    ensure_openvpn_client_files(state)
    password = password or secrets.token_urlsafe(12)
    check_password(password, system_account=True)
    system_run(["useradd", "-M", "-N", "-s", "/bin/false", "-e", expiry,
                "-G", "vps-tunnel", name])
    system_run(["chpasswd"], input=f"{name}:{password}\n", text=True)
    acct = {"name": name, "expiry": expiry,
            **new_account_fields(quota_gb, ip_limit)}
    state["ssh"].append(acct)
    save_state(state)
    if presentation == "dnstt":
        show_dnstt(state, acct, password, created=True)
    else:
        show_ssh(state, acct, password, created=True)
    notify(state, t('new ssh account {p0}, expires {p1}', p0=name, p1=expiry))
    return acct


def trial(state, kind, days=1, quota_gb=0, ip_limit=0,
          presentation="ssh"):
    kind = normalize_kind(kind)
    for _ in range(50):
        name = "trial-" + secrets.token_hex(3)
        if not find_account(state, kind, name, required=False):
            break
    else:
        die(t('could not find a free trial name'))
    if kind == "ssh":
        return add_ssh(state, name, days, ip_limit=ip_limit,
                       presentation=presentation, quota_gb=quota_gb)
    if kind == "hysteria":
        # Trial: automatic name and password, labelled as such by the
        # menu and printed on the card.
        return add_hysteria(state, name, days, quota_gb, ip_limit)
    return add_xray(state, kind, name, days, quota_gb, ip_limit)


def delete(state, kind, name):
    kind = normalize_kind(kind)
    acct = find_account(state, kind, name)  # state-only: never guess a user
    if kind == "ssh":
        kill_ssh_account_sessions(state, name)
        system_run(["userdel", name], check=False)
        state["ssh"].remove(acct)
        save_state(state)
    elif kind == "hysteria":
        state["hysteria"].remove(acct)
        save_state(state)
        render_hysteria(state)
    else:
        state["xray"].remove(acct)
        save_state(state)
        render_xray(state)
    print(t('deleted {p0} {p1}', p0=kind, p1=name))


def _over_quota(acct):
    return bool(acct.get("quota_bytes")
                and int(acct.get("used_bytes") or 0) >= acct["quota_bytes"])


def _disabled_kind(acct):
    """quota / expired / ip / manual / legacy, from the stored reason.

    Every disable path writes disabled_reason; an empty or unknown one
    is a legacy account from before reasons were kept."""
    reason = (acct.get("disabled_reason") or "").strip().lower()
    if reason.startswith("locked by operator"):
        return "manual"
    if reason.startswith("ip limit"):
        return "ip"
    if "quota used" in reason:
        return "quota"
    if reason.startswith("expired"):
        return "expired"
    return "legacy"


def _auto_reenable(kind, acct, was_over_quota=False, was_expired=False,
                   ip_limit_raised=False):
    """Clear a disable whose cause the operator has just fixed.

    Raising the quota above usage (or to unlimited), resetting usage or
    renewing past the expiry must bring the account back by itself --
    nobody should have to SSH in to unlock what they already fixed.
    A manual lock is never undone here, an IP-limit disable only when
    that limit was actually raised, and nothing comes back while it is
    still expired or still over quota. Legacy disables with no reason
    are healed when they were over quota or expired and now are not.
    Returns a line to show the operator, or None. State only: the
    caller saves and re-renders / unlocks the system user."""
    if not acct.get("disabled"):
        return None
    why = _disabled_kind(acct)
    reason = acct.get("disabled_reason") or t('no reason recorded')
    if why == "manual" or (why == "ip" and not ip_limit_raised):
        return t('still disabled ({p0}); unlock it explicitly', p0=reason)
    if is_expired(acct):
        return t('still disabled ({p0}); it is also expired', p0=reason)
    if _over_quota(acct):
        return t('still disabled ({p0}); it is still over quota', p0=reason)
    if why == "legacy" and not (was_over_quota or was_expired):
        return t('still disabled ({p0}); unlock it explicitly', p0=reason)
    acct["disabled"] = False
    acct["disabled_reason"] = ""
    return t('re-enabled {p0} {p1} (was disabled: {p2})', p0=kind, p1=acct['name'], p2=reason)


def _ssh_set_locked(name, locked):
    """Lock/unlock the system password, exactly, however it got there.

    usermod -L prefixes "!" to the shadow hash and -U removes ONE
    "!". Locking an already locked account (quota disable, then an
    operator lock, say) stacks "!!", and a single -U on renew/unlock
    then left the password still locked while state said enabled --
    the user saw "incorrect username or password" on an account the
    panel showed as fine. So read the field, normalise it to exactly
    one "!" when locked and none when not, and write it back through
    chpasswd's stdin (never argv, where the hash would show in ps).
    Falls back to usermod when shadow cannot be read or has no hash
    to normalise (a "*" no-password field is left exactly as found).
    """
    try:
        with open(SHADOW_PATH, encoding="utf-8") as fh:
            field = None
            for line in fh:
                parts = line.rstrip("\n").split(":")
                if len(parts) > 1 and parts[0] == name:
                    field = parts[1]
                    break
    except OSError:
        field = None
    if field and field not in ("*", "!", "!!", "x"):
        bare = field.lstrip("!")
        if bare and bare != "*":
            wanted = ("!" + bare) if locked else bare
            if wanted != field:
                system_run(["chpasswd", "-e"],
                           input=f"{name}:{wanted}\n", text=True,
                           check=False)
            return
    system_run(["usermod", "-L" if locked else "-U", name], check=False)


def _apply_account_change(state, kind, acct):
    """Push one account's enabled state to its daemon."""
    if kind == "ssh":
        _ssh_set_locked(acct["name"], bool(acct.get("disabled")))
    elif kind == "hysteria":
        render_hysteria(state)
    else:
        render_xray(state)


def renew(state, kind, name, days, reset_usage=False):
    kind = normalize_kind(kind)
    acct = find_account(state, kind, name)
    # Renewing early keeps the days already paid for; renewing late starts
    # from today rather than from a date in the past.
    was_over, was_exp = _over_quota(acct), is_expired(acct)
    start = max(datetime.date.today(),
                datetime.date.fromisoformat(acct["expiry"]))
    acct["expiry"] = expiry_date(days, start=start)
    # Renewing an account that already expired or already used its
    # whole quota starts a new period, so its usage resets with it
    # whether or not the caller remembered to ask. Without this the
    # account stayed disabled for quota after a days-only renew --
    # Telegram, OpenVPN and DNSTT renew never even ask about usage --
    # and the user just saw "incorrect username or password" until
    # the account was deleted and recreated. An early renew of a live
    # account keeps its usage unless reset was asked for.
    auto_reset = (was_exp or was_over) and not reset_usage
    if reset_usage or auto_reset:
        acct["used_bytes"] = 0
        # last_counter is deliberately kept: it is the Xray counter value
        # already accounted for, so the next delta starts from there.
        # Hysteria counters are read with clear=1 and have no such value.
    note = _auto_reenable(kind, acct, was_over, was_exp)
    if auto_reset:
        reset_note = ("usage reset (renewed after "
                      + ("expiry" if was_exp else "quota was used up")
                      + ")")
        note = reset_note + ("; " + note if note else "")
    if kind == "ssh":
        system_run(["usermod", "-e", acct["expiry"], name], check=False)
        _apply_account_change(state, kind, acct)
        save_state(state)
        show_ssh(state, acct)
    elif kind == "hysteria":
        save_state(state)
        render_hysteria(state)
        show_hysteria(state, acct)
    else:
        save_state(state)
        render_xray(state)
        show_xray(state, acct)
    if note:
        print(note)
    return acct


def set_limits(state, kind, name, quota_gb=None, ip_limit=None):
    kind = normalize_kind(kind)
    if quota_gb is None and ip_limit is None:
        die(t('give --quota-gb and/or --ip-limit (0 means unlimited)'))
    acct = find_account(state, kind, name)
    was_over, was_exp = _over_quota(acct), is_expired(acct)
    old_limit = int(acct.get("ip_limit") or 0)
    if quota_gb is not None:
        acct["quota_bytes"] = gb_to_bytes(quota_gb)
    ip_raised = False
    if ip_limit is not None:
        acct["ip_limit"] = check_limit(ip_limit)
        ip_raised = bool(old_limit and (not acct["ip_limit"]
                                        or acct["ip_limit"] > old_limit))
    was_disabled = bool(acct.get("disabled"))
    note = _auto_reenable(kind, acct, was_over, was_exp, ip_raised)
    save_state(state)
    if was_disabled and not acct.get("disabled"):
        # Back on now, not at the next timer tick: unlock the system
        # user / re-render the daemon that dropped the account.
        _apply_account_change(state, kind, acct)
    print(account_line(kind, acct))
    if note:
        print(note)
    if kind == "hysteria" and ip_limit is not None:
        print(t('the Hysteria limit counts connected devices, not IPs'))
    if not was_disabled or acct.get("disabled"):
        print(t('limits apply at the next enforce run (within a minute)'))
    return acct


def unlock(state, kind, name, reset_usage=False):
    kind = normalize_kind(kind)
    acct = find_account(state, kind, name)
    acct["disabled"] = False
    acct["disabled_reason"] = ""
    if reset_usage:
        acct["used_bytes"] = 0
    save_state(state)
    if kind == "ssh":
        _ssh_set_locked(name, False)
    elif kind == "hysteria":
        render_hysteria(state)
    else:
        render_xray(state)
    print(account_line(kind, acct))
    if _over_quota(acct):
        print(t('warning: still over quota, so enforce will disable it again; use unlock --reset-usage or raise the quota'))
    if is_expired(acct):
        print(t('warning: expired {p0}, so it cannot log in until renewed', p0=acct['expiry']))
    return acct


def prune(state):
    xray_changed = hysteria_changed = changed = False
    removed = []
    for acct in list(state["xray"]):
        if is_expired(acct):
            print(t('expired, removing {p0} {p1}', p0=acct['protocol'], p1=acct['name']))
            state["xray"].remove(acct)
            removed.append(f"{acct['protocol']} {acct['name']}")
            xray_changed = changed = True
    for acct in list(state.get("hysteria", [])):
        if is_expired(acct):
            print(t('expired, removing hysteria {p0}', p0=acct['name']))
            state["hysteria"].remove(acct)
            removed.append(f"hysteria {acct['name']}")
            hysteria_changed = changed = True
    for acct in list(state["ssh"]):
        if is_expired(acct):
            print(t('expired, removing ssh {p0}', p0=acct['name']))
            system_run(["userdel", acct["name"]], check=False)
            state["ssh"].remove(acct)
            removed.append(f"ssh {acct['name']}")
            changed = True
    if changed:
        save_state(state)
        # Only the daemon whose accounts changed is restarted.
        if xray_changed:
            render_xray(state)
        if hysteria_changed:
            render_hysteria(state)
        notify(state, t('expired and removed: ') + ", ".join(removed))
    else:
        print(t('nothing expired'))
    return changed


# --------------------------------------------------------------------------
# Usage accounting, IP limits and who is online
# --------------------------------------------------------------------------

def _xray_api(*args):
    """stdout of an `xray api ...` call, or '' if the API is not answering.

    Enforce runs every minute; a restarting Xray, a missing counter or an
    older binary without a subcommand must degrade to "no data", never to
    a traceback or, worse, to disabling everybody.
    """
    if not os.access(XRAY_BIN, os.X_OK):
        return ""
    try:
        result = subprocess.run([XRAY_BIN, "api", *args], capture_output=True,
                                text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if result.returncode == 0 else ""


def parse_stats_output(text):
    """{email label: uplink+downlink bytes} from `xray api statsquery`.

    Normal output is JSON, {"stat": [{"name": "user>>>vless-alice>>>"
    "traffic>>>uplink", "value": 123}, ...]}, with the value sometimes a
    string and sometimes absent for a zero counter. Anything unparsable
    (an error message, a truncated read) yields {} rather than a guess.
    """
    totals = {}
    try:
        payload = json.loads(text)
    except (ValueError, TypeError):
        return totals
    entries = payload.get("stat") or payload.get("stats") or []
    if isinstance(entries, dict):
        entries = [{"name": k, "value": v} for k, v in entries.items()]
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        parts = str(entry.get("name", "")).split(">>>")
        if len(parts) != 4 or parts[0] != "user" or parts[2] != "traffic":
            continue
        if parts[3] not in ("uplink", "downlink"):
            continue
        try:
            value = int(entry.get("value") or 0)
        except (ValueError, TypeError):
            continue
        totals[parts[1]] = totals.get(parts[1], 0) + max(value, 0)
    return totals


def query_user_counters():
    return parse_stats_output(_xray_api(
        "statsquery", f"--server={XRAY_API}", "-pattern", "user>>>"))


def apply_counter(acct, counter):
    """Fold one cumulative Xray counter reading into used_bytes.

    Xray counters live in memory and reset to zero on every restart, which
    happens on every account change, so used_bytes is built from deltas:
    a reading at or above the last one adds the difference, a reading
    below it means the counter restarted and the whole reading is new
    traffic. The one case no delta scheme can see is a restart followed by
    more traffic than the old counter had reached, all inside a single
    enforce interval; running enforce every minute keeps that window
    small, and a user who is absent from the stats (restarted, no traffic
    yet) keeps their last_counter so their next reading is judged against
    the right number.
    """
    counter = max(int(counter), 0)
    last = int(acct.get("last_counter") or 0)
    delta = counter - last if counter >= last else counter
    acct["used_bytes"] = int(acct.get("used_bytes") or 0) + delta
    acct["last_counter"] = counter
    return delta


def extract_ips(text):
    """Every real client IP in a blob of API output, whatever its shape.

    `statsonlineiplist` output has changed across Xray releases (a JSON
    map of IP to last-seen time, a list, plain lines), so instead of
    trusting one schema, tokenise and keep what ipaddress accepts.
    Loopback and unspecified addresses are the proxies, not clients.
    """
    ips = set()
    for token in re.split(r"[^0-9A-Fa-f:.]+", text or ""):
        token = token.strip(".:")
        if not token or ("." not in token and ":" not in token):
            continue
        # 1.2.3.4:5678 and [2001:db8::1]:443 both arrive with a port.
        candidates = [token]
        if token.count(":") == 1:
            candidates.append(token.rsplit(":", 1)[0])
        if token.count(":") > 2 and "." not in token:
            candidates.append(token.rsplit(":", 1)[0])
        for candidate in candidates:
            try:
                addr = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if not (addr.is_loopback or addr.is_unspecified):
                ips.add(str(addr))
            break
    return ips


ACCESS_TIME_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")
ACCESS_EMAIL_RE = re.compile(r"email:\s*(\S+)")


def parse_access_log(text, now=None, window_minutes=10):
    """{email label: {source IPs}} seen in the last window of the log.

    Xray access lines look like:
      2026/12/11 06:00:00.123456 from 203.0.113.7:51234 accepted
      tcp:example.com:443 [vless-ws -> direct] email: vless-alice
    Only the address after "from" is the client; the destination later in
    the line is often an IP too and must not be counted against a limit.
    Lines with no parsable timestamp are kept (a log format change should
    not silently switch IP limits off), lines outside the window are not.
    """
    now = now or datetime.datetime.now()
    cutoff = now - datetime.timedelta(minutes=window_minutes)
    seen = {}
    for line in (text or "").splitlines():
        email = ACCESS_EMAIL_RE.search(line)
        source = re.search(r"\bfrom\s+(?:tcp:|udp:)?(\S+)", line)
        if not email or not source:
            continue
        stamp = ACCESS_TIME_RE.match(line)
        if stamp:
            try:
                when = datetime.datetime.strptime(stamp.group(1),
                                                  "%Y/%m/%d %H:%M:%S")
            except ValueError:
                when = None
            if when is not None and when < cutoff:
                continue
        ips = extract_ips(source.group(1).strip("[]"))
        if ips:
            seen.setdefault(email.group(1), set()).update(ips)
    return seen


def read_access_log_tail(max_bytes=2 * 1024 * 1024):
    try:
        with open(ACCESS_LOG, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - max_bytes))
            return fh.read().decode("utf-8", "replace")
    except OSError:
        return ""


def online_ips(acct, log_seen=None):
    """Distinct client IPs for one account: API first, access log second."""
    label = email_label(acct)
    ips = extract_ips(_xray_api("statsonlineiplist", f"--server={XRAY_API}",
                                "-email", label))
    if ips:
        return ips
    if log_seen is None:
        log_seen = parse_access_log(read_access_log_tail())
    return set(log_seen.get(label, ()))


def ip_limit_clusters(ips):
    """{network: {addresses}} -- how an Xray IP limit is really counted.

    A phone on carrier CGNAT is not one address. Proven live on Three UK
    (SMARTY): one phone, one DarkTunnel session, held connections from
    seven adjacent addresses in a single /24 at the same time, because
    the carrier NAT pool hands out a different public address per flow.
    Counting raw addresses disabled a limit-2 account within seconds.
    So a limit counts networks: IPv4 /24, IPv6 /64 (one subscriber
    prefix). Networks alone are still not enough for enforcement: the
    same phone was later seen hopping SMARTY pools across four /24s in
    three minutes, purely sequentially in the access log, while idle
    TCP from every old pool stayed open in the stats API. Enforcement
    therefore uses timestamped access events and simultaneity below,
    never the open-connection list.
    Honest price: two people sharing an account from behind the same
    carrier /24 look like one, and Xray offers no device identity that
    could tell them apart. Different networks still count separately.
    """
    clusters = {}
    for ip in ips or ():
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        bits = 24 if addr.version == 4 else 64
        network = str(ipaddress.ip_network(f"{addr}/{bits}", strict=False))
        clusters.setdefault(network, set()).add(str(addr))
    return clusters


def _ip_limit_reason(ips, limit):
    clusters = ip_limit_clusters(ips)
    detail = "; ".join(f"{net}: {', '.join(sorted(addrs))}"
                       for net, addrs in sorted(clusters.items()))
    return (f"IP limit: {len(clusters)} simultaneously active networks ({detail}) over a limit of {limit}")




# Xray IP-limit enforcement from activity, not open sockets. Proven live
# 12 Dec 2026: one SMARTY phone produced clean sequential access-log runs
# in four /24 pools inside three minutes (gaps 6-46s, zero interleaving),
# while ss / the stats API still held idle TCP from all of them plus the
# network it had left. A naive 30/60-second window also stacks those hops.
# So a network only counts against another when their new-connection
# events are interleaved over a sustained overlap.
XRAY_IP_LOOKBACK_SECONDS = 180
XRAY_IP_OVERLAP_SECONDS = 25
XRAY_IP_MIN_EVENTS = 4
XRAY_IP_MIN_RUNS = 4


def parse_access_events(text, now=None,
                        window_seconds=XRAY_IP_LOOKBACK_SECONDS):
    """{email label: [(datetime, source IP)]} for recent log lines.

    Only timestamped lines can prove simultaneity, so unparsable lines are
    ignored here (unlike the display-only parse_access_log). Timestamp
    strings sort chronologically, so old tail lines are rejected by string
    comparison before any regex/strptime work: the watcher does this every
    five seconds on a bounded 2 MiB tail.
    """
    now = now or datetime.datetime.now()
    cutoff = (now - datetime.timedelta(seconds=window_seconds)).strftime(
        "%Y/%m/%d %H:%M:%S")
    events = {}
    for line in (text or "").splitlines():
        stamp = ACCESS_TIME_RE.match(line)
        if not stamp or stamp.group(1) < cutoff:
            continue
        email = ACCESS_EMAIL_RE.search(line)
        source = re.search(r"\bfrom\s+(?:tcp:|udp:)?(\S+)", line)
        if not email or not source:
            continue
        try:
            when = datetime.datetime.strptime(stamp.group(1),
                                              "%Y/%m/%d %H:%M:%S")
        except ValueError:
            continue
        for ip in extract_ips(source.group(1).strip("[]")):
            events.setdefault(email.group(1), []).append((when, ip))
    for rows in events.values():
        rows.sort()
    return events


def _networks_coactive(first, second):
    """Two networks' events prove use at the same time, not a pool hop."""
    start = max(first[0][0], second[0][0])
    end = min(first[-1][0], second[-1][0])
    if (end - start).total_seconds() < XRAY_IP_OVERLAP_SECONDS:
        return False
    inside = []
    for tag, rows in (("a", first), ("b", second)):
        mine = [(when, tag) for when, _ip in rows if start <= when <= end]
        if len(mine) < XRAY_IP_MIN_EVENTS:
            return False
        inside += mine
    inside.sort()
    runs = 1 + sum(1 for a, b in zip(inside, inside[1:]) if a[1] != b[1])
    return runs >= XRAY_IP_MIN_RUNS


def xray_ip_violation_ips(events, limit):
    """IPs of >limit mutually co-active networks, or an empty set.

    A clique, not a chain: every counted network must be interleaved with
    every other, so sequential hops A->B->C and a brief hop overlap cannot
    add up. The price is honest: a sharer who only opens one long stream,
    or stays idle, makes too few new-connection events to prove, and two
    users behind one /24 still look like one network.
    """
    by_network = {}
    for when, ip in events or ():
        for network in ip_limit_clusters({ip}):
            by_network.setdefault(network, []).append((when, ip))
    networks = sorted(by_network)
    if not limit or len(networks) <= limit:
        return set()
    coactive = {n: set() for n in networks}
    for i, first in enumerate(networks):
        for second in networks[i + 1:]:
            if _networks_coactive(by_network[first], by_network[second]):
                coactive[first].add(second)
                coactive[second].add(first)

    def clique(chosen, candidates):
        if len(chosen) > limit:
            return chosen
        for network in list(candidates):
            found = clique(chosen + [network],
                           [n for n in candidates
                            if n > network and n in coactive[network]])
            if found:
                return found
            candidates.remove(network)
        return None

    found = clique([], networks)
    if not found:
        return set()
    return {ip for network in found for _when, ip in by_network[network]}


_DROPBEAR_LOG_CACHE = {}
_DROPBEAR_PID_CACHE = {}


def _parse_dropbear_users(text, users=None):
    """Fold Dropbear auth/exit lines into {pid: username}.

    Two shapes: syslog (``dropbear[123]: Password auth succeeded...``)
    and the journal when Dropbear runs with -E, as every systemd unit
    here does (``[123] Dec 18 ... Password auth succeeded...``).
    """
    users = {} if users is None else users
    for line in (text or "").splitlines():
        m = re.search(
            r"(?:dropbear\[(\d+)\]|^\[(\d+)\]).*"
            r"auth succeeded for '([^']+)'", line)
        if m:
            users[int(m.group(1) or m.group(2))] = m.group(3)
            continue
        m = re.search(r"(?:dropbear\[(\d+)\]|^\[(\d+)\]).*\bExit\b",
                      line)
        if m:
            users.pop(int(m.group(1) or m.group(2)), None)
    return users


def _dropbear_auth_log_users(log_path):
    """{pid: username} from a bounded auth-log tail, stat-cached."""
    try:
        st = os.stat(log_path)
        key = (log_path, st.st_ino, st.st_size, st.st_mtime_ns)
    except OSError:
        key = None
    if key is not None and _DROPBEAR_LOG_CACHE.get("key") == key:
        return dict(_DROPBEAR_LOG_CACHE["users"])
    try:
        with open(log_path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - 2000000))
            text = fh.read().decode("utf-8", "replace")
    except OSError:
        return {}
    users = _parse_dropbear_users(text)
    if key is not None:
        _DROPBEAR_LOG_CACHE.clear()
        _DROPBEAR_LOG_CACHE.update(key=key, users=dict(users))
    return users


def _dropbear_session_users(log_path=None, live=None):
    """{pid: username} for Dropbear session children.

    Dropbear forwarding children stay root, so process ownership cannot
    identify the account. Its log can: a successful auth line names the
    user for that child pid, and an exit line clears it. The systemd
    units run Dropbear with -E, so those lines land in the journal,
    not auth.log (which only has them where rsyslog forwards the
    journal, and may stop at any time). Ask the journal about the
    exact live child pids first -- fast, and no tail window can miss a
    long-lived session -- then fall back to the auth log for anything
    the journal does not know. ``live`` maps pid -> process start
    ticks; identified pids are cached against that pair so the
    1-second watcher does not re-query the journal every tick, and a
    reused pid can never inherit the previous owner's name.
    """
    explicit = log_path is not None
    log_path = AUTH_LOG if log_path is None else log_path
    live = dict(live or {})
    users = {}
    unknown = {}
    for pid, start in live.items():
        cached = _DROPBEAR_PID_CACHE.get((pid, start))
        if cached:
            users[pid] = cached
        else:
            unknown[pid] = start
    # Prune identifications for processes that are gone.
    for key in list(_DROPBEAR_PID_CACHE):
        if live.get(key[0]) != key[1]:
            del _DROPBEAR_PID_CACHE[key]
    if unknown and not TEST_MODE and not explicit:
        try:
            text = subprocess.run(
                ["journalctl", "--no-pager", "-o", "cat"]
                + [f"_PID={pid}" for pid in sorted(unknown)],
                capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            text = ""
        found = _parse_dropbear_users(text)
        for pid in list(unknown):
            if pid in found:
                users[pid] = found[pid]
                _DROPBEAR_PID_CACHE[(pid, unknown.pop(pid))] = found[pid]
    if unknown or not live:
        from_log = _dropbear_auth_log_users(log_path)
        for pid, name in from_log.items():
            if not live or pid in unknown:
                users.setdefault(pid, name)
        if not live and not TEST_MODE and not explicit:
            # No live set to ask about: recent journal lines too, so a
            # bare call still sees -E Dropbear sessions.
            try:
                text = subprocess.run(
                    ["journalctl", "-u", "dropbear", "-n", "5000",
                     "--no-pager", "-o", "cat"],
                    capture_output=True, text=True, timeout=5).stdout
            except (OSError, subprocess.SubprocessError):
                text = ""
            _parse_dropbear_users(text, users)
    return users


def ssh_sessions(proc_root="/proc"):
    """{username: [(pid, start_ticks, comm)]} for tunnel session processes.

    OpenSSH children drop to the tunnel user after auth, so ownership
    identifies them: comm "sshd" up to 9.6 (Ubuntu 22.04/24.04) and
    "sshd-session" from 9.8 (26.04 ships 10.2, whose sshd-auth exits
    once auth completes, so it is never a session; 12 chars, so the
    kernel's 15-char comm limit does not truncate it). Dropbear
    forwarding children stay root, so they are
    matched to accounts through Dropbear's journal/auth log; the listener
    never authenticates, so it is never counted.
    """
    sessions = {}
    pending_dropbear = []
    try:
        pids = [p for p in os.listdir(proc_root) if p.isdigit()]
    except OSError:
        return sessions
    for pid in pids:
        try:
            with open(f"{proc_root}/{pid}/comm", encoding="utf-8") as fh:
                comm = fh.read().strip()
            if comm not in ("sshd", "sshd-session", "dropbear"):
                continue
            uid = None
            with open(f"{proc_root}/{pid}/status", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("Uid:"):
                        uid = int(line.split()[1])
                        break
            with open(f"{proc_root}/{pid}/stat", encoding="utf-8") as fh:
                # Field 22 is the start time; comm in field 2 may contain
                # spaces, so count from the closing parenthesis.
                stat = fh.read()
                fields = stat[stat.rindex(")") + 2:].split()
                start = int(fields[19])
                ppid = int(fields[1])
        except (OSError, ValueError, IndexError):
            continue
        if uid is not None and uid >= 1000:
            try:
                name = pwd.getpwuid(uid).pw_name
            except KeyError:
                continue
        elif comm == "dropbear" and ppid != 1:
            # ppid 1 is the listener: it never authenticates, and
            # asking the journal about it every watcher tick is waste.
            pending_dropbear.append((int(pid), start))
            continue
        else:
            continue  # root monitors and system users are never sessions
        sessions.setdefault(name, []).append((int(pid), start, comm))
    if pending_dropbear:
        # The listener never authenticates, so it never resolves to a
        # user and is never counted; authenticated children do.
        dropbear_users = _dropbear_session_users(
            live=dict(pending_dropbear))
        for pid, start in pending_dropbear:
            name = dropbear_users.get(pid)
            if name:
                sessions.setdefault(name, []).append(
                    (pid, start, "dropbear"))
    return sessions


def _openssh_sessions(sessions=None):
    """Only the OpenSSH sessions out of ssh_sessions().

    DNSTT lands on OpenSSH 127.0.0.1:2223, so a Dropbear session can
    never be a DNSTT one and must not appear in a DNSTT screen. This
    is display filtering only: quota, session limits and kick still
    judge every SSH session the shared login holds. Public OpenSSH
    on 22/2222 is the same daemon and stays in -- the screens say so
    rather than pretending the route is separated.
    """
    sessions = ssh_sessions() if sessions is None else sessions
    return {name: mine for name, mine in (
        (name, tuple(s for s in mine if s[2] in OPENSSH_COMMS))
        for name, mine in sessions.items()) if mine}


def _terminate(pid):
    if TEST_MODE or pid <= 1:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass


# --- SSH traffic quota ---------------------------------------------------
# Dropbear forwarding children stay root, so uid firewall accounting
# cannot name the account. The kernel can: each authenticated session
# process owns exactly one client-facing TCP socket (Dropbear 109/143,
# OpenSSH 22/2222/2223), and tcp_info reports bytes sent/received on it.
# Payload, WS and SSH-SSL land on Dropbear 143 and DNSTT on OpenSSH
# 2223, so they are
# counted too (SSH bytes, not DNS/TLS overhead). Forwarded destination
# sockets are deliberately ignored, or every byte would count twice.
# OpenVPN and SOCKS5 share the same login and the same quota: OpenVPN
# status-version 2 reports per-client bytes received/sent, and each
# SOCKS5 client-facing TCP socket on 1080 reports tcp_info bytes,
# attributed to the account by the source ip:port in the Dante/python
# connect log. Only client-facing sockets count, never the forwarded
# destination socket, so no byte is counted twice. SOCKS5 UDP relay
# has no tcp_info counter and is the one uncounted route.
# The 1-second watcher samples counters, keeps per-socket baselines in a
# small locked file, and adds only deltas to state, so a watcher restart
# does not recount a live session and a reboot starts clean (the sockets
# are gone). Bytes moved in the final fraction of a second before a
# socket closes, and its first second, can be missed; that is the
# honest price of polling, and it can never double-count.
SSH_INBOUND_PORTS = {"dropbear": {109, 143}, "sshd": {22, 2222, 2223},
                     "sshd-session": {22, 2222, 2223}}


def parse_ssh_socket_counters(text, sessions):
    """{socket identity: (username, total bytes)} from `ss -teinp`."""
    by_pid = {}
    for user, mine in (sessions or {}).items():
        for pid, start, comm in mine:
            by_pid[int(pid)] = (user, start, comm)
    counters, current = {}, None
    for line in (text or "").splitlines():
        if "users:((" in line:
            parts = line.split()
            current = None
            # `ss ... state established` drops the State column.
            if len(parts) < 4:
                continue
            local, peer = ((parts[3], parts[4]) if parts[0].isalpha()
                           and len(parts) > 4 else (parts[2], parts[3]))
            try:
                port = int(local.rsplit(":", 1)[1])
            except (ValueError, IndexError):
                continue
            for pid in (int(x) for x in re.findall(r"pid=(\d+)", line)):
                user, start, comm = by_pid.get(pid, (None, None, None))
                if user and port in SSH_INBOUND_PORTS.get(comm, ()):
                    ino = re.search(r"\bino:(\d+)", line)
                    identity = (f"{comm}:{pid}:{start}:"
                                + (ino.group(1) if ino
                                   else f"{local}-{peer}"))
                    current = (identity, user, line)
                    break
            if current and "bytes_sent:" not in line:
                continue
        if current:
            sent = re.search(r"\bbytes_sent:(\d+)", line)
            received = re.search(r"\bbytes_received:(\d+)", line)
            if sent and received:
                counters[current[0]] = (
                    current[1], int(sent.group(1)) + int(received.group(1)))
                current = None
    return counters


def ssh_socket_counters(sessions=None, text=None):
    sessions = ssh_sessions() if sessions is None else sessions
    if not sessions:
        return {}
    if text is None:
        if TEST_MODE:
            return {}
        try:
            text = subprocess.run(
                ["ss", "-teinp", "state", "established"],
                capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return {}
    return parse_ssh_socket_counters(text, sessions)


def openvpn_counters(clients=None):
    """{identity: (username, total bytes)} from OpenVPN status files."""
    clients = openvpn_clients_detailed() if clients is None else clients
    out = {}
    for c in clients:
        identity = (f"ovpn:{c.get('proto')}:{c.get('client_id')}:"
                    f"{c.get('connected')}")
        out[identity] = (c.get("user"),
                         int(c.get("bytes_received") or 0)
                         + int(c.get("bytes_sent") or 0))
    return {k: v for k, v in out.items() if v[0]}


def parse_socks_log_sessions(text):
    """{(source ip, source port): username} from SOCKS connect lines.

    Covers this script's python proxy (``username=zk 1.2.3.4:5678 ->``)
    and Dante (``zk@1.2.3.4.5678``). Later lines win: a reused source
    port belongs to its newest login.
    """
    sessions = {}
    for line in (text or "").splitlines():
        low = line.lower()
        if "block" in low or not ("connect" in low or "pass" in low
                                  or "udpassociate" in low):
            continue
        m = re.search(r"username=([\w.-]+)\s+"
                      r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\b", line)
        if m:
            sessions[(m.group(2), int(m.group(3)))] = m.group(1)
            continue
        m = re.search(r"([\w.-]+)@(\d{1,3}(?:\.\d{1,3}){3})\.(\d+)\b",
                      line)
        if m:
            sessions[(m.group(2), int(m.group(3)))] = m.group(1)
    return sessions


def _dante_log_tail(limit=512 * 1024):
    try:
        with open(DANTE_LOG, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - limit))
            return fh.read().decode("utf-8", "replace")
    except OSError:
        return ""


def socks_socket_counters(text=None, log_text=None):
    """{identity: (username, total bytes)} for live SOCKS5 TCP sockets.

    Client-facing established sockets on local port 1080 only; the
    account comes from the connect log's source ip:port. A socket the
    log cannot name is left uncounted rather than guessed.
    """
    if text is None:
        if TEST_MODE:
            return {}
        try:
            text = subprocess.run(
                ["ss", "-teinp", "state", "established"],
                capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return {}
    raw, current = {}, None
    for line in (text or "").splitlines():
        if "users:((" in line:
            parts = line.split()
            current = None
            if len(parts) < 4:
                continue
            local, peer = ((parts[3], parts[4]) if parts[0].isalpha()
                           and len(parts) > 4 else (parts[2], parts[3]))
            try:
                local_port = int(local.rsplit(":", 1)[1])
                peer_ip, peer_port = peer.rsplit(":", 1)
                peer_port = int(peer_port)
            except (ValueError, IndexError):
                continue
            proto = {1080: "socks", 1081: "socks4",
                     3128: "http"}.get(local_port)
            if proto is None:
                continue
            peer_ip = peer_ip.strip("[]")
            current = (f"{proto}-tcp:{peer_ip}:{peer_port}",
                       peer_ip, peer_port)
            if "bytes_sent:" not in line:
                continue
        if current:
            sent = re.search(r"\bbytes_sent:(\d+)", line)
            received = re.search(r"\bbytes_received:(\d+)", line)
            if sent and received:
                raw[current[0]] = (current[1], current[2],
                                   int(sent.group(1))
                                   + int(received.group(1)))
                current = None
    if not raw:
        return {}
    owners = parse_socks_log_sessions(
        _dante_log_tail() if log_text is None else log_text)
    return {identity: (owners[(ip, port)], total)
            for identity, (ip, port, total) in raw.items()
            if (ip, port) in owners}


def parse_socks_udp_relays(text):
    """{relay port: (username, client ip)} from SOCKS UDP log lines.

    Dante's udpassociate connect line names no client (0.0.0.0.0), so a
    UDP-only session was invisible in Online. Its datagram/disconnect
    lines do name both: ``zk@203.0.113.7.58628 192.0.2.1.40012 ->``.
    The python proxy logs ``username=zk 203.0.113.7:5678 -> 192.0.2.1:40012``.
    """
    relays = {}
    for line in (text or "").splitlines():
        if "udpassociate" not in line.lower():
            continue
        m = re.search(r"username=([\w.-]+)\s+"
                      r"(\d{1,3}(?:\.\d{1,3}){3}):\d+\s+->\s+"
                      r"\d{1,3}(?:\.\d{1,3}){3}:(\d+)\b", line)
        if m:
            relays[int(m.group(3))] = (m.group(1), m.group(2))
            continue
        m = re.search(r"([\w.-]+)@(\d{1,3}(?:\.\d{1,3}){3})\.\d+\s+"
                      r"\d{1,3}(?:\.\d{1,3}){3}\.(\d+)\b", line)
        if m and "udpassociate ]" in line:
            # Closed association: never show it as a live session.
            relays.pop(int(m.group(3)), None)
            continue
        if m:
            # Associate connect line: user@0.0.0.0.0 server.relay --
            # user and relay known, client ip comes from the socket.
            relays[int(m.group(3))] = (
                m.group(1),
                "" if m.group(2) == "0.0.0.0" else m.group(2))
    return relays


def socks_udp_live(udp_text=None, log_text=None):
    """Live SOCKS5 UDP associations: [{user, ip, relay_port}].

    A relay socket (local port in the Dante/python relay range, peer =
    the client) named by the log. Unnamed relays are not guessed.
    """
    if udp_text is None:
        if TEST_MODE:
            return []
        try:
            udp_text = subprocess.run(
                ["ss", "-unp"], capture_output=True, text=True,
                timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return []
    relays = parse_socks_udp_relays(
        _dante_log_tail() if log_text is None else log_text)
    if not relays:
        return []
    out = []
    for line in (udp_text or "").splitlines():
        if "users:((" not in line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        # ss -unp omits the state column for UDP on some versions.
        local, peer = ((parts[2], parts[3]) if parts[0].isdigit()
                       else (parts[3], parts[4]))
        try:
            relay_port = int(local.rsplit(":", 1)[1])
        except (ValueError, IndexError):
            continue
        if relay_port not in relays:
            continue
        user, ip = relays[relay_port]
        peer_ip = peer.rsplit(":", 1)[0].strip("[]")
        if ip and peer_ip not in ("0.0.0.0", "*", ip):
            continue
        out.append({"user": user, "ip": ip or peer_ip,
                    "relay_port": relay_port})
    return out


def socks_row_label(row):
    """One-line SOCKS5 session label shared by every panel.

    TCP and UDP are shown separately: a torrent app keeps a UDP
    association (DHT/peers) open even when its trackers are TCP, so a
    lumped "N connections, UDP relay" line reads as if the tracker
    traffic were UDP. Idle relays are hidden entirely, not marked.
    """
    parts = []
    tcp = int(row.get("tcp_connections") or 0)
    if tcp:
        parts.append(f"TCP {tcp} connection(s), "
                     f"{format_bytes(row.get('tcp_bytes') or 0)}")
    if row.get("udp_ports") and not row.get("udp_idle"):
        label = "UDP relay " + ", ".join(
            str(p) for p in row["udp_ports"])
        parts.append(f"{label}, {format_bytes(row.get('udp_bytes') or 0)}")
    if not parts:
        parts.append(f"{row['connections']} connection(s), "
                     f"{format_bytes(row['bytes'])}")
    return " · ".join(parts)


def socks_live(text=None, log_text=None, udp_text=None,
               include_idle=False):
    """Live SOCKS5 sessions with source IPs, for Online/check-login."""
    if text is None and TEST_MODE:
        return []
    counters = socks_socket_counters(text=text, log_text=log_text)
    udp_rows = socks_udp_live(
        udp_text=udp_text if udp_text is not None
        else (None if text is None else ""),
        log_text=log_text)
    # Recover each socket's peer ip from the same ss text.
    if text is None:
        try:
            text = subprocess.run(
                ["ss", "-teinp", "state", "established"],
                capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            text = ""
    peers = {}
    for line in (text or "").splitlines():
        if "users:((" not in line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        local, peer = ((parts[3], parts[4]) if parts[0].isalpha()
                       and len(parts) > 4 else (parts[2], parts[3]))
        proto = {"1080": "socks", "1081": "socks4",
                 "3128": "http"}.get(local.rsplit(":", 1)[-1])
        if proto:
            pip, pport = peer.rsplit(":", 1)
            peers[f"{proto}-tcp:{pip.strip('[]')}:{pport}"] = (
                pip.strip("[]"), "socks5" if proto == "socks" else proto)
    # Idle TCP gets the same 5-second standard as idle UDP relays
    # (Clinton, 2026-12-23 and again for HTTP 2026-12-25): apps hold
    # dozens of CONNECT/keep-alive sockets open for minutes after
    # their last byte, and counting every established socket showed
    # "33 connections" for one phone doing nothing. The 1-second
    # watcher stamps first sight and every byte movement; a socket
    # with no stamp yet just opened and shows at once, one whose
    # last movement is over 5s old hides and stops counting toward
    # the combined limit until it speaks again. The socket itself
    # is never killed here. include_idle still sees everything, so
    # a locked/expired account loses even its idle sockets.
    live = _socks_live_credited()
    now = int(time.time())
    grouped = {}
    for identity, (user, total) in counters.items():
        if not include_idle:
            entry = live.get(identity)
            if isinstance(entry, list) and len(entry) == 3 \
                    and now - int(entry[2]) > 4:  # +watcher lag ~= 5s
                continue
        ip, route = peers.get(identity, ("", "socks5"))
        row = grouped.setdefault((user, ip, route),
                                 {"user": user, "ip": ip, "route": route,
                                              "connections": 0,
                                              "bytes": 0,
                                              "tcp_connections": 0,
                                              "tcp_bytes": 0,
                                              "udp_bytes": 0,
                                              "udp_idle": False,
                                              "udp_ports": []})
        row["connections"] += 1
        row["bytes"] += int(total)
        row["tcp_connections"] += 1
        row["tcp_bytes"] += int(total)
    udp_bytes = {}
    for identity, (_user, total) in socks_udp_counters(
            udp_rows=udp_rows).items():
        udp_bytes[int(identity.split(":")[1])] = int(total)
    for udp in udp_rows:
        row = grouped.setdefault(
            (udp["user"], udp["ip"], "socks5"),
            {"user": udp["user"], "ip": udp["ip"], "route": "socks5",
             "connections": 0,
             "bytes": 0, "tcp_connections": 0, "tcp_bytes": 0,
             "udp_bytes": 0, "udp_idle": False, "udp_ports": []})
        if udp["relay_port"] not in row["udp_ports"]:
            row["udp_ports"].append(udp["relay_port"])
            row["connections"] += 1
            row["bytes"] += udp_bytes.get(udp["relay_port"], 0)
            row["udp_bytes"] += udp_bytes.get(udp["relay_port"], 0)
    # Idle = relay open but no UDP bytes moved in the last 5 seconds
    # (the watcher stamps first sight and every byte movement, and
    # panels re-read live state on every refresh, so a stale carrier
    # IP disappears within ~5s). Idle relays are hidden from Online
    # and do not count toward the combined session limit; the relay
    # itself stays open until Dante's timeout, so a torrent DHT gap
    # is not killed, it just stops showing/counting until it speaks.
    rows = []
    for row in grouped.values():
        if row["udp_ports"]:
            stamps = []
            for port in row["udp_ports"]:
                entry = live.get(f"socks-udp:{port}:{row['ip']}")
                if isinstance(entry, list) and len(entry) == 3:
                    stamps.append(int(entry[2]))
            row["udp_idle"] = bool(stamps) and now - max(stamps) > 4
        row["udp_ports"].sort()
        if row["udp_idle"] and not include_idle:
            row["connections"] -= len(row["udp_ports"])
            row["bytes"] -= row["udp_bytes"]
            row["udp_ports"] = []
            row["udp_bytes"] = 0
            if not row["tcp_connections"]:
                continue
        rows.append(row)
    return sorted(rows, key=lambda r: (r["user"], r["ip"]))



_SOCKS_NFT_READY = False


def _socks_nft_counters():
    """{relay_port: bytes} from nftables per-relay-port counters.

    UDP sockets expose no byte counter in ss, and Dante only reports
    association bytes at disconnect, so a long torrent association
    never moved quota while it ran (proven live, 2026-12-23).
    An inet input chain counts packets addressed to relay ports
    40000-40999: client->relay plus destination->relay, both
    directions once (headers included, close enough for quota).
    """
    global _SOCKS_NFT_READY
    if TEST_MODE:
        return {}
    try:
        if not _SOCKS_NFT_READY:
            chk = subprocess.run(
                ["nft", "list", "set", "inet", "vps_socks_acct", "relay"],
                capture_output=True, text=True, timeout=5)
            if chk.returncode != 0:
                for cmd in (
                        ["nft", "add", "table", "inet", "vps_socks_acct"],
                        ["nft", "add", "set", "inet", "vps_socks_acct",
                         "relay", "{ type inet_service; flags dynamic; }"],
                        ["nft", "add", "chain", "inet", "vps_socks_acct",
                         "input", "{ type filter hook input priority -10;"
                         " policy accept; }"],
                        ["nft", "add", "rule", "inet", "vps_socks_acct",
                         "input", "udp", "dport", "40000-40999",
                         "add", "@relay", "{ udp dport counter }"]):
                    subprocess.run(cmd, capture_output=True, text=True,
                                   timeout=5)
            _SOCKS_NFT_READY = True
        out = subprocess.run(
            ["nft", "-j", "list", "set", "inet", "vps_socks_acct",
             "relay"], capture_output=True, text=True, timeout=5).stdout
        data = json.loads(out or "{}")
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}
    counters = {}
    for item in data.get("nftables", []):
        elements = (item.get("set") or {}).get("elem") or []
        for elem in elements:
            body = elem.get("elem") or elem
            try:
                counters[int(body["val"])] = int(
                    (body.get("counter") or {}).get("bytes") or 0)
            except (KeyError, TypeError, ValueError):
                continue
    return counters


def socks_udp_counters(nft_counters=None, udp_rows=None, log_text=None):
    """{identity: (username, total bytes)} for live SOCKS5 UDP relays."""
    if nft_counters is None:
        if TEST_MODE:
            return {}
        nft_counters = _socks_nft_counters()
    if not nft_counters:
        return {}
    if udp_rows is None:
        udp_rows = socks_udp_live(log_text=log_text)
    out = {}
    for row in udp_rows:
        total = nft_counters.get(row["relay_port"])
        if total is not None:
            out[f"socks-udp:{row['relay_port']}:{row['ip']}"] = (
                row["user"], int(total))
    return out


def _socks_live_credited():
    try:
        data = json.load(open(SSH_ACCOUNTING_PATH + ".socks-live.json"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _socks_live_save(live):
    now = int(time.time())
    live = {k: v for k, v in live.items()
            if isinstance(v, list) and len(v) == 3
            and now - int(v[2]) < 2 * 86400}
    atomic_write(SSH_ACCOUNTING_PATH + ".socks-live.json",
                 json.dumps(live) + "\n")


def parse_socks_disconnects(text):
    """[(key, username, payload bytes, live identity)] from SOCKS
    disconnect log lines.

    Dante logs exact byte counts at disconnect for both TCP and UDP:
    ``tcp/connect ]: 50077060 -> pam.username%zk@ip.port ... -> 748, 748
    -> external -> 50077060:`` (sent 748 + received 50077060) and
    ``udpassociate ]: A/pk -> pam.username%zk@... -> B/pk, C/pk ->
    external -> D/pk:`` (sent C + received D). Socket sampling missed
    fast transfers entirely (baseline first sight, gone next tick) and
    never saw UDP bytes at all. The python proxy logs the same totals
    as ``disconnect username=zk ip:port bytes=N``.
    """
    out = []
    for line in (text or "").splitlines():
        m = re.search(r"disconnect (?:proto=(\w+) )?username=([\w.-]+)\s+"
                      r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+) bytes=(\d+)"
                      r"(?: relay=(\d+))?", line)
        if m:
            proto = m.group(1) or "socks"
            identity = (f"socks-udp:{m.group(6)}:{m.group(3)}"
                        if m.group(6) else
                        f"{proto}-tcp:{m.group(3)}:{m.group(4)}")
            out.append((f"py:{m.group(2)}:{m.group(3)}:{m.group(4)}:"
                        f"{m.group(5)}:"
                        f"{hashlib.sha256(line.encode()).hexdigest()[:16]}",
                        m.group(2),
                        int(m.group(5)), identity))
            continue
        if "udpassociate ]" in line:
            m = re.search(
                r"\((\d+\.\d+)\) danted\[\d+\]:.*?"
                r"-> [\w.]*%([\w.-]+)@(\d{1,3}(?:\.\d{1,3}){3})\.(\d+) "
                r"\d{1,3}(?:\.\d{1,3}){3}\.(\d+) -> \d+/\d+, "
                r"(\d+)/\d+ -> \S+ \S+ -> (\d+)/\d+:", line)
            if m:
                # Fractional time + client port in the key: repeated
                # identical small transfers in one second (tracker
                # announces) must not collide and credit only once.
                out.append((f"dante-udp:{m.group(1)}:{m.group(2)}:"
                            f"{m.group(3)}:{m.group(4)}:{m.group(5)}:"
                            f"{m.group(6)}:{m.group(7)}",
                            m.group(2), int(m.group(6)) + int(m.group(7)),
                            f"socks-udp:{m.group(5)}:{m.group(3)}"))
            continue
        if "tcp/connect ]" in line:
            m = re.search(
                r"\((\d+\.\d+)\) danted\[\d+\]:.*?"
                r"-> [\w.]*%([\w.-]+)@(\d{1,3}(?:\.\d{1,3}){3})\.(\d+) "
                r"\S+ -> \d+, (\d+) -> \S+ \S+ -> (\d+):", line)
            if m:
                out.append((f"dante-tcp:{m.group(1)}:{m.group(2)}:"
                            f"{m.group(3)}:{m.group(4)}:"
                            f"{m.group(5)}:{m.group(6)}",
                            m.group(2), int(m.group(5)) + int(m.group(6)),
                            f"socks-tcp:{m.group(3)}:{m.group(4)}"))
    return out


def socks_disconnect_deltas(disconnects=None):
    """{username: bytes} newly disconnected, credited exactly once.

    First run only baselines the log tail: past sessions are not
    retroactively charged. Credited keys persist beside the accounting
    baselines, capped so the file cannot grow without bound.
    """
    if disconnects is None:
        if TEST_MODE:
            return {}
        disconnects = parse_socks_disconnects(_dante_log_tail())
    path = SSH_ACCOUNTING_PATH + ".socks-credited.json"
    try:
        credited = json.load(open(path))
        if not isinstance(credited, list):
            credited = []
    except (OSError, ValueError):
        credited = None
    seen = set(credited or [])
    live = _socks_live_credited()
    deltas = {}
    for row in disconnects:
        key, user, total = row[0], row[1], row[2]
        identity = row[3] if len(row) > 3 else ""
        if key in seen:
            continue
        seen.add(key)
        # Live sampling already credited part of this session while it
        # ran; only the remainder is due at disconnect.
        already = 0
        entry = live.pop(identity, None) if identity else None
        if isinstance(entry, list) and len(entry) == 3:
            already = int(entry[1])
        if credited is not None and total:
            remainder = max(0, int(total) - already)
            if remainder:
                deltas[user] = deltas.get(user, 0) + remainder
    atomic_write(path, json.dumps(sorted(seen)[-5000:]) + "\n")
    _socks_live_save(live)
    return deltas


def _ssh_quota_actions(state, sessions=None):
    actions = []
    for acct in state["ssh"]:
        if (not acct.get("disabled") and acct.get("quota_bytes")
                and int(acct.get("used_bytes") or 0)
                >= acct["quota_bytes"]):
            reason = (f"Quota used: {format_bytes(acct['used_bytes'])} of {format_bytes(acct['quota_bytes'])}")
            acct["disabled"] = True
            acct["disabled_reason"] = reason
            _ssh_set_locked(acct["name"], True)
            for pid, _s, _c in (sessions or {}).get(acct["name"], ()):
                _terminate(pid)
            for c in openvpn_clients_detailed():
                if c.get("user") == acct["name"] and not TEST_MODE:
                    _openvpn_kill(c)
            actions.append(t('disabled ssh {p0}: {p1}', p0=acct['name'], p1=reason))
    return actions


def account_ssh_traffic(sessions=None, counters=None, state=None,
                        ovpn_counters=None, socks_counters=None):
    """Sample SSH/OpenVPN/SOCKS5 once; add deltas; enforce quota.

    Returns (state, actions). State is reloaded under the accounting lock
    (unless one is passed in, as in tests) so concurrent panel edits are
    not overwritten with a stale copy.
    """
    os.makedirs(os.path.dirname(SSH_ACCOUNTING_PATH) or ".", exist_ok=True)
    with open(SSH_ACCOUNTING_PATH + ".lock", "a+") as lock_fh:
        fcntl.flock(lock_fh, fcntl.LOCK_EX)
        # Sample under the lock: the 1-second watcher and the periodic
        # enforce timer both sample, and a sampler that read counters
        # before waiting could rewind a baseline the other had already
        # advanced, double-counting the difference on the next cycle
        # (proven live via SOCKS5, 2026-12-23).
        sessions = ssh_sessions() if sessions is None else sessions
        counters = dict(ssh_socket_counters(sessions) if counters is None
                        else counters)
        # Same login, same quota: OpenVPN per-client bytes and SOCKS5
        # client-socket bytes join the SSH deltas under their own
        # identities, so baselines never mix routes or double-count.
        counters.update(openvpn_counters() if ovpn_counters is None
                        else ovpn_counters)
        if socks_counters is None:
            # Live SOCKS5 TCP+UDP bytes move quota during the session,
            # not only at disconnect (long UDP associations otherwise
            # never touch quota until they idle out).
            socks_counters = dict(socks_socket_counters())
            socks_counters.update(socks_udp_counters())
        counters.update(socks_counters)
        try:
            baselines = json.load(open(SSH_ACCOUNTING_PATH))
            if not isinstance(baselines, dict):
                baselines = {}
        except (OSError, ValueError):
            baselines = {}
        deltas = {}
        for identity, (user, total) in counters.items():
            old = baselines.get(identity)
            old_total = int(old[1]) if isinstance(old, list) and len(old) == 2 else None
            if old_total is None:
                delta = 0               # first sight only sets a baseline:
                # never recount a session that predates accounting
            elif total >= old_total:
                delta = int(total) - old_total
            else:
                delta = 0               # counter reset; never go backwards
            if identity.startswith(("socks-", "socks4-", "http-")):
                # Stamp first sight even with no delta, so an idle
                # relay or TCP socket ages out of Online after 5s
                # (see socks_live).
                live = _socks_live_credited()
                if identity not in live:
                    live[identity] = [user, 0, int(time.time())]
                    _socks_live_save(live)
            if delta:
                deltas[user] = deltas.get(user, 0) + delta
                if identity.startswith(("socks-", "socks4-", "http-")):
                    live = _socks_live_credited()
                    entry = live.get(identity)
                    credited_so_far = (int(entry[1]) if isinstance(
                        entry, list) and len(entry) == 3 else 0)
                    live[identity] = [user, credited_so_far + delta,
                                      int(time.time())]
                    _socks_live_save(live)
        # Only live sockets keep a baseline: reboot/closed sockets vanish.
        atomic_write(SSH_ACCOUNTING_PATH,
                     json.dumps({k: list(v) for k, v in counters.items()},
                                indent=2) + "\n")
        for user, total in socks_disconnect_deltas().items():
            deltas[user] = deltas.get(user, 0) + total
        state = load_state() if state is None else state
        changed = False
        for acct in state["ssh"]:
            if deltas.get(acct["name"]):
                acct["used_bytes"] = (int(acct.get("used_bytes") or 0)
                                      + deltas[acct["name"]])
                changed = True
        actions = _ssh_quota_actions(state, sessions)
        if changed or actions:
            save_state(state)
        return state, actions


def enforce_ssh(state, sessions=None):
    """Hold SSH accounts to their session limit.

    Choice, made openly: when an account is over its limit the newest
    sessions are terminated and the oldest ones keep working, so a shared
    password kicks the latecomer rather than the person who was already
    connected. Expired or disabled accounts lose every session. Only
    processes owned by a user in our own state are ever signalled.
    """
    sessions = ssh_sessions() if sessions is None else sessions
    actions = []
    for acct in state["ssh"]:
        mine = sorted(sessions.get(acct["name"], ()), key=lambda s: s[1])
        if not mine:
            continue
        if not is_active(acct):
            excess, why = mine, t('expired or disabled')
        elif acct.get("ip_limit") and len(mine) > acct["ip_limit"]:
            excess = mine[acct["ip_limit"]:]
            why = t('{p0} sessions over a limit of {p1}', p0=len(mine), p1=acct['ip_limit'])
        else:
            continue
        for pid, _start, comm in excess:
            _terminate(pid)
            actions.append(t('ssh {p0}: terminated {p1} pid {p2} ({p3})', p0=acct['name'], p1=comm, p2=pid, p3=why))
    return actions


# --- All-protocol limit enforcement ---------------------------------------
# Each daemon allows a different honest mechanism. Xray is counted in
# source networks, /24 or /64 (one CGNAT phone is many addresses) and has no
# kick-one-IP API, so sharing past the limit disables the account.
# Hysteria reports devices and can kick an account. OpenVPN can refuse
# in client-connect, before the tunnel is usable, and its loopback
# management interface can kill a specific client id if a limit is
# lowered or two logins race. Dante has no kick API and a SOCKS
# connection is not a user session, so SOCKS is distinct source IPs
# from its connect log, with excess IPs dropped at the firewall.


def xray_ip_violations(state, log_seen=None):
    limited = [a for a in state["xray"]
               if a.get("ip_limit") and is_active(a)]
    if not limited:
        return []
    if log_seen is None:
        # Timestamped events only. No API fallback: the open-connection
        # list is exactly what false-positives on CGNAT pool hops, and a
        # missing log must not disable people on stale sockets.
        log_seen = parse_access_events(read_access_log_tail())
    out = []
    for acct in limited:
        ips = xray_ip_violation_ips(log_seen.get(email_label(acct), ()),
                                    acct["ip_limit"])
        if ips:
            out.append((acct, ips))
    return out


def enforce_xray_ip_limits(state, log_seen=None):
    violations = xray_ip_violations(state, log_seen)
    if not violations:
        return []
    wanted = {(a["protocol"], a["name"]): ips for a, ips in violations}
    if not TEST_MODE:
        state = load_state()  # do not overwrite usage the timer just saved
    actions = []
    for acct in state["xray"]:
        ips = wanted.get((acct["protocol"], acct["name"]))
        if not ips or acct.get("disabled"):
            continue
        reason = _ip_limit_reason(ips, acct["ip_limit"])
        acct["disabled"] = True
        acct["disabled_reason"] = reason
        actions.append(t('disabled {p0} {p1}: {p2}', p0=acct['protocol'], p1=acct['name'], p2=reason))
    if actions and not TEST_MODE:
        save_state(state)
        render_xray(state)
    return actions


def enforce_hysteria_devices(state, devices=None):
    if not any(a.get("ip_limit") and is_active(a)
               for a in state.get("hysteria", [])):
        return []
    if devices is None:
        devices = _hysteria_devices(state)
    actions = []
    for acct in state.get("hysteria", []):
        if not is_active(acct) or not acct.get("ip_limit") or not devices:
            continue
        count = devices.get(acct["name"], 0)
        if count > acct["ip_limit"]:
            if TEST_MODE or _hysteria_kick(state, [acct["name"]]):
                actions.append(t('kicked hysteria {p0}: {p1} devices over a limit of {p2}', p0=acct['name'], p1=count, p2=acct['ip_limit']))
            else:
                actions.append(t('hysteria {p0} has {p1} devices over a limit of {p2}, but the stats API would not kick them', p0=acct['name'], p1=count, p2=acct['ip_limit']))
    return actions


def openvpn_clients_detailed(paths=None):
    """[{proto,user,real,virtual,bytes_*,client_id,connected}]."""
    clients = []
    for path in (OPENVPN_STATUS_LOGS if paths is None else paths):
        proto = "udp" if "udp" in os.path.basename(path) else "tcp"
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for line in lines:
            if not line.startswith("CLIENT_LIST,"):
                continue
            f = line.split(",")
            if len(f) < 3:
                continue
            def num(i):
                try:
                    return int(f[i])
                except (IndexError, ValueError):
                    return 0
            clients.append({"proto": proto, "user": f[9] if len(f) > 9 and f[9] else f[1],
                            "real": f[2], "virtual": f[3] if len(f) > 3 else "",
                            "bytes_received": num(5), "bytes_sent": num(6),
                            "connected": num(8),
                            "client_id": num(10)})
    return clients


def openvpn_excess(state, clients):
    limits = {a["name"]: a for a in state["ssh"]}
    by_user = {}
    for c in clients:
        by_user.setdefault(c["user"], []).append(c)
    excess = []
    for user, mine in by_user.items():
        acct = limits.get(user)
        if not acct:
            continue
        mine = sorted(mine, key=lambda c: (c["connected"], c["client_id"]))
        if not is_active(acct):
            excess += mine
        elif acct.get("ip_limit"):
            excess += mine[acct["ip_limit"]:]
    return excess


def _openvpn_kill(client):
    port = OPENVPN_MGMT.get(client["proto"])
    if not port or not client.get("client_id"):
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.settimeout(3)
            try:
                s.recv(4096)
            except OSError:
                pass
            s.sendall(f"client-kill {client['client_id']}\nquit\n".encode())
            return b"ERROR" not in s.recv(4096)
    except OSError:
        return False


def enforce_openvpn(state, clients=None):
    clients = openvpn_clients_detailed() if clients is None else clients
    actions = []
    for c in openvpn_excess(state, clients):
        ok = True if TEST_MODE else _openvpn_kill(c)
        actions.append(t('openvpn {p0}: {p1} excess {p2} client {p3} from {p4}', p0=c['user'], p1='killed' if ok else t('could not kill'), p2=c['proto'], p3=c['client_id'], p4=c['real']))
    return actions


def openvpn_client_connect(state, env=None, clients=None, now=None):
    """0 to allow, 1 to refuse. Runs from OpenVPN client-connect.

    A short pending registry under a lock covers simultaneous TCP/UDP
    logins whose status-file entry has not appeared yet.
    """
    env = os.environ if env is None else env
    user = env.get("username") or env.get("common_name") or ""
    acct = next((a for a in state["ssh"] if a["name"] == user), None)
    if not acct:
        return 0  # PAM authenticated it; do not break unknown local users
    if not is_active(acct):
        return 1
    limit = acct.get("ip_limit") or 0
    if not limit:
        return 0
    now = time.time() if now is None else now
    real = f"{env.get('trusted_ip','')}:{env.get('trusted_port','')}"
    lock_fh = None
    try:
        if not TEST_MODE:
            import fcntl
            os.makedirs(os.path.dirname(OPENVPN_PENDING), exist_ok=True)
            lock_fh = open(OPENVPN_PENDING + ".lock", "w")
            fcntl.flock(lock_fh, fcntl.LOCK_EX)
        live = [c for c in (openvpn_clients_detailed() if clients is None else clients)
                if c["user"] == user]
        # Combined limit: SSH/DNSTT/SOCKS5 sessions already held count
        # against the same limit this OpenVPN login would join.
        other = [e for e in unified_ssh_entries(
            state, ovpn=clients).get(user, [])
            if e["route"] != "openvpn"]
        pending = []
        try:
            with open(OPENVPN_PENDING, encoding="utf-8") as fh:
                pending = [p for p in json.load(fh)
                           if now - p.get("at", 0) < 15]
        except (OSError, ValueError):
            pending = []
        live_reals = {c["real"] for c in live}
        extra = [p for p in pending if p.get("user") == user
                 and p.get("real") not in live_reals and p.get("real") != real]
        if len(live) + len(extra) + len(other) >= limit:
            return 1
        pending.append({"user": user, "real": real, "at": now})
        try:
            os.makedirs(os.path.dirname(OPENVPN_PENDING), exist_ok=True)
            atomic_write(OPENVPN_PENDING, json.dumps(pending) + "\n", 0o600)
        except OSError:
            pass
        return 0
    finally:
        if lock_fh:
            lock_fh.close()


def parse_dante_log(text, users=None, now=None, window_minutes=10):
    """{user: [source IPs in first-seen order]} from Dante connect lines."""
    now = now or datetime.datetime.now()
    cutoff = now - datetime.timedelta(minutes=window_minutes)
    seen = {}
    for line in (text or "").splitlines():
        low = line.lower()
        if "block" in low or not ("connect" in low or "pass" in low
                                  or "udpassociate" in low):
            continue
        when = None
        m = re.search(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})", line)
        if m:
            try:
                when = datetime.datetime(*map(int, m.groups()))
            except ValueError:
                pass
        else:
            m = re.search(r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
                          r"(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})", line)
            if m:
                try:
                    when = datetime.datetime.strptime(
                        f"{now.year} {m.group(1)} {m.group(2)} {m.group(3)}:"
                        f"{m.group(4)}:{m.group(5)}", "%Y %b %d %H:%M:%S")
                    if when > now + datetime.timedelta(days=1):
                        when = when.replace(year=now.year - 1)
                except ValueError:
                    pass
        if when is not None and when < cutoff:
            continue
        ips = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?:[.:]\d+)?\b", line)
        ips = [i for i in ips if all(int(x) <= 255 for x in i.split("."))]
        if not ips:
            continue
        user = None
        if users:
            for name in users:
                if re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])", line):
                    user = name
                    break
        if not user:
            m = re.search(r"\buser(?:name)?[=:\s]+([\w.-]+)", line)
            user = m.group(1) if m else None
        if user and ips[0] not in seen.setdefault(user, []):
            seen[user].append(ips[0])
    return seen


def socks_excess_ips(state, seen):
    allowed, excess = set(), set()
    for acct in state["ssh"]:
        ips = seen.get(acct["name"], [])
        if not is_active(acct):
            excess.update(ips)
        elif acct.get("ip_limit"):
            allowed.update(ips[:acct["ip_limit"]])
            excess.update(ips[acct["ip_limit"]:])
        else:
            allowed.update(ips)
    # A shared/CGNAT address that is within another account's limit is
    # never firewall-blocked: that would punish a legitimate user.
    return {ip for ip in excess - allowed if ip != "0.0.0.0"}


_SOCKS_FW_SYNCED = []


def _sync_socks_firewall(ips):
    if _SOCKS_FW_SYNCED and _SOCKS_FW_SYNCED[0] == set(ips):
        return []  # no iptables subprocesses every 5 s for no change
    chain = "VPS-SOCKS-LIMIT"
    def run(*args):
        return subprocess.run(["iptables", *args], capture_output=True,
                              text=True, timeout=10)
    run("-N", chain)
    for port in ("1080", "1081", "3128"):
        if run("-C", "INPUT", "-p", "tcp", "--dport", port, "-j", chain).returncode:
            run("-I", "INPUT", "1", "-p", "tcp", "--dport", port, "-j", chain)
    if run("-C", "INPUT", "-p", "udp", "--dport", "40000:40999",
           "-j", chain).returncode:
        run("-I", "INPUT", "1", "-p", "udp", "--dport", "40000:40999",
            "-j", chain)
    current = set(re.findall(r"-s (\d+\.\d+\.\d+\.\d+)/32",
                             run("-S", chain).stdout))
    if current == set(ips):
        _SOCKS_FW_SYNCED[:] = [set(ips)]
        return []
    run("-F", chain)
    for ip in sorted(ips):
        run("-A", chain, "-s", f"{ip}/32", "-j", "DROP")
    _SOCKS_FW_SYNCED[:] = [set(ips)]
    return [t('socks5: excess source IPs dropped on 1080: {p0}', p0=', '.join(sorted(ips)) or 'none')]


def enforce_socks(state, seen=None):
    if seen is None:
        try:
            with open(DANTE_LOG, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                fh.seek(max(0, fh.tell() - 2 * 1024 * 1024))
                text = fh.read().decode("utf-8", "replace")
        except OSError:
            return []
        seen = parse_dante_log(text, [a["name"] for a in state["ssh"]])
    ips = socks_excess_ips(state, seen)
    if TEST_MODE:
        return [t('socks5 excess: {p0}', p0=ip) for ip in sorted(ips)]
    return _sync_socks_firewall(ips)



# --- Unified SSH account: one limit across every route -------------------
# SSH (Dropbear/OpenSSH/WS/SSL/payload), DNSTT (OpenSSH 2223), OpenVPN
# and SOCKS5 are one account with one quota (account_ssh_traffic), one
# session/IP limit, one lock/renew/expiry. A session is one SSH process,
# one OpenVPN client, or one SOCKS5 source IP (an app opens many SOCKS
# TCP connections; counting each would make a limit of 5 useless).
# DNSTT bytes ride the OpenSSH socket counter, counted once; SOCKS5 UDP
# relay bytes have no counter on Dante and stay uncounted (said plainly
# on the card), while its control connection counts as the session.

def ssh_session_peers(sessions=None, text=None):
    """{pid: (local_port, peer_ip)} for live SSH session sockets."""
    sessions = ssh_sessions() if sessions is None else sessions
    pids = {pid for mine in sessions.values() for pid, _s, _c in mine}
    if not pids:
        return {}
    if text is None:
        if TEST_MODE:
            return {}
        try:
            text = subprocess.run(
                ["ss", "-tnp", "state", "established"],
                capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return {}
    peers = {}
    for line in (text or "").splitlines():
        if "users:((" not in line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        # ss -unp omits the state column for UDP on some versions.
        local, peer = ((parts[2], parts[3]) if parts[0].isdigit()
                       else (parts[3], parts[4]))
        try:
            local_port = int(local.rsplit(":", 1)[1])
        except ValueError:
            continue
        peer_ip = peer.rsplit(":", 1)[0].strip("[]")
        for pid in (int(x) for x in re.findall(r"pid=(\d+)", line)):
            if pid in pids:
                peers[pid] = (local_port, peer_ip)
    return peers


def _boot_epoch():
    try:
        with open("/proc/stat", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("btime "):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def unified_ssh_entries(state, sessions=None, ovpn=None, socks=None,
                        peers=None):
    """{user: [entry]} every live session on every SSH-account route.

    Entry: route ssh/dnstt/openvpn/socks5, ip (may be loopback/empty),
    order (epoch-ish, oldest first), plus kill data (pid / ovpn client).
    """
    sessions = ssh_sessions() if sessions is None else sessions
    peers = ssh_session_peers(sessions) if peers is None else peers
    boot = _boot_epoch()
    entries = {}
    for user, mine in sessions.items():
        for pid, start, comm in mine:
            local_port, peer_ip = peers.get(pid, (0, ""))
            route = "dnstt" if local_port == 2223 else "ssh"
            entries.setdefault(user, []).append({
                "route": route, "ip": peer_ip, "pid": pid,
                "order": boot + (start or 0) / 100.0})
    clients = openvpn_clients_detailed() if ovpn is None else ovpn
    for c in clients:
        real = c.get("real") or ""
        entries.setdefault(c.get("user"), []).append({
            "route": "openvpn", "client": c,
            "ip": real.rsplit(":", 1)[0].strip("[]") if real else "",
            "order": float(c.get("connected") or 0)})
    rows = socks_live() if socks is None else socks
    for row in rows:
        entries.setdefault(row["user"], []).append({
            "route": row.get("route") or "socks5",
            "ip": row.get("ip") or "",
            "connections": row.get("connections", 1),
            # No start time is knowable for a SOCKS source IP; treat it
            # as newest so excess enforcement blocks it before killing
            # an older SSH/OpenVPN session.
            "order": time.time()})
    for mine in entries.values():
        mine.sort(key=lambda e: e["order"])
    return entries


def _kill_unified_entry(entry):
    if entry["route"] in ("ssh", "dnstt"):
        _terminate(entry["pid"])
        return True
    if entry["route"] == "openvpn":
        return True if TEST_MODE else _openvpn_kill(entry["client"])
    return False  # socks5: firewall by source IP, done by caller


def enforce_unified_ssh(state, sessions=None, ovpn=None, socks=None,
                        peers=None, seen=None):
    """One session/IP limit across SSH+DNSTT+OpenVPN+SOCKS5.

    Inactive (locked/expired/quota) accounts lose every live session on
    every route. Over the limit, newest excess sessions die first;
    SOCKS5 excess source IPs are firewall-dropped on 1080.
    """
    entries = unified_ssh_entries(state, sessions, ovpn, socks, peers)
    actions, socks_block = [], set()
    for acct in state["ssh"]:
        mine = entries.get(acct["name"], [])
        if not mine:
            continue
        limit = int(acct.get("ip_limit") or 0)
        if not is_active(acct):
            excess, why = mine, _db_t('expired or disabled')
            if socks is None:
                # Idle relays are hidden from the combined count, but
                # a locked/expired account must not keep one either.
                for row in socks_live(include_idle=True):
                    if row["user"] == acct["name"] and row.get("ip"):
                        socks_block.add(row["ip"])
        elif limit and len(mine) > limit:
            excess, why = mine[limit:], _db_t(
                '{p0} sessions over a combined limit of {p1}',
                p0=len(mine), p1=limit)
        else:
            continue
        for entry in excess:
            if entry["route"] in ("socks5", "socks4", "http"):
                if entry["ip"]:
                    socks_block.add(entry["ip"])
                actions.append(_db_t(
                    'socks5 {p0}: blocked {p1} ({p2})',
                    p0=acct["name"], p1=entry["ip"], p2=why))
            else:
                ok = _kill_unified_entry(entry)
                actions.append(_db_t(
                    '{p0} {p1}: {p2} ({p3})', p0=entry["route"],
                    p1=acct["name"],
                    p2=_db_t('terminated') if ok else _db_t('could not kill'),
                    p3=why))
    if socks_block:
        # Never block an IP another account is legitimately using.
        allowed = set()
        for acct in state["ssh"]:
            if is_active(acct):
                mine = entries.get(acct["name"], [])
                limit = int(acct.get("ip_limit") or 0)
                keep = mine[:limit] if limit else mine
                allowed.update(e["ip"] for e in keep
                               if e["route"] in ("socks5", "socks4", "http") and e["ip"])
        socks_block -= allowed
    if True:  # always sync: unlock/limit-raise must unblock
        if TEST_MODE:
            actions += [_db_t('socks5 excess: {p0}', p0=ip)
                        for ip in sorted(socks_block)]
        else:
            # Merge with the log-window excess set so one sync does not
            # unblock what the other just blocked.
            try:
                with open(DANTE_LOG, "rb") as fh:
                    fh.seek(0, os.SEEK_END)
                    fh.seek(max(0, fh.tell() - 2 * 1024 * 1024))
                    text = fh.read().decode("utf-8", "replace")
                log_seen = parse_dante_log(
                    text, [a["name"] for a in state["ssh"]])
            except OSError:
                log_seen = {}
            actions += _sync_socks_firewall(
                socks_block | socks_excess_ips(state, log_seen))
    return actions


def kill_ssh_account_sessions(state, name):
    """Drop every live session of one SSH account, every route."""
    actions = []
    for pid, _s, _c in ssh_sessions().get(name, ()):
        _terminate(pid)
        actions.append(_db_t('terminated ssh {p0} pid {p1}', p0=name, p1=pid))
    for c in openvpn_clients_detailed():
        if c.get("user") == name:
            ok = True if TEST_MODE else _openvpn_kill(c)
            actions.append(_db_t('openvpn {p0}: {p1} client {p2}',
                             p0=name,
                             p1=_db_t('killed') if ok else _db_t('could not kill'),
                             p2=c.get("client_id")))
    actions += enforce_socks(state)
    return actions

def watch_sessions():
    """Continuous limit watcher for every protocol.

    SSH every second (Dropbear has no per-user limit and the username is
    encrypted until auth, so newest excess sessions die at once), and
    SSH socket traffic is sampled on the same tick so quotas bite within
    about a second. Xray IPs, Hysteria devices, OpenVPN clients and
    SOCKS5 source IPs every five seconds. Xray/Hysteria quotas and expiry
    stay with the 15-second timer, so Hysteria clear=1 traffic is never
    double-counted here.
    """
    tick = 0
    while True:
        try:
            sessions = ssh_sessions()
            state, actions = account_ssh_traffic(sessions=sessions)
            actions += enforce_ssh(state, sessions)
            if tick % 5 == 0:
                for fn in (enforce_xray_ip_limits, enforce_hysteria_devices,
                           enforce_unified_ssh):
                    try:
                        actions += fn(state)
                    except Exception as exc:
                        print(t('watch-sessions {p0}: {p1}', p0=fn.__name__, p1=exc), flush=True)
            for action in actions:
                print(action, flush=True)
        except Exception as exc:  # keep watching through a state rewrite
            print(t('watch-sessions: {p0}', p0=exc), flush=True)
        tick += 1
        time.sleep(1)

def enforce(state, counters=None, log_seen=None, sessions=None,
            check_ips=True, quiet=False, hysteria_traffic=None,
            hysteria_devices=None):
    """Account for traffic, then disable whoever is over a limit.

    Returns the list of actions taken. State is saved when usage moved;
    a daemon's config is re-rendered (and that daemon restarted) only
    when its own set of active accounts actually changed, so a minutely
    timer does not bounce every connection once a minute and a Hysteria
    expiry never restarts Xray, or the other way round.

    Hysteria traffic is read with clear=1, so each reading is already a
    delta and there is no last_counter to keep; the price is that bytes
    moved between that read and a restart in the same run are not seen.
    Its limit is connected devices, and going over it kicks the user
    rather than disabling the account: the API cannot tell which device
    was there first, so everybody on that account reconnects.
    """
    if counters is None:
        counters = query_user_counters()
    actions, usage_changed = [], False
    config_changed = hysteria_changed = False
    for acct in state["xray"]:
        label = email_label(acct)
        if label in counters and apply_counter(acct, counters[label]):
            usage_changed = True
        elif label in counters:
            usage_changed = True  # last_counter may still have moved
    if check_ips and log_seen is None and any(
            a.get("ip_limit") and is_active(a) for a in state["xray"]):
        log_seen = parse_access_events(read_access_log_tail())
    for acct in state["xray"]:
        if acct.get("disabled"):
            continue
        reason = None
        if is_expired(acct):
            reason = f"expired {acct['expiry']}"
        elif acct.get("quota_bytes") and acct["used_bytes"] >= acct["quota_bytes"]:
            reason = (f"quota used: {format_bytes(acct['used_bytes'])} of {format_bytes(acct['quota_bytes'])}")
        elif check_ips and acct.get("ip_limit"):
            ips = xray_ip_violation_ips(
                (log_seen or {}).get(email_label(acct), ()), acct["ip_limit"])
            if ips:
                reason = _ip_limit_reason(ips, acct["ip_limit"])
        if reason:
            acct["disabled"] = True
            acct["disabled_reason"] = reason
            config_changed = True
            actions.append(t('disabled {p0} {p1}: {p2}', p0=acct['protocol'], p1=acct['name'], p2=reason))
    if state.get("hysteria"):
        traffic = (hysteria_traffic if hysteria_traffic is not None
                   else _hysteria_api(state, "/traffic?clear=1"))
        if isinstance(traffic, dict):
            for acct in state["hysteria"]:
                row = traffic.get(acct["name"])
                if not isinstance(row, dict):
                    continue
                try:
                    delta = (max(int(row.get("tx") or 0), 0)
                             + max(int(row.get("rx") or 0), 0))
                except (TypeError, ValueError):
                    continue
                if delta:
                    acct["used_bytes"] = (int(acct.get("used_bytes") or 0)
                                          + delta)
                    usage_changed = True
        devices = hysteria_devices
        if (devices is None and check_ips and any(
                a.get("ip_limit") and is_active(a)
                for a in state["hysteria"])):
            devices = _hysteria_devices(state)
        for acct in state["hysteria"]:
            if acct.get("disabled"):
                continue
            reason = None
            if is_expired(acct):
                reason = f"expired {acct['expiry']}"
            elif (acct.get("quota_bytes")
                  and acct["used_bytes"] >= acct["quota_bytes"]):
                reason = (f"quota used: {format_bytes(acct['used_bytes'])} of {format_bytes(acct['quota_bytes'])}")
            if reason:
                acct["disabled"] = True
                acct["disabled_reason"] = reason
                hysteria_changed = True
                actions.append(t('disabled hysteria {p0}: {p1}', p0=acct['name'], p1=reason))
            elif check_ips and acct.get("ip_limit") and devices:
                count = devices.get(acct["name"], 0)
                if count > acct["ip_limit"]:
                    # No restart fallback here: bouncing every Hysteria
                    # user once a minute because one account is over its
                    # device limit would be worse than saying so.
                    if _hysteria_kick(state, [acct["name"]]):
                        actions.append(
                            t('kicked hysteria {p0}: {p1} devices over a limit of {p2}', p0=acct['name'], p1=count, p2=acct['ip_limit']))
                    else:
                        actions.append(
                            t('hysteria {p0} has {p1} devices over a limit of {p2}, but the stats API would not kick them', p0=acct['name'], p1=count, p2=acct['ip_limit']))
    ssh_actions = _ssh_quota_actions(state, sessions)
    if ssh_actions:
        usage_changed = True
    actions += ssh_actions + enforce_ssh(state, sessions)
    ensure_speed_limit(state)
    if usage_changed or config_changed or hysteria_changed:
        save_state(state)
    if config_changed:
        render_xray(state)
    if hysteria_changed:
        render_hysteria(state)
    if not quiet:
        print("\n".join(actions) if actions else t('nothing to enforce'))
    return actions


def enforce_locked(quiet=False, sync=None):
    """enforce() under a lock, on freshly loaded state.

    The 15-second timer, the menu and a Telegram Refresh tap can all
    sample usage; Xray counters are delta-folded and Hysteria traffic
    is read with clear=1, so two samplers at once could each hold a
    delta the other then overwrites. One lock, state reloaded inside
    it, means every reading lands exactly once."""
    os.makedirs(os.path.dirname(STATE_PATH) or ".", exist_ok=True)
    with open(STATE_PATH + ".enforce.lock", "a+") as lock_fh:
        fcntl.flock(lock_fh, fcntl.LOCK_EX)
        state = load_state()
        actions = enforce(state, quiet=quiet)
        if sync is not None:
            sync.clear()
            sync.update(state)
        return state, actions


def refresh_usage(kind):
    """Sample the latest usage now and return fresh state.

    SSH sockets are sampled under the accounting lock (the watcher
    already does this every second, so this just closes the last
    fraction); Xray/Hysteria go through the locked enforce run, the
    same code the timer uses, so nothing is counted twice and an
    account that just maxed its quota is disabled on the spot."""
    if normalize_kind(kind) == "ssh":
        return account_ssh_traffic()[0]
    return enforce_locked(quiet=True)[0]


def openvpn_clients():
    """[(log, username, real address)] from the OpenVPN status files."""
    clients = []
    for path in OPENVPN_STATUS_LOGS:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        in_clients = False
        for line in lines:
            if line.startswith("CLIENT_LIST,"):
                # --status-version 2/3
                fields = line.split(",")
                if len(fields) > 2:
                    clients.append((os.path.basename(path), fields[1],
                                    fields[2]))
                continue
            if line.startswith("Common Name,Real Address"):
                in_clients = True
                continue
            if line.startswith(("ROUTING TABLE", "GLOBAL STATS", "END")):
                in_clients = False
            elif in_clients and "," in line:
                fields = line.split(",")
                clients.append((os.path.basename(path), fields[0],
                                fields[1] if len(fields) > 1 else ""))
    return clients


# Shown wherever an Xray account lists more than one IP, because a
# limit of 1 next to "4 IPs, 2 networks" reads like a bug. No trailing
# full stop: the Telegram and web cards add one to every note.
CGNAT_NOTE = ("\u2139\ufe0f Mobile networks like SMARTY/Three (CGNAT) give "
              "one phone many IPs and hop pools, and old connections stay "
              "open a while. Many IPs here does not mean many users. The "
              "IP limit only acts when different networks are actively "
              "using the account at the same time")


def account_login(state, kind, acct, sessions=None, devices=None,
                  ovpn=None, ips=None, access_text=None):
    """One account's live login picture, display only.

    Shared by the Telegram and web account cards so "check login" means
    the same thing everywhere, and built from the same sources as the
    all-accounts online screen: Xray stats API (access-log fallback),
    Hysteria device count, SSH session processes plus that login's
    OpenVPN clients. Enforcement is not touched -- in particular the
    Xray IP limit still judges simultaneous activity, while this shows
    every address with an open connection, stale CGNAT pools included.
    `online` is None only when the daemon that would know is silent.
    Kind "dnstt" is a display context, not an account kind: the same
    SSH account, but only its OpenSSH sessions (never Dropbear or
    OpenVPN), because those are the only ones DNSTT could have made.
    """
    dnstt_context = (kind or "").strip().lower() == "dnstt"
    kind = "ssh" if dnstt_context else normalize_kind(kind)
    info = {"online": False, "ips": [], "networks": {}, "sessions": 0,
            "routes": [], "devices": None, "openvpn": [], "socks": [],
            "last_activity": None, "note": None}
    if kind == "hysteria":
        if devices is None:
            devices = _hysteria_devices(state)
        if devices is None:
            info["online"] = None
            info["note"] = t('Hysteria stats API not answering')
        else:
            info["devices"] = int(devices.get(acct["name"], 0))
            info["online"] = bool(info["devices"])
            info["note"] = t('Hysteria reports devices, not IPs')
        return info
    if kind == "ssh":
        sessions = ssh_sessions() if sessions is None else sessions
        if dnstt_context:
            sessions = _openssh_sessions(sessions)
        mine = sessions.get(acct["name"], ())
        info["sessions"] = len(mine)
        info["routes"] = (["OpenSSH"] if dnstt_context and mine
                          else sorted({c for _p, _s, c in mine}))
        clients = ([] if dnstt_context
                   else openvpn_clients_detailed() if ovpn is None else ovpn)
        info["openvpn"] = [c for c in clients if c.get("user") == acct["name"]]
        info["socks"] = ([] if dnstt_context else
                         [r for r in socks_live()
                          if r["user"] == acct["name"]])
        info["online"] = bool(mine or info["openvpn"] or info["socks"])
        entries = unified_ssh_entries(
            state, sessions=sessions, ovpn=clients,
            socks=info["socks"]).get(acct["name"], [])
        info["unified_sessions"] = len(entries)
        info["unified_limit"] = int(acct.get("ip_limit") or 0)
        breakdown = {}
        for e in entries:
            breakdown[e["route"]] = breakdown.get(e["route"], 0) + 1
        info["unified_breakdown"] = breakdown
        info["unified_ips"] = sorted({
            e["ip"] for e in entries
            if e["ip"] and not e["ip"].startswith("127.")})
        stamps = [c["connected"] for c in info["openvpn"] if c.get("connected")]
        if stamps:
            info["last_activity"] = datetime.datetime.fromtimestamp(
                max(stamps)).strftime("%Y-%m-%d %H:%M:%S")
        info["note"] = (t(DNSTT_SHARED_NOTE) if dnstt_context else
                        t('SSH, DNSTT, OpenVPN and SOCKS5 share this login; proxied SSH routes land from loopback, so sessions are shown, not client IPs'))
        return info
    text = read_access_log_tail() if access_text is None else access_text
    if ips is None:
        ips = online_ips(acct, parse_access_log(text))
    info["ips"] = sorted(ips)
    info["networks"] = {net: sorted(addrs) for net, addrs in
                        sorted(ip_limit_clusters(ips).items())}
    info["online"] = bool(ips)
    label = email_label(acct)
    stamps = []
    for line in (text or "").splitlines():
        stamp = ACCESS_TIME_RE.match(line)
        email = ACCESS_EMAIL_RE.search(line)
        if stamp and email and email.group(1) == label:
            stamps.append(stamp.group(1))
    if stamps:
        info["last_activity"] = max(stamps).replace("/", "-")
    if len(ips) > 1:
        info["note"] = t(CGNAT_NOTE)
    return info


def online(state, kind=None):
    # Kind "dnstt" is the DNSTT screens' view: OpenSSH sessions only,
    # no Xray, Hysteria, Dropbear or OpenVPN. The caller prints
    # DNSTT_SHARED_NOTE, so public 22/2222 is never passed off as
    # proven DNSTT traffic.
    log_seen = ({} if kind == "dnstt"
                else parse_access_log(read_access_log_tail()))
    found = False
    many_ips = False
    for acct in state["xray"]:
        if not is_active(acct) or (kind and acct["protocol"] != kind):
            continue
        ips = online_ips(acct, log_seen)
        if ips:
            found = True
            many_ips = many_ips or len(ips) > 1
            print(t('{p0} {p1}  {p2} IP(s), {p3} network(s) with open connections: {p4}', p0=f"{acct['protocol']:<12}", p1=acct['name'], p2=len(ips), p3=len(ip_limit_clusters(ips)), p4=', '.join(sorted(ips))))
    if kind in (None, "hysteria"):
        active = [a for a in state.get("hysteria", []) if is_active(a)]
        if active:
            devices = _hysteria_devices(state)
            if devices is None:
                found = True  # unknown is not the same as nobody
                print(t('{p0} stats API not answering on {p1}, so Hysteria devices are unknown', p0=f"{'hysteria':<12}", p1=HYSTERIA_STATS))
            else:
                for acct in active:
                    if devices.get(acct["name"]):
                        found = True
                        print(t('{p0} {p1}  {p2} device(s)', p0=f"{'hysteria':<12}", p1=acct['name'], p2=devices[acct['name']]))
    sessions = (ssh_sessions() if kind in (None, "ssh", "dnstt")
                else {})
    if kind == "dnstt":
        sessions = _openssh_sessions(sessions)
    for acct in state["ssh"] if kind in (None, "ssh", "dnstt") else ():
        mine = sessions.get(acct["name"], ())
        if mine:
            found = True
            kinds = ("OpenSSH" if kind == "dnstt"
                     else ", ".join(sorted({c for _p, _s, c in mine})))
            print(t('{p0} {p1}  {p2} session(s) ({p3})', p0=f"{'ssh':<12}", p1=acct['name'], p2=len(mine), p3=kinds))
    for c in (openvpn_clients_detailed()
              if kind in (None, "ssh") else ()):
        found = True
        since = (datetime.datetime.fromtimestamp(c["connected"])
                 .strftime("%H:%M:%S") if c.get("connected") else "?")
        print(f"{'openvpn':<12} {c['user']}  {c.get('real') or '—'}  "
              f"({(c.get('proto') or '').upper()} since {since}, "
              f"{format_bytes(int(c.get('bytes_received') or 0) + int(c.get('bytes_sent') or 0))})")
    for row in (socks_live() if kind in (None, "ssh") else ()):
        found = True
        print(f"{row.get('route', 'socks5'):<12} {row['user']}  {row['ip']}  "
              f"({socks_row_label(row)})")
    if kind in (None, "ssh"):
        entries = unified_ssh_entries(state, sessions=sessions)
        for acct in state["ssh"]:
            mine = entries.get(acct["name"], [])
            if not mine:
                continue
            found = True
            breakdown = {}
            for e in mine:
                breakdown[e["route"]] = breakdown.get(e["route"], 0) + 1
            parts = " + ".join(f"{k} {v}" for k, v in
                               sorted(breakdown.items()))
            limit = int(acct.get("ip_limit") or 0)
            print(_db_t('{p0} {p1}  total {p2} session(s) ({p3}){p4}',
                    p0=f"{'combined':<12}", p1=acct["name"],
                    p2=len(mine), p3=parts,
                    p4=(_db_t(' · limit {p0}', p0=limit) if limit else "")))
    if many_ips:
        print(t(CGNAT_NOTE) + ".")
    if not found:
        print(t('nobody online') if kind == "dnstt" else
              t('nobody online (Xray IPs come from its stats API, falling back to the last 10 minutes of the access log; Hysteria reports devices, not IPs)'))


# --------------------------------------------------------------------------
# Services and system information
# --------------------------------------------------------------------------

def unit_exists(name):
    if TEST_MODE or not shutil.which("systemctl"):
        return False
    result = subprocess.run(["systemctl", "show", "-p", "LoadState",
                             "--value", name], capture_output=True,
                            text=True, timeout=10)
    return result.stdout.strip() not in ("", "not-found")


def service_status():
    if TEST_MODE:
        print(t('service status is not available in test mode'))
        return
    for svc in SERVICES + [s for s in OPTIONAL_SERVICES if unit_exists(s)]:
        result = subprocess.run(["systemctl", "is-active", svc],
                                capture_output=True, text=True)
        print(f"{svc:36} {result.stdout.strip() or 'unknown'}")


def restart_services():
    units = []
    own_stunnel = unit_exists("vps-autoscript-stunnel")
    for svc in SERVICES + OPTIONAL_SERVICES:
        if svc.endswith(".timer") or svc == "vps-autoscript-telegram":
            continue  # restarting the stack must not kill the bot asking
        if own_stunnel and svc in ("stunnel4", "stunnel"):
            # The package's legacy unit, left disabled by the installer:
            # starting it too puts a second stunnel on 445/777, the LSB
            # start times out after five minutes because our config is
            # foreground, and its orphan keeps the ports from our unit.
            continue
        if svc == WEB_PANEL_UNIT and not _unit_active(WEB_PANEL_UNIT):
            continue  # switched off: a stack restart
            # must never be what turns the panel on
        if unit_exists(svc):
            units.append(svc)
        elif svc in SERVICES and not TEST_MODE:
            print(t('skipping {p0}: unit not found', p0=svc))
    if TEST_MODE:
        print(t('restart skipped in test mode'))
        return
    if not units:
        die(t('no stack units found; is this the installed server?'))
    system_run(["systemctl", "restart", *units])
    print(t('restarted: ') + ", ".join(units))


def listening_ports(proc_root="/proc"):
    """{'tcp': {ports}, 'udp': {ports}} from /proc, no ss required."""
    found = {"tcp": set(), "udp": set()}
    for proto in ("tcp", "udp"):
        for suffix in ("", "6"):
            try:
                with open(f"{proc_root}/net/{proto}{suffix}",
                          encoding="utf-8") as fh:
                    rows = fh.read().splitlines()[1:]
            except OSError:
                continue
            for row in rows:
                fields = row.split()
                if len(fields) < 4:
                    continue
                if proto == "tcp" and fields[3] != "0A":  # LISTEN only
                    continue
                try:
                    found[proto].add(int(fields[1].rsplit(":", 1)[1], 16))
                except (ValueError, IndexError):
                    continue
    return found


def system_info_data(state):
    """Everything system_info prints, as values a panel can style.

    No CPU model: the terminal report never claimed one here, and a
    panel must not invent what the backend does not know.
    """
    os_release = {}
    try:
        with open("/etc/os-release", encoding="utf-8") as fh:
            for line in fh:
                if "=" in line:
                    key, value = line.rstrip("\n").split("=", 1)
                    os_release[key] = value.strip('"')
    except OSError:
        pass
    meminfo = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                key, _, rest = line.partition(":")
                meminfo[key] = int(rest.split()[0]) * 1024 if rest.split() else 0
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open("/proc/uptime", encoding="utf-8") as fh:
            uptime = datetime.timedelta(seconds=int(float(fh.read().split()[0])))
    except (OSError, ValueError, IndexError):
        uptime = "unknown"
    disk = shutil.disk_usage("/")
    ports = listening_ports()
    marker = installed_version()
    return {
        "domain": state["domain"],
        "version": marker["version"] if marker else None,
        "os": os_release.get("PRETTY_NAME", "unknown"),
        "kernel": os.uname().release, "machine": os.uname().machine,
        "ram_total": meminfo.get("MemTotal", 0) if meminfo else None,
        "ram_available": meminfo.get("MemAvailable", 0),
        "swap": meminfo.get("SwapTotal", 0),
        "disk_used": disk.used, "disk_total": disk.total,
        "disk_free": disk.free, "uptime": uptime,
        "load": os.getloadavg(), "cert_days": _cert_days(),
        "accounts": {"ssh": len(state["ssh"]), "xray": len(state["xray"]),
                     "hysteria": len(state.get("hysteria", [])),
                     "disabled": sum(
                         1 for a in state["xray"]
                         + state.get("hysteria", [])
                         if a.get("disabled"))},
        "tcp_listening": [p for p in EXPECTED_TCP_PORTS
                          if p in ports["tcp"]],
        "tcp_missing": [p for p in EXPECTED_TCP_PORTS
                        if p not in ports["tcp"]],
        "udp_listening": [p for p in (443, 1194, 8388, 10053)
                          if p in ports["udp"]],
        # 53 and the hopping range cannot be read off a socket list:
        # resolved owns a 53 of its own, and a redirect is no listener.
        "hysteria_unit": _unit_state(HYSTERIA_UNIT),
        "hysteria_udp443": 443 in ports["udp"],
        "udp53_unit": _unit_state(UDP53_UNIT),
        "dnstt_unit": _unit_state(DNSTT_UNIT),
        "dnstt_domain": (state["dnstt"]["domain"]
                         if state.get("dnstt", {}).get("enabled") else None),
        "hopping": _hopping_redirect(),
        "web_url": _web_panel_url(state),
        "web_configured": _web_panel_configured(),
        "web_unit": _unit_state(WEB_PANEL_UNIT),
        "web_port": WEB_PANEL_PORT,
        "web_listening": WEB_PANEL_PORT in ports["tcp"],
    }


def system_info(state):
    data = system_info_data(state)
    print(t('domain:  {p0}', p0=data['domain']))
    print(f"{BRAND_NAME} · {DISPLAY_NAME}")
    print(f"{t('Installed version')}: "
          f"{data['version'] or t('unknown')}")
    print(t('OS:      {p0}  kernel {p1}  {p2}', p0=data['os'], p1=data['kernel'], p2=data['machine']))
    if data["ram_total"] is not None:
        print(t('RAM:     {p0} total, {p1} available, swap {p2}', p0=format_bytes(data['ram_total']), p1=format_bytes(data['ram_available']), p2=format_bytes(data['swap'])))
    print(t('disk /:  {p0} used of {p1} ({p2} free)', p0=format_bytes(data['disk_used']), p1=format_bytes(data['disk_total']), p2=format_bytes(data['disk_free'])))
    print(t('uptime:  {p0}   load {p1}', p0=data['uptime'], p1=', '.join(f'{n:.2f}' for n in data['load'])))
    accounts = data["accounts"]
    print(t('accounts: {p0} ssh, {p1} xray, {p2} hysteria ({p3} disabled)', p0=accounts['ssh'], p1=accounts['xray'], p2=accounts['hysteria'], p3=accounts['disabled']))
    print(t('TCP listening: ') + (", ".join(str(p) for p in data["tcp_listening"])
                                         or t('none')))
    if data["tcp_missing"]:
        print(t('TCP expected but NOT listening: ')
              + ", ".join(str(p) for p in data["tcp_missing"]))
    print(t('UDP listening (ours): ')
          + (", ".join(str(p) for p in data["udp_listening"])
                       or t('none')))
    print(t('Hysteria2: unit {p0}, UDP 443 {p1}; UDP 53 multiplexer {p2}; DNSTT {p3}', p0=data['hysteria_unit'], p1='listening' if data['hysteria_udp443'] else t('not listening'), p2=data['udp53_unit'], p3=data['dnstt_unit'])
          + (t(' for {p0}', p0=data['dnstt_domain'])
             if data["dnstt_domain"] else ""))
    redirect = data["hopping"]
    print(t('port hopping 20000-30000 -> 443: ')
          + (t('redirect present') if redirect
             else t('not checked') if redirect is None
             else t('redirect MISSING')))
    print(t('web panel: {p0} ', p0=data['web_url'])
          + (t('unit {p0}, TCP {p1} ', p0=data['web_unit'], p1=data['web_port'])
             + (t('listening') if data["web_listening"]
                else t('not listening'))
             if data["web_configured"]
             else t('awaiting first-visit setup (menu 14 shows the code)')))
    if shutil.which("vnstat") and not TEST_MODE:
        try:
            result = subprocess.run(["vnstat", "--short"], capture_output=True,
                                    text=True, timeout=15)
            if result.stdout.strip():
                print("\nvnstat:\n" + result.stdout.strip())
        except (OSError, subprocess.TimeoutExpired):
            pass


# --------------------------------------------------------------------------
# Certificates and domain changes
# --------------------------------------------------------------------------

def _bundle_tls(domain):
    """Copy a certbot lineage to the stable paths HAProxy/nginx read."""
    live = f"/etc/letsencrypt/live/{domain}"
    cert, key = f"{live}/fullchain.pem", f"{live}/privkey.pem"
    for path in (cert, key):
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            die(t('certificate file {p0} is missing or empty; leaving the current TLS files alone', p0=path))
    with open(cert, encoding="utf-8") as fh:
        cert_text = fh.read()
    with open(key, encoding="utf-8") as fh:
        key_text = fh.read()
    atomic_write(f"{TLS_DIR}/fullchain.pem", cert_text, 0o644)
    atomic_write(f"{TLS_DIR}/privkey.pem", key_text, 0o600)
    # HAProxy wants certificate and key in one file, in that order.
    atomic_write(f"{TLS_DIR}/haproxy.pem",
                 cert_text.rstrip("\n") + "\n" + key_text, 0o600)


def refresh_tls(domain):
    """Installer's refresh script when it exists, our own bundle otherwise.

    The script is handed the domain both ways it might want it (argument
    and $DOMAIN, with the state file already updated). If it fails or
    leaves the stable files missing, bundle here rather than reload a
    proxy onto a half-written certificate.
    """
    if TEST_MODE:
        return
    if os.access(TLS_REFRESH, os.X_OK):
        env = {**os.environ, "DOMAIN": domain}
        result = subprocess.run([TLS_REFRESH, domain], env=env)
        stable = [f"{TLS_DIR}/{n}" for n in
                  ("fullchain.pem", "privkey.pem", "haproxy.pem")]
        if result.returncode == 0 and all(
                os.path.isfile(p) and os.path.getsize(p) for p in stable):
            return
        print(t('{p0} did not produce a usable bundle; bundling the certbot files directly', p0=TLS_REFRESH))
    _bundle_tls(domain)
    # The installer's script restarts an active panel itself; this
    # fallback owes the same, or the panel serves the old certificate
    # until somebody restarts it by hand. Active only, never a switch-on.
    if _unit_active(WEB_PANEL_UNIT):
        system_run(["systemctl", "restart", WEB_PANEL_UNIT], check=False)


def _reload_proxies():
    for svc in ("haproxy", "nginx"):
        if TEST_MODE or unit_exists(svc):
            result = system_run(["systemctl", "reload", svc], check=False)
            if result.returncode != 0:
                system_run(["systemctl", "restart", svc])


def cert_renew(state):
    system_run(["certbot", "renew", "--non-interactive"])
    refresh_tls(state["domain"])
    _reload_proxies()
    print(t('certificate for {p0} checked/renewed, stable TLS bundle refreshed, proxies reloaded', p0=state['domain']))


def server_ipv4():
    """Source IPv4 of the default route. A UDP connect sends no packets."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 53))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def _replace_domain_in_configs(old, new):
    """Fix the domain where our own proxy configs spell it out.

    Only known vps-autoscript config paths (plus HAProxy's, and then only
    when it carries our marker), and only the exact old domain string.
    """
    candidates = ["/etc/nginx/sites-available/vps-autoscript",
                  "/etc/nginx/conf.d/vps-autoscript.conf",
                  "/etc/haproxy/haproxy.cfg",
                  f"{ETC_DIR}/haproxy.cfg", f"{ETC_DIR}/nginx.conf",
                  f"{ETC_DIR}/openvpn-dns.json"]
    changed = []
    for path in candidates:
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            continue
        if "vps-autoscript" not in text and "vps-autoscript" not in path:
            continue
        if old in text:
            atomic_write(path, text.replace(old, new),
                         os.stat(path).st_mode & 0o777)
            changed.append(path)
    return changed


def _update_ovpn_remotes(new):
    roots = [f"{ETC_DIR}/clients"]
    try:
        with open(DOWNLOAD_TOKEN_PATH, encoding="utf-8") as fh:
            token = fh.read().strip()
    except OSError:
        token = ""
    if re.fullmatch(r"[A-Za-z0-9_-]+", token or ""):
        roots.append(f"{WEBROOT}/clients-{token}")
    changed = []
    for root in roots:
        try:
            names = os.listdir(root)
        except OSError:
            continue
        for name in names:
            if not name.endswith(".ovpn"):
                continue
            path = os.path.join(root, name)
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except OSError:
                continue
            updated = re.sub(r"(?m)^remote\s+\S+(\s+\d+.*)$",
                             rf"remote {new}\1", text)
            if updated != text:
                atomic_write(path, updated, os.stat(path).st_mode & 0o777)
                changed.append(path)
    return changed



_CERTBOT_KEY_ARGS = None


def _certbot_key_args():
    """ECDSA request args only where certbot knows --key-type (1.10+).

    Debian 10 (0.31) and Ubuntu 20.04 (0.40) reject the flag, so there
    issuance falls back to certbot's RSA default instead of failing."""
    global _CERTBOT_KEY_ARGS
    if _CERTBOT_KEY_ARGS is None:
        args = []
        try:
            result = subprocess.run(["certbot", "--help", "all"],
                                    capture_output=True, text=True,
                                    timeout=10)
            if "--key-type" in (result.stdout + result.stderr):
                args = ["--key-type", "ecdsa",
                        "--elliptic-curve", "secp384r1"]
        except (OSError, subprocess.TimeoutExpired):
            args = []
        _CERTBOT_KEY_ARGS = args
    return list(_CERTBOT_KEY_ARGS)




def check_new_domain(state, new, skip_dns_check=False):
    """The one new-domain validator: panels check before confirming,
    change_domain checks again inside the job."""
    if not DOMAIN_RE.match(new or ""):
        die(t('that does not look like a domain: {p0}', p0=new))
    old = state["domain"]
    if new == old:
        die(t('the domain is already {p0}', p0=new))
    if not skip_dns_check and not TEST_MODE:
        try:
            records = sorted({info[4][0] for info in socket.getaddrinfo(
                new, None, socket.AF_INET, socket.SOCK_STREAM)})
        except OSError as exc:
            die(t('DNS lookup for {p0} failed ({p1}); fix the A record or use --skip-dns-check', p0=new, p1=exc))
        mine = server_ipv4()
        if mine and mine not in records:
            die(t('DNS A record for {p0} is {p1}, not this server ({p2}). Fix DNS and let it propagate, or use --skip-dns-check if the server is behind NAT and you know better. TLS issuance will fail until DNS is right', p0=new, p1=', '.join(records) or 'none', p2=mine))
    return old


def change_domain(state, new, skip_dns_check=False, email=None):
    old = check_new_domain(state, new, skip_dns_check)
    cmd = ["certbot", "certonly", "--webroot", "-w", WEBROOT, "-d", new,
           "--cert-name", new, "--non-interactive", "--agree-tos",
           ] + _certbot_key_args()
    cmd += ["--email", email] if email else ["--register-unsafely-without-email"]
    system_run(cmd)
    # Certificate in hand before anything is repointed: a failed issuance
    # above leaves the old domain fully working.
    state["domain"] = new
    save_state(state)
    refresh_tls(new)
    for path in _replace_domain_in_configs(old, new):
        print(t('updated domain in {p0}', p0=path))
    for path in _update_ovpn_remotes(new):
        print(t('updated OpenVPN remote in {p0}', p0=path))
    if not TEST_MODE:
        if shutil.which("nginx"):
            subprocess.run(["nginx", "-t"], check=True)
        if shutil.which("haproxy") and os.path.isfile("/etc/haproxy/haproxy.cfg"):
            subprocess.run(["haproxy", "-c", "-f", "/etc/haproxy/haproxy.cfg"],
                           check=True)
    _reload_proxies()
    if TEST_MODE or unit_exists(OPENVPN_DNS_UNIT):
        system_run(["systemctl", "restart", OPENVPN_DNS_UNIT],
                   check=False)
    render_xray(state)
    # After the TLS bundle: Hysteria reads the same two files, and its
    # links carry the new domain as address and default SNI. A DNSTT zone
    # under the old domain is DNS the operator owns, so it is left alone
    # and said out loud below rather than silently repointed.
    render_hysteria(state)
    if state.get("dnstt", {}).get("domain"):
        print(t('DNSTT is still delegated as {p0}; run menu dnstt setup if that zone should move too', p0=state['dnstt']['domain']))
    print(t('domain changed {p0} -> {p1}; every client link changes with it, so reissue them from: menu list', p0=old, p1=new))


# --------------------------------------------------------------------------
# Backup and restore
# --------------------------------------------------------------------------

def _shadow_hashes(names):
    """Password hashes for our tunnel users only. Never printed anywhere."""
    hashes = {}
    try:
        with open(SHADOW_PATH, encoding="utf-8") as fh:
            for line in fh:
                fields = line.rstrip("\n").split(":")
                if len(fields) > 1 and fields[0] in names and fields[1] not in (
                        "", "*", "!", "x"):
                    hashes[fields[0]] = fields[1]
    except OSError:
        pass
    return hashes


def _read_text(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read() or None
    except OSError:
        return None


def backup(state, path=None):
    if not path:
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        path = f"/root/vps-autoscript-backup-{stamp}.json"
    token = None
    try:
        with open(DOWNLOAD_TOKEN_PATH, encoding="utf-8") as fh:
            token = fh.read().strip() or None
    except OSError:
        pass
    payload = {
        "format": "vps-autoscript-backup", "version": 2,
        "created": datetime.datetime.now().isoformat(timespec="seconds"),
        "state": state,
        "ssh_password_hashes": _shadow_hashes(
            {a["name"] for a in state["ssh"]}),
        "download_token": token,
        # Hysteria accounts and the stats secret are in the state above.
        # The DNSTT keypair is not, and losing it would change the public
        # key every client holds, so both files travel in this 0600 file.
        "dnstt_keys": {name: _read_text(f"{DNSTT_DIR}/{name}")
                       for name in ("server.key", "server.pub")
                       if _read_text(f"{DNSTT_DIR}/{name}")},
        "banner": {"enabled": read_banner()[0], "text": read_banner()[1]},
    }
    # 0600 from the first byte (atomic_write chmods before the rename):
    # this file holds every account secret and SSH password hash.
    atomic_write(path, json.dumps(payload, indent=2) + "\n", 0o600)
    print(t('backup written to {p0} (mode 0600): {p1} ssh account(s), {p2} xray account(s), {p3} hysteria account(s), {p4} password hash(es), DNSTT keys {p5}, download token {p6}', p0=path, p1=len(state['ssh']), p2=len(state['xray']), p3=len(state.get('hysteria', [])), p4=len(payload['ssh_password_hashes']), p5='included' if payload['dnstt_keys'] else 'absent', p6='included' if token else 'absent'))
    print(t('it does not hold the TLS certificate or the OpenVPN PKI; a restore onto a new box still needs install.sh run first'))
    return path


def restore(path):
    try:
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
    except OSError as exc:
        die(t('cannot read {p0}: {p1}', p0=path, p1=exc))
    except json.JSONDecodeError as exc:
        die(t('{p0} is not valid JSON: {p1}', p0=path, p1=exc))
    if payload.get("format") != "vps-autoscript-backup" or "state" not in payload:
        die(t('{p0} is not a vps-autoscript backup', p0=path))
    state = migrate_state(payload["state"])
    if not DOMAIN_RE.match(state.get("domain", "")):
        die(t('backup has no usable domain'))
    hashes = payload.get("ssh_password_hashes") or {}
    # Validate everything before touching a single system user.
    for acct in state["ssh"]:
        check_name(acct["name"])
        if acct["name"] == "root":
            die(t('backup tries to manage root; refusing it'))
        datetime.date.fromisoformat(acct["expiry"])
        if not TEST_MODE:
            try:
                if pwd.getpwnam(acct["name"]).pw_uid < 1000:
                    die(t('{p0} is a system user on this box; refusing to overwrite it', p0=acct['name']))
            except KeyError:
                pass
    for acct in state["xray"]:
        if acct["protocol"] not in PROTOCOLS:
            die(t('backup has a non-Xray protocol in its xray accounts: {p0}', p0=acct['protocol']))
        check_name(acct["name"])
        datetime.date.fromisoformat(acct["expiry"])
    seen = set()
    for acct in state.get("hysteria", []):
        check_name(acct["name"])
        datetime.date.fromisoformat(acct["expiry"])
        if not isinstance(acct.get("secret"), str) or not acct["secret"]:
            die(t('hysteria account {p0} has no password', p0=acct['name']))
        if acct["name"] in seen:
            die(t('backup has two hysteria accounts called {p0}; one would silently win in the rendered config', p0=acct['name']))
        seen.add(acct["name"])
    dnstt_keys = payload.get("dnstt_keys") or {}
    if not isinstance(dnstt_keys, dict) or not all(
            isinstance(v, str) and v for v in dnstt_keys.values()):
        die(t('backup DNSTT keys are not text'))
    if bool(dnstt_keys.get("server.key")) != bool(dnstt_keys.get("server.pub")):
        die(t('backup holds only half a DNSTT keypair'))
    info = state.get("dnstt", {})
    if info.get("enabled"):
        if not DOMAIN_RE.match(info.get("domain", "")):
            die(t('backup enables DNSTT without a usable domain'))
        if not dnstt_keys and not os.path.isfile(f"{DNSTT_DIR}/server.key"):
            die(t('backup enables DNSTT but carries no keypair and this server has none; restore it with DNSTT disabled, then run menu dnstt setup'))
    if not TEST_MODE:
        system_run(["groupadd", "-f", "vps-tunnel"], check=False)
    restored, passwordless = [], []
    for acct in state["ssh"]:
        name = acct["name"]
        exists = False
        if not TEST_MODE:
            try:
                pwd.getpwnam(name)
                exists = True
            except KeyError:
                pass
        if exists:
            system_run(["usermod", "-s", "/bin/false", "-e", acct["expiry"],
                        "-a", "-G", "vps-tunnel", name])
        else:
            system_run(["useradd", "-M", "-N", "-s", "/bin/false",
                        "-e", acct["expiry"], "-G", "vps-tunnel", name])
        if hashes.get(name):
            system_run(["chpasswd", "-e"], input=f"{name}:{hashes[name]}\n",
                       text=True)
            restored.append(name)
        else:
            passwordless.append(name)
    if payload.get("download_token"):
        atomic_write(DOWNLOAD_TOKEN_PATH, payload["download_token"] + "\n",
                     0o600)
    if isinstance(payload.get("banner"), dict) and payload["banner"].get("text"):
        set_banner(payload["banner"]["text"])
        if not payload["banner"].get("enabled", True):
            banner_action("disable")
    save_state(state)
    render_xray(state)
    render_hysteria(state)
    if dnstt_keys:
        os.makedirs(DNSTT_DIR, exist_ok=True)
        os.chmod(DNSTT_DIR, 0o700)
        atomic_write(f"{DNSTT_DIR}/server.key", dnstt_keys["server.key"],
                     0o600)
        atomic_write(f"{DNSTT_DIR}/server.pub", dnstt_keys["server.pub"],
                     0o644)
    if info.get("domain") or dnstt_keys:
        if info.get("enabled"):
            # The saved MTU too, and a restart rather than enable
            # --now: a unit already running the old domain or MTU
            # would otherwise keep them until the next reboot.
            _write_dnstt_env(info["domain"], dnstt_mtu(state))
            _write_udp53(info["domain"], required=False)
            if not TEST_MODE and unit_exists(DNSTT_UNIT):
                system_run(["systemctl", "enable", DNSTT_UNIT],
                           check=False)
                system_run(["systemctl", "restart", DNSTT_UNIT],
                           check=False)
        else:
            try:
                os.unlink(DNSTT_ENV)
            except OSError:
                pass
            _write_udp53("", required=False)
        _restart_present(UDP53_UNIT)
    print(t('restored {p0}: {p1} ssh account(s) ({p2} with their old password), {p3} xray account(s), {p4} hysteria account(s)', p0=state['domain'], p1=len(state['ssh']), p2=len(restored), p3=len(state['xray']), p4=len(state.get('hysteria', [])))
          + (t(', DNSTT {p0}', p0=info['domain']) if info.get("enabled") else ""))
    if passwordless:
        print(t('no password hash in the backup, so these SSH accounts cannot log in until recreated: ') + ", ".join(passwordless))
    return state


# --------------------------------------------------------------------------
# Auto reboot, Telegram setup, uninstall
# --------------------------------------------------------------------------

# Auto reboot is an elapsed-time interval, never a fixed clock time.
# OnCalendar= cannot express "every 30 days" (day-of-month steps reset
# every month), and OnBootSec= would fire at once when switched on after
# the interval had already passed since boot. OnActiveSec= is relative
# to the timer starting: choosing an interval schedules the first reboot
# one full interval from now, and at every boot the enabled timer starts
# again, so the next reboot is one full interval of uptime later. A
# manual reboot therefore resets the countdown. Persistent= is not used:
# it only applies to calendar timers, and a missed calendar reboot must
# not fire the moment a box comes back. The VPS timezone changes no
# interval; it is what every panel displays the server and next-reboot
# times in. This file owns both units dynamically -- the installer only
# calls "auto-reboot ensure", so a rerun can never overwrite the choice
# stored in AUTO_REBOOT_PATH with a default.
AUTO_REBOOT_TIMER = "vps-autoscript-reboot.timer"
AUTO_REBOOT_SERVICE = "vps-autoscript-reboot.service"
AUTO_REBOOT_INTERVALS = {
    "6h": {"seconds": 6 * 60 * 60, "label": "Every 6 hours"},
    "12h": {"seconds": 12 * 60 * 60, "label": "Every 12 hours"},
    "24h": {"seconds": 24 * 60 * 60, "label": "Every 24 hours"},
    "30d": {"seconds": 30 * 24 * 60 * 60, "label": "Every 30 days"},
}


def _auto_reboot_options():
    return [{"value": value, "label": t(spec["label"]),
             "seconds": spec["seconds"]}
            for value, spec in AUTO_REBOOT_INTERVALS.items()]


def _normalize_auto_reboot(interval):
    if interval is None:
        return None
    value = str(interval).strip().lower().replace(" ", "")
    if value in ("", "off", "none", "disable", "disabled"):
        return None
    value = {"6hours": "6h", "12hours": "12h", "24hours": "24h",
             "1d": "24h", "30days": "30d"}.get(value, value)
    if value not in AUTO_REBOOT_INTERVALS:
        die(t('auto reboot interval must be 6h, 12h, 24h, 30d or off'))
    return value


def _valid_timezone(name):
    name = str(name or "").strip()
    if name.startswith("/") or not re.fullmatch(r"[A-Za-z0-9_+\-/]+", name):
        return None
    if zoneinfo is not None:
        try:
            zoneinfo.ZoneInfo(name)
        except (KeyError, ValueError, OSError):
            return None
    elif not os.path.isfile(os.path.join("/usr/share/zoneinfo", name)):
        # Python 3.7/3.8 has no zoneinfo module; the tzdata file the
        # name points at is the same proof. The regex above allows no
        # dots, so this cannot walk out of the zoneinfo directory.
        return None
    return name


def vps_timezone():
    """The VPS's own default timezone name, e.g. Africa/Lagos.

    timedatectl first (systemd's answer), then the /etc/localtime
    symlink, then /etc/timezone; $TZ is deliberately ignored, because
    one shell or service environment is not the server's timezone."""
    if not TEST_MODE and shutil.which("timedatectl"):
        try:
            result = subprocess.run(
                ["timedatectl", "show", "--property=Timezone", "--value"],
                capture_output=True, text=True, timeout=5)
            if result.returncode == 0 and _valid_timezone(result.stdout):
                return _valid_timezone(result.stdout)
        except (OSError, subprocess.TimeoutExpired):
            pass
    try:
        link = os.readlink(LOCALTIME_PATH)
    except OSError:
        link = ""
    if "zoneinfo/" in link:
        name = _valid_timezone(link.split("zoneinfo/", 1)[1])
        if name:
            return name
    try:
        with open(TIMEZONE_PATH, encoding="utf-8") as fh:
            name = _valid_timezone(fh.read())
        if name:
            return name
    except OSError:
        pass
    return "Etc/UTC"


def _auto_reboot_query():
    """systemd's real timer state. next_us comes from list-timers, the
    same schedule `systemctl list-timers` shows the operator -- never a
    next time calculated here and hoped to match. None means unknown
    (test mode or systemctl would not answer)."""
    query = {"active": None, "enabled": None, "next_us": None}
    if TEST_MODE or not shutil.which("systemctl"):
        return query
    try:
        result = subprocess.run(
            ["systemctl", "show",
             "--property=LoadState,ActiveState,UnitFileState",
             AUTO_REBOOT_TIMER],
            capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return query
    props = dict(line.split("=", 1) for line in result.stdout.splitlines()
                 if "=" in line)
    if props.get("LoadState") == "not-found":
        return {"active": False, "enabled": False, "next_us": None}
    if "ActiveState" in props:
        query["active"] = props["ActiveState"] == "active"
        query["enabled"] = props.get("UnitFileState") in (
            "enabled", "enabled-runtime")
    try:
        result = subprocess.run(
            ["systemctl", "list-timers", "--all", "--no-pager",
             "--output=json", AUTO_REBOOT_TIMER],
            capture_output=True, text=True, timeout=10)
        rows = json.loads(result.stdout or "[]")
        for row in rows if isinstance(rows, list) else ():
            if isinstance(row, dict) and row.get("unit") == AUTO_REBOOT_TIMER:
                nxt = row.get("next")
                if isinstance(nxt, str) and nxt.isdigit():
                    nxt = int(nxt)
                if (isinstance(nxt, (int, float))
                        and not isinstance(nxt, bool) and nxt > 0):
                    query["next_us"] = int(nxt)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    if query["next_us"] is None:
        # Old systemd (Debian 10/11, Ubuntu 20.04) has no JSON
        # list-timers; NextElapseUSecRealtime is the same schedule in
        # the plain property form those versions do answer.
        try:
            result = subprocess.run(
                ["systemctl", "show",
                 "--property=NextElapseUSecRealtime", AUTO_REBOOT_TIMER],
                capture_output=True, text=True, timeout=10)
            for line in result.stdout.splitlines():
                _key, _eq, value = line.partition("=")
                if value.strip().isdigit() and int(value.strip()) > 0:
                    query["next_us"] = int(value.strip())
        except (OSError, subprocess.TimeoutExpired):
            pass
    return query


def _read_auto_reboot_state():
    """(interval-or-None, state-file-exists). A corrupt file is an error,
    never quietly read as off while a timer may be about to fire."""
    try:
        with open(AUTO_REBOOT_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return None, False
    except (OSError, ValueError) as exc:
        die(t('{p0} is not readable JSON: {p1}', p0=AUTO_REBOOT_PATH, p1=exc))
    if not isinstance(data, dict) or "interval" not in data:
        die(t('{p0} holds no interval; fix or delete it', p0=AUTO_REBOOT_PATH))
    try:
        return _normalize_auto_reboot(data["interval"]), True
    except ManageError as exc:
        die(f"{AUTO_REBOOT_PATH}: {exc}")


def _auto_reboot_configured(query):
    """(interval, legacy, state-exists). With no state file, a timer
    that is actually enabled or active is read back: the old fixed-time
    daily timer counts as legacy 24h until ensure migrates it."""
    interval, exists = _read_auto_reboot_state()
    if exists or not (query["active"] or query["enabled"]):
        return interval, False, exists
    text = ""
    for path in (f"{SYSTEMD_DIR}/{AUTO_REBOOT_TIMER}",
                 f"{SYSTEMD_DIR}/{AUTO_REBOOT_TIMER}.d/override.conf"):
        try:
            with open(path, encoding="utf-8") as fh:
                text += fh.read()
        except OSError:
            pass
    match = re.search(r"(?m)^OnActiveSec=(6h|12h|24h|30d)\s*$", text)
    if match:
        return match.group(1), False, False
    if re.search(r"(?m)^OnCalendar=\S", text):
        return "24h", True, False
    return None, False, False


def _auto_reboot_countdown(seconds):
    seconds = max(0, int(seconds))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return t('{p0}d {p1}h {p2}m', p0=days, p1=hours, p2=minutes)
    if hours:
        return t('{p0}h {p1}m', p0=hours, p1=minutes)
    if minutes:
        return t('{p0}m {p1}s', p0=minutes, p1=secs)
    return f"{secs}s"


def _auto_reboot_display(moment):
    return f"{moment:%a %d %b %Y · %H:%M %Z}"


def auto_reboot_status():
    """The one auto-reboot status every panel shows.

    Returns a dict: enabled (bool, the stored choice), interval
    ("6h"/"12h"/"24h"/"30d" or None), interval_seconds (int or None),
    interval_label ("Every 6 hours" ... or "Off"), timezone (the VPS
    default, e.g. "Africa/Lagos"), now / next_reboot (ISO 8601 with
    offset in that timezone; next_reboot None when systemd has no run
    scheduled), now_display / next_reboot_display (human, same
    timezone), seconds_remaining (int or None), countdown ("5h 59m"
    or None), timer_active / timer_enabled (bool, or None when
    systemctl cannot be asked), legacy (old daily timer, not yet
    migrated), warning (str or None -- show it when set), and options
    ([{"value", "label", "seconds"}, ...] for the four intervals)."""
    query = _auto_reboot_query()
    interval, legacy, exists = _auto_reboot_configured(query)
    tz_name = vps_timezone()
    # tz_name is always the VPS system timezone, so on Python 3.7/3.8
    # (no zoneinfo module) the system local tzinfo is that same zone;
    # the Etc/UTC fallback name means it could not be determined, so
    # UTC is the honest display zone there.
    if zoneinfo is not None:
        tz = zoneinfo.ZoneInfo(tz_name)
    elif tz_name == "Etc/UTC":
        tz = datetime.timezone.utc
    else:
        tz = datetime.datetime.now().astimezone().tzinfo
    now = datetime.datetime.now(tz)
    nxt = (datetime.datetime.fromtimestamp(query["next_us"] / 1e6, tz)
           if query["next_us"] else None)
    remaining = (max(0, int(round((nxt - now).total_seconds())))
                 if nxt else None)
    warning = None
    if legacy:
        warning = (t('legacy fixed-time daily reboot timer; choose an interval to migrate it'))
    elif interval and not exists:
        warning = t('state file missing; interval read from the timer')
    elif interval and query["active"] is False:
        warning = (t('timer is not active; choose the interval again to schedule it'))
    elif interval and query["active"] and nxt is None:
        warning = (t('timer has no next run; choose the interval again to schedule it'))
    elif interval and query["enabled"] is False:
        warning = t('timer is not enabled for boot; choose the interval again')
    elif not interval and query["active"]:
        warning = (t('timer is active although auto reboot is off; disable it again'))
    spec = AUTO_REBOOT_INTERVALS.get(interval)
    return {
        "enabled": interval is not None,
        "interval": interval,
        "interval_seconds": spec["seconds"] if spec else None,
        "interval_label": t(spec["label"]) if spec else t('Off'),
        "timezone": tz_name,
        "now": now.isoformat(timespec="seconds"),
        "now_display": _auto_reboot_display(now),
        "next_reboot": nxt.isoformat(timespec="seconds") if nxt else None,
        "next_reboot_display": _auto_reboot_display(nxt) if nxt else None,
        "seconds_remaining": remaining,
        "countdown": (_auto_reboot_countdown(remaining)
                      if remaining is not None else None),
        "timer_active": query["active"],
        "timer_enabled": query["enabled"],
        "legacy": legacy,
        "warning": warning,
        "options": _auto_reboot_options(),
    }


def _auto_reboot_units(interval):
    spec = AUTO_REBOOT_INTERVALS[interval]
    return {
        f"{SYSTEMD_DIR}/{AUTO_REBOOT_SERVICE}": (
            "[Unit]\n"
            "Description=Auto reboot (vps-autoscript)\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "ExecStart=/usr/bin/systemctl reboot\n"),
        f"{SYSTEMD_DIR}/{AUTO_REBOOT_TIMER}": (
            "[Unit]\n"
            f"Description=Auto reboot {spec['label'].lower()} "
            "(vps-autoscript)\n\n"
            "[Timer]\n"
            f"OnActiveSec={interval}\n"
            "AccuracySec=1s\n"
            f"Unit={AUTO_REBOOT_SERVICE}\n\n"
            "[Install]\n"
            "WantedBy=timers.target\n"),
    }


def _auto_reboot_systemctl(*args, check=True):
    result = system_run(["systemctl", *args], check=False,
                        capture_output=True, text=True)
    if check and result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        die(t('systemctl {p0} failed', p0=' '.join(args))
            + (f": {detail}" if detail else f" ({result.returncode})"))
    return result


def _write_auto_reboot_state(interval):
    atomic_write(AUTO_REBOOT_PATH,
                 json.dumps({"interval": interval}, indent=2) + "\n", 0o600)


def _remove_auto_reboot_dropin():
    dropin = f"{SYSTEMD_DIR}/{AUTO_REBOOT_TIMER}.d"
    if os.path.isdir(dropin):
        shutil.rmtree(dropin)
        return True
    return False


def auto_reboot_set(interval=None):
    """Set auto reboot to "6h", "12h", "24h" or "30d", or off with
    None (also "off"). Enabling rewrites both units, reloads systemd,
    enables the timer for boot and restarts it, so the first reboot is
    one full interval from now and systemd's real next run is checked
    before success is claimed. Disabling stops and disables the timer
    and removes the units. Returns auto_reboot_status(); raises
    ManageError on a bad interval or a systemctl failure."""
    interval = _normalize_auto_reboot(interval)
    if interval is None:
        _auto_reboot_systemctl("disable", "--now", AUTO_REBOOT_TIMER,
                               check=False)
        removed = _remove_auto_reboot_dropin()
        for unit in (AUTO_REBOOT_TIMER, AUTO_REBOOT_SERVICE):
            try:
                os.unlink(f"{SYSTEMD_DIR}/{unit}")
                removed = True
            except FileNotFoundError:
                pass
        _write_auto_reboot_state(None)
        if removed:
            _auto_reboot_systemctl("daemon-reload")
        return auto_reboot_status()
    _write_auto_reboot_state(interval)
    _remove_auto_reboot_dropin()  # the old fixed-time override, if any
    for path, content in _auto_reboot_units(interval).items():
        atomic_write(path, content, 0o644)
    _auto_reboot_systemctl("daemon-reload")
    _auto_reboot_systemctl("enable", AUTO_REBOOT_TIMER)
    _auto_reboot_systemctl("restart", AUTO_REBOOT_TIMER)
    status = auto_reboot_status()
    if not TEST_MODE and (not status["timer_active"]
                          or not status["next_reboot"]):
        die(t('{p0} did not schedule a next run; see: systemctl status {p1}', p0=AUTO_REBOOT_TIMER, p1=AUTO_REBOOT_TIMER))
    return status


def auto_reboot_ensure():
    """Installer entry point. Fresh box: default off, written down, no
    units. Rerun: the stored choice is kept, and a healthy timer is
    left strictly alone so its countdown survives the rerun; only a
    missing, changed, inactive or unscheduled timer is re-applied
    (which starts a full interval). An enabled legacy daily timer is
    migrated to 24h, a disabled one removed. Returns the status."""
    query = _auto_reboot_query()
    interval, legacy, exists = _auto_reboot_configured(query)
    if interval is None:
        stray = (query["active"] or query["enabled"] or any(
            os.path.exists(f"{SYSTEMD_DIR}/{unit}")
            for unit in (AUTO_REBOOT_TIMER, AUTO_REBOOT_SERVICE)))
        if stray:
            return auto_reboot_set(None)
        if not exists:
            _write_auto_reboot_state(None)
        return auto_reboot_status()
    if legacy or not exists:
        return auto_reboot_set(interval)
    units_match = not os.path.isdir(f"{SYSTEMD_DIR}/{AUTO_REBOOT_TIMER}.d")
    for path, content in _auto_reboot_units(interval).items():
        try:
            with open(path, encoding="utf-8") as fh:
                units_match = units_match and fh.read() == content
        except OSError:
            units_match = False
    if units_match and query["active"] and query["next_us"]:
        if not query["enabled"]:
            _auto_reboot_systemctl("enable", AUTO_REBOOT_TIMER)
        return auto_reboot_status()
    return auto_reboot_set(interval)


def auto_reboot_summary(status=None):
    """One line for the installer's final report."""
    status = status or auto_reboot_status()
    if not status["enabled"]:
        text = t('off (default; switch on in the menu)')
    else:
        text = f"{status['interval_label'].lower()} · {status['timezone']}"
        if status["next_reboot_display"]:
            text += (t(' · next {p0} (in {p1})', p0=status['next_reboot_display'], p1=status['countdown']))
    return text + (t(' · warning: {p0}', p0=status['warning'])
                   if status["warning"] else "")


def reboot_settings(action="status", time=None, interval=None):
    """CLI / terminal wrapper over auto_reboot_status/_set/_ensure.
    Actions: status, ensure (one summary line), 6h, 12h, 24h, 30d,
    enable (with interval), disable, off. Returns the status dict."""
    if time:
        die(t('the fixed-time daily reboot is gone; choose an interval: 6h, 12h, 24h or 30d'))
    action = str(action or "status").strip().lower()
    if action == "ensure":
        status = auto_reboot_ensure()
        print(auto_reboot_summary(status))
        return status
    if action in AUTO_REBOOT_INTERVALS:
        status = auto_reboot_set(action)
    elif action == "enable":
        if not interval:
            die(t('enable needs an interval: 6h, 12h, 24h or 30d'))
        status = auto_reboot_set(interval)
    elif action in ("disable", "off"):
        status = auto_reboot_set(None)
    elif action == "status":
        status = auto_reboot_status()
    else:
        die(t('auto-reboot takes status, 6h, 12h, 24h, 30d or off'))
    print(t('Auto reboot: {p0}', p0=status['interval_label']))
    print(t('Timezone:    {p0} (the VPS default)', p0=status['timezone']))
    print(t('Server time: {p0}', p0=status['now_display']))
    print(t('Next reboot: ') + (
        t('{p0} (in {p1})', p0=status['next_reboot_display'], p1=status['countdown'])
        if status["next_reboot_display"] else "—"))
    print(t('Counted from when the timer starts, then from each boot — not a fixed clock time; a manual reboot resets it.'))
    if status["warning"]:
        print(t('warning: {p0}', p0=status['warning']))
    return status



def setup_telegram(admins=None, token=None):
    # The token never comes from argv, where every local user could read it
    # out of the process list: environment, or a hidden prompt.
    token = token or os.environ.get("TELEGRAM_TOKEN") or getpass.getpass(
        "Telegram bot token (from @BotFather): ").strip()
    if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{20,}", token or ""):
        die(t('that does not look like a Telegram bot token'))
    if not admins:
        admins = input(t('admin Telegram user id(s), comma separated: '))
    ids = [part.strip() for part in str(admins).split(",") if part.strip()]
    if not ids or not all(part.isdigit() for part in ids):
        die(t('admin ids must be numeric Telegram user ids, comma separated'))
    atomic_write(TELEGRAM_ENV,
                 f"TELEGRAM_TOKEN={token}\n"
                 f"TELEGRAM_ADMINS={','.join(ids)}\n", 0o600)
    system_run(["systemctl", "enable", "--now", "vps-autoscript-telegram"])
    print(t('Telegram bot configured for {p0} admin(s), credentials in {p1} (0600), service enabled. Send the bot /help', p0=len(ids), p1=TELEGRAM_ENV))


# Paths this project owns outright. Shared package configs are handled
# separately below and only removed when they carry our marker.
OWN_PATHS = [
    "/etc/ssh/sshd_config.d/99-vps-autoscript.conf",
    "/etc/nginx/sites-available/vps-autoscript",
    "/etc/nginx/sites-enabled/vps-autoscript",
    "/etc/nginx/conf.d/vps-autoscript.conf",
    "/etc/nginx/vps-autoscript-ws.conf",
    "/etc/nginx/vps-autoscript-grpc.conf",
    "/etc/stunnel/vps-autoscript.conf",
    "/etc/fail2ban/jail.d/vps-autoscript.local",
    "/etc/sysctl.d/99-vps-autoscript.conf",
    "/etc/letsencrypt/renewal-hooks/deploy/vps-autoscript.sh",
    "/etc/openvpn/server/server-tcp.conf",
    "/etc/openvpn/server/server-udp.conf",
    "/var/log/vps-autoscript",
    "/var/log/vps-autoscript-install.log",
    "/usr/local/lib/vps-autoscript",
]
OUR_UNITS = ["ssh-ws", "ovpn-ws", PAYLOAD_UNIT, "vps-autoscript-nat",
             "vps-autoscript-stunnel", "vps-autoscript-telegram",
             "vps-autoscript-enforce.timer", "vps-autoscript-enforce",
             "vps-autoscript-prune.timer", "vps-autoscript-prune",
             "vps-autoscript-reboot.timer", "vps-autoscript-reboot",
             "vps-autoscript-udpgw@7100", "vps-autoscript-udpgw@7200",
             "vps-autoscript-udpgw@7300", "badvpn-udpgw@7100",
             "badvpn-udpgw@7200", "badvpn-udpgw@7300",
             "openvpn-server@server-tcp", "openvpn-server@server-udp",
             "vps-autoscript-backup.timer", "vps-autoscript-backup",
             "vps-autoscript-autobackup.timer", "danted", "haproxy", "xray",
             # Multiplexer first, so nothing is still routing to a daemon
             # that is going away. Their binaries and configs live under
             # /usr/local/lib/vps-autoscript and ETC_DIR, both removed
             # below.
             UDP53_UNIT, DNSTT_UNIT, HYSTERIA_UNIT, OPENVPN_DNS_UNIT,
             # Stopped and disabled here by name; its unit file then goes
             # with every other vps-autoscript* unit below, its code with
             # /usr/local/lib/vps-autoscript and its credentials with
             # ETC_DIR.
             WEB_PANEL_UNIT]


def _remove(path):
    """Remove one of our paths, refusing anything that looks like a system
    directory no matter how it got onto the list."""
    real = os.path.abspath(path)
    if real in ("/", "/etc", "/usr", "/usr/local", "/var", "/var/log",
                "/root", "/home") or len(real.split("/")) < 3:
        print(t('refusing to remove {p0}', p0=real))
        return
    if TEST_MODE:
        print(t('(test mode) would remove {p0}', p0=real))
        return
    if os.path.islink(real) or os.path.isfile(real):
        os.unlink(real)
    elif os.path.isdir(real):
        shutil.rmtree(real)
    else:
        return
    print(t('removed {p0}', p0=real))


def uninstall(state, yes=False):
    if not yes:
        die(t("uninstall deletes every account, the state file and this project's configs and units. Packages stay installed and root SSH is left alone. Re-run with --yes if that is what you want"))
    for unit in OUR_UNITS:
        if TEST_MODE or unit_exists(unit):
            system_run(["systemctl", "disable", "--now", unit], check=False)
    for acct in state["ssh"]:
        if acct["name"] != "root":
            system_run(["userdel", acct["name"]], check=False)
            print(t('removed tunnel user {p0}', p0=acct['name']))
    for name in os.listdir(SYSTEMD_DIR) if os.path.isdir(SYSTEMD_DIR) else ():
        if name.startswith(("vps-autoscript", "ssh-ws.", "ovpn-ws.",
                            "badvpn-udpgw")):
            _remove(os.path.join(SYSTEMD_DIR, name))
    # Our own SOCKS5 unit exists only where the distro has no Dante
    # (Debian 13); remove exactly that file, identified by what it
    # runs, never a distro unit at another path.
    try:
        with open(os.path.join(SYSTEMD_DIR, "danted.service"),
                  encoding="utf-8") as fh:
            if "socks5_proxy.py" in fh.read():
                _remove(os.path.join(SYSTEMD_DIR, "danted.service"))
    except OSError:
        pass
    # Our own Dropbear unit exists only where the distro packaged
    # none (before Debian 12); remove exactly that marked file.
    try:
        with open(os.path.join(SYSTEMD_DIR, "dropbear.service"),
                  encoding="utf-8") as fh:
            if "vps-autoscript: distro Dropbear" in fh.read():
                _remove(os.path.join(SYSTEMD_DIR, "dropbear.service"))
    except OSError:
        pass
    # OpenSSH before 8.2 (Debian 10) has no Include, so the installer
    # put its sshd block between markers in sshd_config itself; strip
    # exactly that block, leaving the rest of the file as found.
    try:
        with open("/etc/ssh/sshd_config", encoding="utf-8") as fh:
            lines = fh.read().splitlines(keepends=True)
        kept, skipping = [], False
        for line in lines:
            if line.rstrip("\n") == "# BEGIN vps-autoscript sshd":
                skipping = True
                continue
            if line.rstrip("\n") == "# END vps-autoscript sshd":
                skipping = False
                continue
            if not skipping:
                kept.append(line)
        if kept != lines and not TEST_MODE:
            with open("/etc/ssh/sshd_config", "w", encoding="utf-8") as fh:
                fh.writelines(kept)
            print("removed the vps-autoscript block from sshd_config")
    except OSError:
        pass
    # HAProxy's config is a package file the installer replaced; only take
    # it away when it is recognisably ours.
    try:
        with open("/etc/haproxy/haproxy.cfg", encoding="utf-8") as fh:
            if "vps-autoscript" in fh.read():
                _remove("/etc/haproxy/haproxy.cfg")
    except OSError:
        pass
    for path in OWN_PATHS + [XRAY_CONFIG, ETC_DIR]:
        _remove(path)
    menu = "/usr/local/sbin/menu"
    if os.path.islink(menu) and "vps-autoscript" in os.readlink(menu):
        _remove(menu)
    if not TEST_MODE and shutil.which("iptables"):
        # Best effort, and only our exact redirect: the installer's rule
        # may be absent, already gone, or spelled with an interface, and
        # none of that should stop an uninstall. UFW rules are left as
        # they are, as they always have been here, because a port the
        # operator opened themselves is not ours to close.
        redirects = (
            ["iptables", "-t", "nat", "-D", "PREROUTING", "-p", "udp",
             "-m", "addrtype", "--dst-type", "LOCAL",
             "--dport", "20000:30000", "-j", "REDIRECT",
             "--to-ports", "443"],
            # The broader spelling older installs used.
            ["iptables", "-t", "nat", "-D", "PREROUTING", "-p", "udp",
             "--dport", "20000:30000", "-j", "REDIRECT",
             "--to-ports", "443"])
        for rule in redirects:
            for _ in range(10):
                if subprocess.run(rule, capture_output=True).returncode:
                    break
                print(t('removed the UDP 20000:30000 -> 443 redirect'))
    system_run(["systemctl", "daemon-reload"], check=False)
    if not TEST_MODE and shutil.which("sshd"):
        # Our drop-in is gone; prove the remaining config is valid before
        # reloading, so root SSH can never be the casualty of an uninstall.
        if subprocess.run(["sshd", "-t"]).returncode == 0:
            # Socket mode needs the socket restarted to drop our extra
            # ports (daemon-reload above already reran the generator);
            # a service reload alone would leave 2222/2223 listening.
            socket = subprocess.run(
                ["systemctl", "is-enabled", "--quiet", "ssh.socket"],
                capture_output=True).returncode == 0
            system_run(["systemctl", "restart", "ssh.socket"] if socket
                       else ["systemctl", "reload", "ssh"], check=False)
        else:
            print(t('sshd -t failed without our drop-in, so SSH was NOT reloaded; fix /etc/ssh/sshd_config before you log out'))
    print(t('unified-vps-panel removed. Packages (nginx, HAProxy, Xray, OpenVPN, Dropbear and the rest), the TLS certificate under /etc/letsencrypt and any backups were left in place on purpose'))


# --------------------------------------------------------------------------
# Operator extras: limits, bandwidth, housekeeping, bot, DNS, updates
# --------------------------------------------------------------------------

def check_limit_report(state, kind=None):
    """Usage against quota and IP/session limit for every account."""
    rows = []
    if kind in (None, "ssh"):
        sessions = ssh_sessions()
        for acct in state["ssh"]:
            rows.append(t('ssh          {p0}  {p1}  {p2} session(s)', p0=acct['name'], p1=_quota_text(acct), p2=len(sessions.get(acct['name'], ())))
                        + (f" of {acct['ip_limit']}" if acct["ip_limit"]
                           else t(' (no session limit)'))
                        + f"  expires {acct['expiry']}"
                        + (t("  DISABLED") if acct["disabled"] else ""))
    for acct in state["xray"]:
        if kind and acct["protocol"] != kind:
            continue
        quota = _quota_text(acct)
        rows.append(f"{acct['protocol']:<12} {acct['name']}  {quota}  "
                    + (t('limit {p0} IP(s)  ', p0=acct['ip_limit'])
                       if acct["ip_limit"] else "")
                    + f"expires {acct['expiry']}"
                    + (t('  DISABLED ({p0})', p0=acct['disabled_reason'])
                       if acct["disabled"] else ""))
    if kind in (None, "hysteria") and state.get("hysteria"):
        devices = _hysteria_devices(state)
        for acct in state["hysteria"]:
            quota = _quota_text(acct)
            rows.append(f"{'hysteria':<12} {acct['name']}  {quota}  "
                        + (f"{devices.get(acct['name'], 0)} device(s)  "
                           if devices is not None else "")
                        + (t('limit {p0} device(s)  ', p0=acct['ip_limit'])
                           if acct["ip_limit"] else "")
                        + f"expires {acct['expiry']}"
                        + (t('  DISABLED ({p0})', p0=acct['disabled_reason'])
                           if acct["disabled"] else ""))
    print("\n".join(rows) if rows else t('no accounts'))


def expired_report(state, within_days=3):
    today = datetime.date.today()
    found = False
    for kind, pool in (("ssh", state["ssh"]), (None, state["xray"]),
                       ("hysteria", state.get("hysteria", []))):
        for acct in pool:
            expiry = datetime.date.fromisoformat(acct["expiry"])
            label = kind or acct["protocol"]
            if expiry < today:
                print(t('EXPIRED   {p0} {p1}  {p2}', p0=f"{label:<12}", p1=acct['name'], p2=acct['expiry']))
                found = True
            elif expiry <= today + datetime.timedelta(days=within_days):
                print(t('soon      {p0} {p1}  {p2} ({p3} day(s) left)', p0=f"{label:<12}", p1=acct['name'], p2=acct['expiry'], p3=(expiry - today).days))
                found = True
    if not found:
        print(t('nothing expired, nothing expiring within {p0} days', p0=within_days))


PORT_TABLE = [
    ("tcp", "22/2222/2223", "OpenSSH"), ("tcp", "109/143", "Dropbear"),
    ("tcp", "445/777", "SSH over SSL (stunnel)"),
    ("tcp", "443/8443/2096/2087",
     "HAProxy TLS: WS/payload to SSH; gRPC on 443 only"),
    ("tcp", "80/8080/8880", "HAProxy HTTP: WS/payload/ACME; gRPC on 80 only"),
    ("tcp", "2053", "nginx gRPC TLS: vmess-grpc vless-grpc trojan-grpc"),
    ("tcp", "1080", "SOCKS5, SSH username/password"),
    ("tcp", "1081", "SOCKS4, userid username:password"),
    ("tcp", "3128", "HTTP proxy, SSH username/password"),
    ("tcp+udp", "1194", "OpenVPN"), ("tcp+udp", "8388", "Shadowsocks direct"),
    ("tcp", "127.0.0.1:7100/7200/7300", "udpgw gateway, TCP (through the tunnel)"),
    ("tcp", "127.0.0.1:10001-10007", "Xray WS and gRPC inbounds (loopback)"),
    ("tcp", "127.0.0.1:10008", "nginx gRPC behind HAProxy (loopback)"),
    ("tcp", "127.0.0.1:10012/10015", "OpenVPN-WS and SSH-WS proxies (loopback)"),
    ("tcp", "127.0.0.1:10016", "any-payload SSH/OpenVPN injector proxy (loopback)"),
    ("tcp", "127.0.0.1:10080", "nginx default site (loopback)"),
    ("tcp", "127.0.0.1:10085", "Xray stats API (loopback only)"),
    ("udp", "53", "UDP 53 multiplexer: Hysteria, plus DNSTT TXT if set up"),
    ("udp", "443", "Hysteria2 direct (QUIC)"),
    ("udp", "20000-30000", "Hysteria2 port hopping (iptables redirect)"),
    ("udp", "127.0.0.1:10053", "DNSTT server, upstream OpenSSH 2223 (loopback)"),
    ("tcp", "127.0.0.1:10014", "Hysteria stats API (loopback only)"),
    ("tcp", str(WEB_PANEL_PORT), "Web panel (HTTPS, owner password)"),
]


def _unit_active(unit):
    if TEST_MODE:
        return False
    return subprocess.run(["systemctl", "is-active", "--quiet", unit],
                          capture_output=True).returncode == 0


def _hopping_redirect():
    """True/False for the UDP 20000:30000 -> 443 redirect, None unchecked.

    A redirect range is not a listening socket, so scanning /proc for
    20000 and 30000 would be a fake check. The NAT table is the only
    place this can be seen, and it needs root and iptables.
    """
    if TEST_MODE or not shutil.which("iptables"):
        return None
    try:
        result = subprocess.run(["iptables", "-t", "nat", "-S", "PREROUTING"],
                                capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return any("20000:30000" in line and "REDIRECT" in line
               and "443" in line for line in result.stdout.splitlines())


def ports_status():
    """PORT_TABLE with evidence, for the terminal and panels alike.

    Each row keeps the terminal's exact mark, plus a level a panel can
    colour: green, amber, red, or None for optional/unchecked things
    (DNSTT off, a panel awaiting setup) that are not failures.
    """
    listening = listening_ports()
    rows = []
    for proto, ports, what in PORT_TABLE:
        numbers = [int(n) for n in re.findall(
            r"\b(\d{2,5})\b", ports.replace("127.0.0.1", "")) if int(n) > 20]
        up = [n for n in numbers
              if n in listening["tcp"] or n in listening["udp"]]
        if numbers and len(up) == len(numbers):
            mark, level = "up", "green"
        elif up:
            mark, level = t('partly up'), "amber"
        else:
            mark, level = t('not listening'), "red"
        if what.startswith("UDP 53 multiplexer"):
            # systemd-resolved holds 127.0.0.53:53 on every Ubuntu box, so
            # port 53 alone proves nothing; our unit has to be up too.
            ok = _unit_active(UDP53_UNIT) and 53 in listening["udp"]
            mark, level = ("up", "green") if ok else ("off", "red")
        elif what.startswith("Hysteria2 direct"):
            # UDP specifically: TCP 443 is HAProxy and always listening.
            ok = _unit_active(HYSTERIA_UNIT) and 443 in listening["udp"]
            mark, level = ("up", "green") if ok else ("off", "red")
        elif what.startswith("Hysteria2 port hopping"):
            redirect = _hopping_redirect()
            mark, level = ((t('redirect present'), "green") if redirect
                           else (t('not checked'), "amber")
                           if redirect is None
                           else (t('redirect MISSING'), "red"))
        elif what.startswith("DNSTT server"):
            mark, level = (("up", "green") if _unit_active(DNSTT_UNIT)
                           else ("off", None))
        elif what.startswith("Web panel"):
            # Awaiting setup still listens; disabled is not a failure.
            if _unit_active(WEB_PANEL_UNIT) \
                    and WEB_PANEL_PORT in listening["tcp"]:
                mark, level = "up", "green"
            elif _web_panel_configured():
                mark, level = "off", None
            else:
                mark, level = t('awaiting first-visit setup: menu 14'), None
        rows.append({"proto": proto, "ports": ports, "what": what,
                     "mark": mark, "level": level,
                     "loopback": "127.0.0.1" in ports})
    return rows


def ports_report():
    for row in ports_status():
        print(f"{row['proto']:<7} {row['ports']:<28} "
              f"{t(row['what'])}  [{row['mark']}]")


# --- The Ports menu: one saved incoming policy, UFW underneath --------
# Incoming only, TCP and UDP together, IPv4 and IPv6. Outgoing is
# always allowed and forwarding always ACCEPT: tunnels, updates and
# OpenVPN clients would break otherwise, so no choice here touches
# them. ports.json holds {"mode": "open"|"closed", "specific":
# {"3000": "open"|"closed"}}; a missing file is the fresh-install
# default, all open, and an invalid one is a clear error, never a
# silent reset to open. Specific ports are managed exceptions in
# either mode (a deny pair under all-open, an allow pair under
# script-only, and the redundant pair too, so the choice survives
# and is visible in UFW either way); open-all and close-all clear
# them. There is no ufw reset and no erasing of rules this script
# did not manage, beyond the exact contrary rule (same direction,
# port and protocol, opposite action) for a port it manages, which
# _apply_ports must delete or UFW would keep it and skip the managed
# rule: an operator's other explicit UFW rules can still override
# the default policy, before.rules and custom iptables can override
# more, and a rule identical to a managed one is indistinguishable
# from it, so deleting the managed rule deletes that copy too.
# fail2ban bans and the SOCKS limit DROP live in
# INPUT ahead of UFW and keep winning; internal backends stay
# loopback-bound in every mode.

def _invalid_ports_state():
    die(t('the ports setting in {p0} is invalid; fix that file by hand, nothing was changed', p0=PORTS_STATE_PATH))


def validate_specific_port(port):
    """One specific port, as an int, or die. Integers 1-65535 only:
    script ports (the TCP/UDP union, because a choice is a pair) and
    the Hysteria2 hopping range are refused, never quietly ignored."""
    if isinstance(port, bool):
        die(t('port must be a whole number from 1 to 65535'))
    if isinstance(port, str):
        text = port.strip()
        if not re.fullmatch(r"[0-9]+", text):
            die(t('port must be a whole number from 1 to 65535'))
        port = int(text)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        die(t('port must be a whole number from 1 to 65535'))
    if port in PUBLIC_TCP_PORTS or port in PUBLIC_UDP_PORTS:
        die(t('port {p0} is used by the script and cannot be changed here',
              p0=port))
    if HOPPING_PORTS[0] <= port <= HOPPING_PORTS[1]:
        die(t('ports 20000-30000 are Hysteria2 port hopping (UDP is redirected to 443) and cannot be changed here'))
    if 40000 <= port <= 40999:
        die(_db_t('ports 40000-40999 are the SOCKS5 UDP relay range and cannot be changed here'))
    return port


def ports_settings():
    """The saved choice. Missing is all open; anything unreadable or
    not exactly the documented shape is an error, so a typo can
    never silently reopen a box the owner closed."""
    try:
        with open(PORTS_STATE_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {"mode": "open", "specific": {}}
    except (OSError, ValueError):
        _invalid_ports_state()
    if (not isinstance(data, dict) or set(data) != {"mode", "specific"}
            or data["mode"] not in ("open", "closed")
            or not isinstance(data["specific"], dict)):
        _invalid_ports_state()
    specific = {}
    for key, value in data["specific"].items():
        if value not in ("open", "closed"):
            _invalid_ports_state()
        try:
            port = validate_specific_port(key)
        except ManageError:
            _invalid_ports_state()
        if str(port) in specific:
            _invalid_ports_state()
        specific[str(port)] = value
    return {"mode": data["mode"], "specific": specific}


def _save_ports_settings(settings):
    specific = {key: settings["specific"][key]
                for key in sorted(settings["specific"], key=int)}
    atomic_write(PORTS_STATE_PATH,
                 json.dumps({"mode": settings["mode"],
                             "specific": specific}, indent=2) + "\n",
                 0o600)


def ports_setting_lines(settings=None):
    """The status every surface shows, in the panel language."""
    settings = ports_settings() if settings is None else settings
    lines = [t('All ports open') if settings["mode"] == "open"
             else t('Script ports only')]
    for value, label in (("open", 'Specific opened'),
                         ("closed", 'Specific closed')):
        ports = sorted(int(p) for p, v in settings["specific"].items()
                       if v == value)
        lines.append(t(label) + ": "
                     + (", ".join(map(str, ports)) or t('none')))
    lines += [t('Outgoing open'), t(PORTS_NOTE)]
    return lines


def _ufw(*args, check=True):
    """One UFW command, mockable in tests and a no-op in test mode.
    LC_ALL=C, so status words are the ones parsed below in every
    panel language."""
    cmd = ["ufw", *args]
    if TEST_MODE:
        return subprocess.CompletedProcess(cmd, 0, "", "")
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=60,
            env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        die(t('UFW command failed: {p0}', p0=exc))
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        die(t('UFW command failed: {p0}',
              p0=detail[-300:] or " ".join(cmd)))
    return result


def _ufw_defaults_file():
    """IPV6=yes and forward ACCEPT in /etc/default/ufw, every other
    line left alone. Done before any rule, so rules are written for
    both families from the start."""
    try:
        with open(UFW_DEFAULT_PATH, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        if TEST_MODE:
            return
        die(t('UFW command failed: {p0}', p0=exc))
    for key, line in (("IPV6", "IPV6=yes"),
                      ("DEFAULT_FORWARD_POLICY",
                       'DEFAULT_FORWARD_POLICY="ACCEPT"')):
        if re.search(rf"(?m)^{key}=.*$", text):
            text = re.sub(rf"(?m)^{key}=.*$", line, text)
        else:
            text = text.rstrip("\n") + "\n" + line + "\n"
    atomic_write(UFW_DEFAULT_PATH, text, 0o644)


def _script_port_rules():
    return ([("allow", str(p), "tcp") for p in PUBLIC_TCP_PORTS]
            + [("allow", str(p), "udp") for p in PUBLIC_UDP_PORTS]
            + [("allow", "20000:30000", "udp"),
               ("allow", "40000:40999", "udp")])  # SOCKS5 UDP relay


def _specific_port_rules(specific):
    rules = []
    for key in sorted(specific, key=int):
        action = "allow" if specific[key] == "open" else "deny"
        rules += [(action, key, "tcp"), (action, key, "udp")]
    return rules


def _contrary_port_rules(rules):
    return [("deny" if action == "allow" else "allow", port, proto)
            for action, port, proto in rules]


def _add_port_rules(rules):
    # Prepended, so a managed choice wins over an operator rule
    # already in UFW's user chain. A rule UFW counts as the same one
    # is skipped where it stands, and live UFW counts the opposite
    # action for the same direction, port and protocol as the same
    # rule (see _apply_ports), so the caller deletes the exact
    # contrary rule before adding anything here.
    for action, port, proto in rules:
        _ufw("prepend", action, "in", f"{port}/{proto}")


def _delete_port_rules(rules):
    # The exact managed rule only; absent is fine (a fresh box, or
    # the operator already removed it), so no check.
    for action, port, proto in dict.fromkeys(rules):
        _ufw("--force", "delete", action, "in", f"{port}/{proto}",
             check=False)


def _apply_ports(old, new):
    """Make UFW match `new`, in an order that never locks the owner
    out and never briefly opens a closed box. Contrary rules go
    first, before any rule they oppose is added (below); closing
    then adds the script allows (and the specific pairs) before the
    default becomes deny, and opening puts the specific pairs in,
    flips the default to allow, and only then deletes the script
    allows. Specific pairs the new setting no longer carries go
    last either way, so a port closed on purpose is never opened on
    the way through, and unrelated operator rules are never touched.

    Contrary first is not a preference. Live UFW on Ubuntu 22.04
    (2026-12-16) treats allow and deny for the same direction, port
    and protocol as the same existing rule: prepending a deny where
    the allow stands prints "Skipping inserting existing rule" and
    keeps only the allow, so adding first and deleting the contrary
    rule afterwards left a flipped specific port with no rule at
    all, reachable under all-open and blocked under script-only.
    Deleting it first is safe: removing an allow on the way to a
    deny opens nothing, and removing a deny on the way to an allow
    opens only what the requested allow opens anyway. It runs on
    the installer's apply too, where old and new are the same
    setting but an operator's opposite rule may still stand, and in
    closed mode it covers the script ports, so an operator's deny
    cannot keep a script port shut under script-only."""
    _ufw_defaults_file()
    was_active = "Status: active" in _ufw("status", check=False).stdout
    specific = _specific_port_rules(new["specific"])
    # Removed pairs only: a flipped pair is the contrary rule of the
    # new one, already deleted before the new one is added.
    stale = _specific_port_rules(
        {p: v for p, v in old["specific"].items()
         if p not in new["specific"]})
    if new["mode"] == "closed":
        script = _script_port_rules()
        _delete_port_rules(_contrary_port_rules(script + specific))
        _add_port_rules(script + specific)
        _ufw("default", "deny", "incoming")
    else:
        _delete_port_rules(_contrary_port_rules(specific))
        _add_port_rules(specific)
        _ufw("default", "allow", "incoming")
    _ufw("default", "allow", "outgoing")
    if not was_active:
        _ufw("--force", "enable")
    if new["mode"] == "open":
        # Redundant under an allow default, and an explicit ACCEPT
        # is one more thing to reason about beside bans and drops.
        _delete_port_rules(_script_port_rules())
    _delete_port_rules(stale)
    if os.path.isfile(NAT_SCRIPT_PATH) and os.access(NAT_SCRIPT_PATH,
                                                     os.X_OK):
        # Hopping and OpenVPN NAT, in case enabling UFW flushed them.
        system_run([NAT_SCRIPT_PATH], check=False)
    if not was_active:
        # Enabling an inactive UFW can flush or reorder INPUT, and
        # the session watcher caches what it synced: restart both
        # (try-restart is a no-op where they are not running) so
        # fail2ban bans and the SOCKS limit are back ahead of UFW.
        for unit in ("fail2ban", "vps-autoscript-session-watch"):
            system_run(["systemctl", "try-restart", unit], check=False)


def apply_ports_settings():
    """The installer's entry point: the saved choice, or all open
    where there is none, applied and written back explicitly."""
    settings = ports_settings()
    _apply_ports(settings, settings)
    _save_ports_settings(settings)
    return settings


def change_ports(action, port=None):
    """open-all, close-all, or one specific port. The file is
    written only after UFW took the change, so a failed command
    never claims a policy that is not there. Confirmation for
    close-all is each surface's own (typed YES, a button, --yes)."""
    old = ports_settings()
    if action in ("open-all", "close-all"):
        new = {"mode": "open" if action == "open-all" else "closed",
               "specific": {}}
    elif action in ("open", "close"):
        port = validate_specific_port(port)
        new = {"mode": old["mode"], "specific": dict(old["specific"])}
        new["specific"][str(port)] = ("open" if action == "open"
                                      else "closed")
    else:
        die(t('usage: menu ports [status|open-all|close-all --yes|open N|close N|apply|verify]'))
    _apply_ports(old, new)
    _save_ports_settings(new)
    if action == "open-all":
        print(t('All ports open'))
    elif action == "close-all":
        print(t('Script ports only'))
    elif action == "open":
        print(t('Port {p0} opened (TCP + UDP).', p0=port))
    else:
        print(t('Port {p0} closed (TCP + UDP).', p0=port))
    return new


def ports_verify(settings=None):
    """UFW really carries the saved policy: active, incoming per
    the mode, outgoing allow, IPv6 on, forwarding ACCEPT. The
    installer's verification; rule-by-rule and live external drop
    proof are a real box's job, not a status parse."""
    settings = ports_settings() if settings is None else settings
    status = _ufw("status", "verbose", check=False).stdout
    incoming = "allow" if settings["mode"] == "open" else "deny"
    try:
        with open(UFW_DEFAULT_PATH, encoding="utf-8") as fh:
            defaults = fh.read()
    except OSError:
        return False
    return bool(
        re.search(r"(?m)^Status: active", status)
        and re.search(rf"(?m)^Default: {incoming} \(incoming\), "
                      r"allow \(outgoing\)", status)
        and re.search(r"(?m)^IPV6=yes$", defaults)
        and re.search(r'(?m)^DEFAULT_FORWARD_POLICY="ACCEPT"$',
                      defaults))


def ports_command(action="status", port=None, yes=False):
    """menu ports [status|open-all|close-all --yes|open N|close N|
    apply|verify]. No account state needed: the installer applies
    and verifies this before any state exists."""
    if action in ("open", "close") and port is None:
        die(t('usage: menu ports [status|open-all|close-all --yes|open N|close N|apply|verify]'))
    if action not in ("open", "close") and port is not None:
        die(t('usage: menu ports [status|open-all|close-all --yes|open N|close N|apply|verify]'))
    if action == "status":
        print("\n".join(ports_setting_lines()) + "\n")
        ports_report()
    elif action == "apply":
        print("\n".join(ports_setting_lines(apply_ports_settings())))
    elif action == "verify":
        if not ports_verify():
            die(t('UFW does not match the saved ports setting'))
        print(t('UFW ports setting verified'))
    elif action == "close-all" and not yes:
        die(t(PORTS_CLOSE_ALL_WARNING) + " "
            + t('not run: use menu ports close-all --yes'))
    else:
        change_ports(action, port)


def interface_counters():
    """[{'name', 'received', 'sent'}] since boot, loopback aside."""
    try:
        with open("/proc/net/dev", encoding="utf-8") as fh:
            rows = fh.read().splitlines()[2:]
    except OSError:
        return []
    counters = []
    for row in rows:
        name, _, rest = row.partition(":")
        fields = rest.split()
        if len(fields) >= 9 and name.strip() != "lo":
            counters.append({"name": name.strip(),
                             "received": int(fields[0]),
                             "sent": int(fields[8])})
    return counters


def bandwidth_data():
    """vnStat totals when there are any, interface counters either way."""
    return {"totals": _vnstat_totals(),
            "vnstat": bool(shutil.which("vnstat")) and not TEST_MODE,
            "interfaces": interface_counters()}

def bandwidth():
    if shutil.which("vnstat") and not TEST_MODE:
        shown = False
        for args in (["vnstat"], ["vnstat", "-m"]):
            try:
                result = subprocess.run(args, capture_output=True, text=True,
                                        timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                break
            if result.stdout.strip():
                shown = True
                print(result.stdout.strip() + "\n")
        if not shown:
            print(t('vnstat has no data yet; it needs a little time on a fresh server'))
        return
    print(t('vnstat not available; interface counters since boot:'))
    for row in interface_counters():
        print(t('{p0}: received {p1}, sent {p2}', p0=row['name'], p1=format_bytes(row['received']), p2=format_bytes(row['sent'])))


def clear_cache():
    """Package cache, old journal, and the page cache. Nothing else.

    Dropping the page cache is the old menu's party trick; the kernel
    would reclaim that memory on demand anyway, so it makes the free
    number prettier and the next reads slower. Done because it was asked
    for, said out loud because it is true.
    """
    if TEST_MODE:
        print(t('clear-cache skipped in test mode'))
        return
    system_run(["apt-get", "clean"], check=False)
    system_run(["journalctl", "--vacuum-time=7d"], check=False)
    os.sync()
    try:
        with open("/proc/sys/vm/drop_caches", "w", encoding="utf-8") as fh:
            fh.write("1\n")
    except OSError as exc:
        print(t('page cache not dropped ({p0}); apt and journal still cleaned', p0=exc))
        return
    print(t('apt cache cleaned, journal vacuumed to 7 days, page cache dropped'))


def clear_logs():
    """Truncate this project's logs (not delete: daemons hold them open)
    and vacuum the journal to a day. System logs are not ours to erase."""
    paths = [ACCESS_LOG, "/var/log/vps-autoscript-install.log"]
    log_dir = os.path.dirname(ACCESS_LOG)
    if os.path.isdir(log_dir):
        paths += [os.path.join(log_dir, n) for n in os.listdir(log_dir)
                  if n.endswith(".log")]
    cleared = []
    for path in sorted(set(paths)):
        if TEST_MODE and not path.startswith(("/tmp/", ETC_DIR)):
            continue
        try:
            if os.path.isfile(path):
                with open(path, "w", encoding="utf-8"):
                    pass
                cleared.append(path)
        except OSError as exc:
            print(t('could not clear {p0}: {p1}', p0=path, p1=exc))
    if not TEST_MODE:
        system_run(["journalctl", "--vacuum-time=1d"], check=False)
    print(t('cleared: ') + (", ".join(cleared) or t('no project logs found'))
          + ("" if TEST_MODE else t('; journal vacuumed to 1 day')))


def fix_cert(state):
    domain = state["domain"]
    result = system_run(["certbot", "renew", "--force-renewal",
                         "--cert-name", domain, "--non-interactive"],
                        check=False)
    if result.returncode != 0:
        print(t('no usable certbot lineage to force-renew; issuing afresh'))
        system_run(["certbot", "certonly", "--webroot", "-w", WEBROOT,
                    "-d", domain, "--cert-name", domain, "--non-interactive",
                    "--agree-tos"] + _certbot_key_args() + [
                    "--register-unsafely-without-email", "--force-renewal"])
    refresh_tls(domain)
    _reload_proxies()
    print(t('certificate for {p0} reissued, bundle refreshed, HAProxy and nginx reloaded', p0=domain))


def lock(state, kind, name):
    kind = normalize_kind(kind)
    acct = find_account(state, kind, name)
    acct["disabled"] = True
    acct["disabled_reason"] = "locked by operator"
    save_state(state)
    if kind == "ssh":
        _ssh_set_locked(name, True)
        kill_ssh_account_sessions(state, name)
    elif kind == "hysteria":
        render_hysteria(state)
    else:
        render_xray(state)
    print(t('locked {p0} {p1} (unlock with: menu unlock {p2} {p3})', p0=kind, p1=name, p2=kind, p3=name))


def kick(state, kind="all", name=None):
    """Drop live connections, per user where the daemon allows it.

    SSH sessions are terminated per user and Hysteria has a real per-user
    kick in its stats API. Xray has no API to close one user's
    connections, so kicking any Xray account or protocol restarts Xray
    and drops every Xray user for a second or two. Said here rather than
    pretended otherwise.
    """
    kind = "all" if (kind or "all") == "all" else normalize_kind(kind)
    if name and kind == "all":
        die(t('give a kind as well as a name, e.g. kick ssh alice'))
    if name:
        find_account(state, kind, name)
    if kind in ("all", "ssh"):
        sessions = ssh_sessions()
        kicked = 0
        for acct in state["ssh"]:
            if name and acct["name"] != name:
                continue
            for pid, _s, _c in sessions.get(acct["name"], ()):
                _terminate(pid)
                kicked += 1
        print(t('terminated {p0} SSH session(s)', p0=kicked))
    if kind in ("all", "hysteria"):
        names = [name] if name else [a["name"]
                                     for a in state.get("hysteria", [])
                                     if is_active(a)]
        if not names:
            print(t('no Hysteria accounts to kick'))
        elif _hysteria_kick(state, names):
            print(t('kicked Hysteria user(s): {p0}', p0=', '.join(names)))
        elif TEST_MODE or unit_exists(HYSTERIA_UNIT):
            # The API is the polite way; a restart is the one that always
            # works, and it drops every Hysteria user, not just these.
            system_run(["systemctl", "restart", HYSTERIA_UNIT], check=False)
            print(t('Hysteria stats API did not answer, so Hysteria was restarted, which drops every Hysteria connection'))
        else:
            print(t('{p0} is not installed, so there is nothing to kick', p0=HYSTERIA_UNIT))
    if kind == "all" or kind in PROTOCOLS:
        system_run(["systemctl", "restart", "xray"])
        print(t('Xray restarted, which drops every Xray connection (there is no per-user kick in the Xray API)'))


# --- Speedtest (official Ookla CLI) -----------------------------------------
# The real Speedtest.net CLI from Ookla, not a home-grown single-stream
# test and not the unofficial sivel script: the same multi-stream test,
# server choice and result URL as speedtest.net. It is proprietary
# software under Ookla's own terms, not GPL and not part of this repo;
# install.sh downloads it from Ookla pinned by sha256, and
# ensure_speedtest_bin below retries that same pinned download on first
# use if the install-time one failed. Running it passes
# --accept-license --accept-gdpr, so running a test accepts Ookla's
# licence and GDPR terms -- every surface that offers the button says so.

def ensure_speedtest_bin():
    """The Ookla binary, downloading it pinned if it is missing.

    Only when SPEEDTEST_BIN is missing or not executable: a present,
    executable binary is used as found (install.sh is what keeps the
    installed one on the pinned hash). The tarball hash is checked
    before anything is unpacked, exactly one named member is read out
    of it in memory -- nothing is extracted to a path the archive
    chooses, so there is no traversal to guard -- and the binary's own
    hash is checked again before it is moved into place.
    """
    if os.path.isfile(SPEEDTEST_BIN) and os.access(SPEEDTEST_BIN, os.X_OK):
        return SPEEDTEST_BIN
    request = urllib.request.Request(
        SPEEDTEST_URL, headers={"User-Agent": "vps-autoscript"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            # The pinned tarball is about 1.1 MB; refuse a runaway body
            # rather than reading whatever answers into memory.
            blob = response.read(32 * 1024 * 1024 + 1)
    except (urllib.error.URLError, OSError) as exc:
        die(t("the Ookla Speedtest CLI is not installed and downloading it from {p0} failed ({p1}); check the server's network and try again", p0=SPEEDTEST_URL, p1=exc))
    if hashlib.sha256(blob).hexdigest() != SPEEDTEST_SHA256:
        die(t('the Ookla Speedtest download from {p0} does not match the pinned sha256; refusing it, nothing was installed', p0=SPEEDTEST_URL))
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
            member = archive.getmember("speedtest")
            if not member.isfile():
                die(t("the Ookla Speedtest tarball's 'speedtest' member is not a regular file; refusing it"))
            binary = archive.extractfile(member).read()
    except (tarfile.TarError, KeyError, OSError, AttributeError) as exc:
        die(t('the verified Ookla Speedtest tarball could not be unpacked ({p0}); nothing was installed', p0=exc))
    if hashlib.sha256(binary).hexdigest() != SPEEDTEST_BIN_SHA256:
        die(t('the speedtest binary inside the Ookla tarball does not match its pinned sha256; refusing it, nothing was installed'))
    directory = os.path.dirname(SPEEDTEST_BIN) or "."
    try:
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".speedtest-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(binary)
            os.chmod(tmp, 0o755)
            os.replace(tmp, SPEEDTEST_BIN)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
    except OSError as exc:
        die(t('the Ookla Speedtest CLI downloaded and verified, but could not be installed at {p0} ({p1})', p0=SPEEDTEST_BIN, p1=exc))
    return SPEEDTEST_BIN


def last_speedtest():
    """The cached result of the last successful test, or None."""
    try:
        with open(SPEEDTEST_CACHE, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data else None


def _speedtest_number(value):
    return (float(value) if isinstance(value, (int, float))
            and not isinstance(value, bool) else None)


def _parse_speedtest_output(text):
    """Ookla --format=json output -> the normalised result dict.

    Usually one JSON object, but the CLI may print JSON lines (a log or
    error line beside the result), so every line is tried and the object
    that is the result is the one used. Ookla's bandwidth is bytes per
    second, so Mbps is bandwidth * 8 / 1e6. Anything that is not a
    complete result is a ManageError carrying Ookla's own message when
    it gave one, never a half-invented result.
    """
    objects = []
    try:
        whole = json.loads(text or "")
        if isinstance(whole, dict):
            objects.append(whole)
    except ValueError:
        pass
    if not objects:
        for line in (text or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict):
                objects.append(obj)
    result = next((o for o in objects if o.get("type") == "result"), None)
    if result is None:
        result = next((o for o in objects
                       if isinstance(o.get("download"), dict)
                       and isinstance(o.get("upload"), dict)), None)
    if result is None:
        # A streamed run may carry a warning log line before the real
        # error; the error is the reason worth showing.
        messages = [(o.get("type") == "error" or o.get("level") == "error",
                     str(o["message"])) for o in objects if o.get("message")]
        message = next((text for is_error, text in messages if is_error),
                       messages[0][1] if messages else "")
        die(t('the Ookla Speedtest CLI returned no result')
            + (f": {message[:300]}" if message
               else t(' (output: {p0})', p0=(text or '').strip()[:300] or 'empty')))
    ping = result.get("ping") if isinstance(result.get("ping"), dict) else {}
    server = (result.get("server")
              if isinstance(result.get("server"), dict) else {})
    outcome = (result.get("result")
               if isinstance(result.get("result"), dict) else {})
    ways = {}
    for way in ("download", "upload"):
        section = (result.get(way)
                   if isinstance(result.get(way), dict) else {})
        bandwidth = _speedtest_number(section.get("bandwidth"))
        if bandwidth is None or bandwidth < 0:
            die(t('the Ookla Speedtest result has no usable {p0} bandwidth; not reporting a made-up number', p0=way))
        ways[way] = (round(bandwidth * 8 / 1e6, 2),
                     int(_speedtest_number(section.get("bytes")) or 0))
    latency = _speedtest_number(ping.get("latency"))
    if latency is None:
        die(t('the Ookla Speedtest result has no ping latency; not reporting a made-up number'))
    loss = _speedtest_number(result.get("packetLoss"))
    return {
        "timestamp": str(result.get("timestamp") or
                         datetime.datetime.now(datetime.timezone.utc)
                         .isoformat(timespec="seconds")),
        "server_name": str(server.get("name") or ""),
        "server_location": str(server.get("location") or ""),
        "server_country": str(server.get("country") or ""),
        "server_id": (server.get("id")
                      if isinstance(server.get("id"), int) else None),
        "isp": str(result.get("isp") or ""),
        "ping_ms": latency,
        "jitter_ms": _speedtest_number(ping.get("jitter")) or 0.0,
        "download_mbps": ways["download"][0],
        "upload_mbps": ways["upload"][0],
        "packet_loss": loss,
        "result_url": str(outcome.get("url") or ""),
        "download_bytes": ways["download"][1],
        "upload_bytes": ways["upload"][1],
    }


def _speedtest_history_path():
    return SPEEDTEST_HISTORY or os.path.join(
        os.path.dirname(SPEEDTEST_CACHE) or ".",
        "speedtest-history.json")


def _speedtest_history_entries(entries):
    """Valid history entries, in the given order, deduped and capped.

    A result URL identifies a test when Ookla gave one, its timestamp
    otherwise. Entries are stored newest first, in the order the tests
    actually ran, rather than re-sorted by a timestamp string whose
    exact format is Ookla's to choose.
    """
    seen = set()
    kept = []
    for entry in entries or []:
        if not isinstance(entry, dict) or not entry:
            continue
        key = str(entry.get("result_url") or entry.get("timestamp") or "")
        if key and key in seen:
            continue
        if key:
            seen.add(key)
        kept.append(entry)
        if len(kept) >= SPEEDTEST_HISTORY_MAX:
            break
    return kept


def _read_speedtest_history():
    try:
        with open(_speedtest_history_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    return _speedtest_history_entries(data if isinstance(data, list) else [])


def speedtest_history():
    """Past successful tests, newest first, at most 20.

    Each entry has exactly the shape last_speedtest() returns. A
    server that only has the older speedtest-last.json cache has that
    one result migrated into the history the first time it is asked
    for, so the history page is not empty just because the last test
    predates it; if that write is not possible the result is still
    returned, and the next successful test (under the speed test
    flock) migrates it for real.
    """
    history = _read_speedtest_history()
    if history:
        return history
    previous = last_speedtest()
    if not previous:
        return []
    history = _speedtest_history_entries([previous])
    try:
        atomic_write(_speedtest_history_path(),
                     json.dumps(history, indent=2) + "\n")
    except OSError:
        pass
    return history


def _record_speedtest(result):
    """Cache a fresh result and put it at the head of the history.

    Called only with the speed test flock held. The old cache is read
    before it is replaced, so a pre-history result is migrated rather
    than lost on the first new test.
    """
    history = _read_speedtest_history()
    if not history:
        previous = last_speedtest()
        history = [previous] if previous else []
    history = _speedtest_history_entries([result, *history])
    atomic_write(SPEEDTEST_CACHE, json.dumps(result, indent=2) + "\n")
    atomic_write(_speedtest_history_path(),
                 json.dumps(history, indent=2) + "\n")
    return history


def _speedtest_fraction(value):
    number = _speedtest_number(value)
    if number is None or not math.isfinite(number):
        return None
    return max(0.0, min(1.0, number))


def _speedtest_measurement(value):
    number = _speedtest_number(value)
    if number is None or not math.isfinite(number) or number < 0:
        return None
    return number


def _speedtest_section(obj, name):
    section = obj.get(name)
    return section if isinstance(section, dict) else {}


def _speedtest_apply_ping(state, section):
    latency = _speedtest_measurement(section.get("latency"))
    if latency is not None:
        state["ping_ms"] = latency
    jitter = _speedtest_measurement(section.get("jitter"))
    if jitter is not None:
        state["jitter_ms"] = jitter


def _speedtest_apply_bandwidth(state, way, section):
    bandwidth = _speedtest_measurement(section.get("bandwidth"))
    if bandwidth is not None:
        # Ookla's bandwidth is bytes per second, as in the final parse.
        state[f"{way}_mbps"] = round(bandwidth * 8 / 1e6, 2)


def _speedtest_progress_event(line, state):
    """Fold one streamed Ookla line into state; True if it is an event.

    With --progress=yes the CLI prints one JSON object per line:
    testStart, then ping / download / upload updates (a top-level
    overall progress and that phase's own progress and measurement),
    then the result. Log lines, warnings and anything unparseable are
    not events and are left for the final parse / error handling.
    Measurements already seen stay put: the ping is still shown while
    downloading, and the download figure while uploading.
    """
    line = (line or "").strip()
    if not line.startswith("{"):
        return False
    try:
        obj = json.loads(line)
    except ValueError:
        return False
    if not isinstance(obj, dict):
        return False
    kind = obj.get("type")
    if kind not in ("testStart", "ping", "download", "upload", "result"):
        return False
    server = _speedtest_section(obj, "server")
    for key, field in (("server_name", "name"),
                       ("server_location", "location"),
                       ("server_country", "country")):
        if server.get(field):
            state[key] = str(server[field])
    if obj.get("isp"):
        state["isp"] = str(obj["isp"])
    if kind == "testStart":
        state["phase"] = "starting"
        overall = _speedtest_fraction(obj.get("progress"))
        state["overall"] = 0.0 if overall is None else overall
        state["progress"] = 0.0
    elif kind == "result":
        state["phase"] = "result"
        state["overall"] = 1.0
        state["progress"] = 1.0
        _speedtest_apply_ping(state, _speedtest_section(obj, "ping"))
        for way in ("download", "upload"):
            _speedtest_apply_bandwidth(
                state, way, _speedtest_section(obj, way))
    else:
        section = _speedtest_section(obj, kind)
        state["phase"] = kind
        # None, not the last phase's figure, when this event does not
        # carry one: a stale percent is worse than no percent.
        state["progress"] = _speedtest_fraction(section.get("progress"))
        state["overall"] = _speedtest_fraction(obj.get("progress"))
        if state["overall"] is None and state["progress"] is not None:
            # Ookla 1.2.0 sends no top-level progress (proven live:
            # 99 events, all None), so map the phase fraction onto the
            # whole test: ping 0-10%, download 10-55%, upload 55-100%.
            lo, hi = {"ping": (0.0, 0.10), "download": (0.10, 0.55),
                      "upload": (0.55, 1.0)}[kind]
            state["overall"] = lo + (hi - lo) * state["progress"]
        if kind == "ping":
            _speedtest_apply_ping(state, section)
        else:
            _speedtest_apply_bandwidth(state, kind, section)
    return True


def _speedtest_messages(text):
    messages = []
    for line in (text or "").splitlines():
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("message"):
            messages.append((obj.get("type") == "error"
                             or obj.get("level") == "error",
                             str(obj["message"])))
    return messages


def _speedtest_error_detail(stderr, stdout):
    """The real reason from a failed run, not the braces around it."""
    found = {"stderr": _speedtest_messages(stderr),
             "stdout": _speedtest_messages(stdout)}
    for messages in found.values():
        error = next((m for is_error, m in messages if is_error), None)
        if error:
            return error
    if (stderr or "").strip():
        messages, detail = found["stderr"], stderr.strip()
    else:
        messages, detail = found["stdout"], (stdout or "").strip()
    return messages[0][1] if messages else detail


def run_speedtest(progress=None):
    """Run the official Ookla test once, cache it, return the dict.

    One at a time across every surface: a nonblocking flock beside the
    cache, so the terminal, the Telegram bot and (where it exists) the
    web panel cannot run two tests over each other and halve both
    numbers -- the second caller is told plainly instead of queueing
    behind a test it cannot see. About 30 seconds normally; 120 is the
    hard stop. Raises ManageError on a concurrent run, a missing binary
    whose download failed, a timeout, or a CLI/JSON error. A successful
    result also goes to the head of speedtest_history(), under the same
    flock.

    progress, when given, is called with a NEW snapshot dict at launch
    and on every streamed Ookla event (roughly every 250 ms):

        {"phase": "starting"|"ping"|"download"|"upload"|"result",
         "overall": float 0-1 or None,     # the whole test
         "progress": float 0-1 or None,    # the current phase
         "server_name": str, "server_location": str,
         "server_country": str, "isp": str,
         "ping_ms": float|None, "jitter_ms": float|None,
         "download_mbps": float|None, "upload_mbps": float|None,
         "elapsed_s": float}

    Values persist as the test moves on (the ping stays during the
    download, the download figure during the upload), and an exception
    in the callback never kills the test. A CLI that streams no
    progress events still works: the caller sees "starting", then the
    result event if one is printed, and the returned dict either way.
    """
    directory = os.path.dirname(SPEEDTEST_CACHE) or "."
    try:
        os.makedirs(directory, exist_ok=True)
        lock = open(SPEEDTEST_CACHE + ".lock", "a+", encoding="utf-8")
    except OSError as exc:
        die(t('cannot open the speed test lock in {p0} ({p1})', p0=directory, p1=exc))
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            die(t('a speed test is already running (terminal, Telegram or web panel); wait for it to finish, then try again'))
        binary = ensure_speedtest_bin()
        # The CLI keeps its accepted-licence state under HOME, and a
        # systemd service may have none.
        env = {**os.environ, "HOME": os.environ.get("HOME") or "/root"}
        started = time.monotonic()
        state = {"phase": "starting", "overall": 0.0, "progress": 0.0,
                 "server_name": "", "server_location": "",
                 "server_country": "", "isp": "", "ping_ms": None,
                 "jitter_ms": None, "download_mbps": None,
                 "upload_mbps": None, "elapsed_s": 0.0}

        def emit():
            state["elapsed_s"] = time.monotonic() - started
            if progress is None:
                return
            try:
                progress(dict(state))
            except Exception:
                pass  # a panel's redraw bug must not lose the test

        emit()
        try:
            # --progress is only offered for human-readable and json
            # (jsonl may ignore it), so json it is: one object per
            # line, read live below. Its own session, so the hard
            # timeout can stop the whole tree, not just the parent.
            proc = subprocess.Popen(
                [binary, "--accept-license", "--accept-gdpr",
                 "--format=json", "--progress=yes",
                 "--progress-update-interval=250"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1, env=env, start_new_session=True)
        except OSError as exc:
            die(t('the Ookla Speedtest CLI at {p0} could not be run ({p1})', p0=binary, p1=exc))
        stdout_lines, stderr_lines = [], []

        def drain_stderr():
            # Its own thread: a CLI filling the stderr pipe while we
            # read stdout would otherwise deadlock the test.
            try:
                while True:
                    line = proc.stderr.readline()
                    if not line:
                        break
                    stderr_lines.append(line)
            except (OSError, ValueError):
                pass

        def stop_proc():
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass

        timed_out = threading.Event()

        def expire():
            if proc.poll() is None:
                timed_out.set()
                stop_proc()

        reader = threading.Thread(target=drain_stderr, daemon=True)
        timer = threading.Timer(SPEEDTEST_TIMEOUT, expire)
        reader.start()
        timer.start()
        try:
            while True:
                line = proc.stdout.readline()
                if not line:
                    break
                stdout_lines.append(line)
                if _speedtest_progress_event(line, state):
                    emit()
            returncode = proc.wait()
        except BaseException:
            stop_proc()
            proc.wait()
            raise
        finally:
            timer.cancel()
            reader.join(timeout=2)
        if timed_out.is_set():
            die(t('the Ookla speed test did not finish within {p0} seconds and was stopped; the link or the chosen server is probably stalling', p0=f"{SPEEDTEST_TIMEOUT:g}"))
        stdout = "".join(stdout_lines)
        if returncode != 0:
            detail = _speedtest_error_detail("".join(stderr_lines), stdout)
            die(t('the Ookla speed test failed (exit {p0})', p0=returncode)
                + (f": {detail[:300]}" if detail else ""))
        result = _parse_speedtest_output(stdout)
        _record_speedtest(result)
        return result


_SPEEDTEST_LABELS = {"starting": "Starting", "ping": "Ping",
                     "download": "Download", "upload": "Upload",
                     "result": "Finishing"}
# Adaptive speed-bar ceilings, Mbps. A fixed 0-1000 bar pins a 10 Gbit
# download at full from the first update and a fixed 0-10000 one makes
# the upload a stub, so each direction gets its own ceiling, raised as
# the figure climbs and never lowered again during the test.
_SPEEDTEST_SCALES = (10, 20, 50, 100, 200, 500, 1000, 2000, 5000,
                     10000, 20000, 50000, 100000)


def _speedtest_percent(snapshot):
    overall = snapshot.get("overall")
    return overall if overall is not None else snapshot.get("progress")


def _speedtest_scale(scales, way, value):
    scale = scales.get(way, _SPEEDTEST_SCALES[0])
    if value is not None and value > scale:
        scale = next((c for c in _SPEEDTEST_SCALES if c >= value), scale)
        while scale < value:
            scale *= 2
        scales[way] = scale
    return scale


def _speedtest_meter(fraction, width, colour):
    # Not _bar: that one goes red near full, which is right for a quota
    # and backwards for a speed.
    fraction = 0.0 if fraction is None else max(0.0, min(1.0, fraction))
    filled = int(round(fraction * width))
    return colour("█" * filled) + _dim("░" * (width - filled))


def _speedtest_bar_width(inner):
    return max(10, min(24, inner - 46))


def _speedtest_speed_row(snapshot, way, scales, inner):
    arrow, label, colour = (("↓", "DOWNLOAD", _accent) if way == "download"
                            else ("↑", "UPLOAD", _good))
    value = snapshot.get(f"{way}_mbps")
    scale = _speedtest_scale(scales, way, value)
    shown = "—" if value is None else t('{p0} Mbps', p0=f"{value:,.2f}")
    fraction = None if value is None else value / scale
    if inner < 56:
        return (f"{colour(arrow)} {_num(shown)} "
                f"{_speedtest_meter(fraction, 8, colour)} "
                f"{_dim(f'/ {scale:,}')}")
    bar = _speedtest_bar_width(inner)
    return (f"{colour(_pad(f'{arrow} {label}', 12))} "
            f"{_num(shown.rjust(14))}  "
            f"{_speedtest_meter(fraction, bar, colour)}  "
            f"{_dim(f'/ {scale:,} Mbps')}")


def _speedtest_live_lines(snapshot, width, scales):
    """The live card, always the same number of lines so it can be
    redrawn in place whatever the server is called."""
    inner = width - 4
    phase = snapshot.get("phase") or "starting"
    elapsed = snapshot.get("elapsed_s") or 0.0
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    status = (f"{_accent(frames[int(elapsed * 4) % len(frames)])} "
              f"{_head(i18n.upper(t(_SPEEDTEST_LABELS.get(phase, phase))))}")
    percent = _speedtest_percent(snapshot)
    if percent is not None:
        status += f"   {_num(f'{percent * 100:.0f}%')}"
        if snapshot.get("overall") is not None:
            status += _dim(t(' overall'))
            phase_progress = snapshot.get("progress")
            if (phase_progress is not None and inner >= 56
                    and phase in ("ping", "download", "upload")):
                status += _dim(f" · {phase_progress * 100:.0f}% {phase}")
    status += _dim(f" · {elapsed:.1f}s")
    place = ", ".join(part for part in (snapshot.get("server_location"),
                                        snapshot.get("server_country"))
                      if part)
    server = snapshot.get("server_name") or t('choosing server…')
    if place and snapshot.get("server_name"):
        server += f" — {place}"
    ping = snapshot.get("ping_ms")
    ping_text = "—" if ping is None else f"{ping:.2f} ms"
    if ping is not None and snapshot.get("jitter_ms") is not None:
        ping_text += t('   ·   jitter {p0} ms', p0=f"{snapshot['jitter_ms']:.2f}")
    shown = "—" if percent is None else f"{percent * 100:.0f}%"
    if inner < 56:
        progress_row = (f"{_dim('◐')} {_num(shown)} "
                        f"{_speedtest_meter(percent, 12, _accent)}")
    else:
        progress_row = (f"{_dim(_pad(t('Progress'), 12))} "
                        f"{_num(shown.rjust(14))}  "
                        + _speedtest_meter(percent,
                                           _speedtest_bar_width(inner),
                                           _accent))
    rows = [
        status,
        _kv(t('Server'), _clip(server, inner - 11)),
        _kv("ISP", _clip(snapshot.get("isp") or "—", inner - 11)),
        _kv(t('Ping'), _clip(ping_text, inner - 11)),
        None,
        _speedtest_speed_row(snapshot, "download", scales, inner),
        _speedtest_speed_row(snapshot, "upload", scales, inner),
        progress_row,
        _dim(_clip(t('speed bars auto-scale per direction · scale shown at right'), inner)),
    ]
    return _box(t('SPEEDTEST · LIVE'), rows, width, style="double")


def _speedtest_plain_line(snapshot, changed):
    phase = snapshot.get("phase") or "starting"
    if phase == "starting":
        return t('  Speedtest: starting…')
    parts = [t(_SPEEDTEST_LABELS.get(phase, phase)).lower()]
    if changed and snapshot.get("server_name"):
        place = ", ".join(p for p in (snapshot.get("server_location"),
                                      snapshot.get("server_country")) if p)
        parts.append(snapshot["server_name"]
                     + (f" ({place})" if place else ""))
    if phase == "ping" and snapshot.get("ping_ms") is not None:
        parts.append(f"{snapshot['ping_ms']:.2f} ms")
    if phase in ("download", "upload"):
        value = snapshot.get(f"{phase}_mbps")
        if value is not None:
            parts.append(t('{p0} Mbps', p0=f"{value:,.2f}"))
    percent = _speedtest_percent(snapshot)
    if percent is not None:
        parts.append(f"{percent * 100:.0f}%")
    parts.append(f"{snapshot.get('elapsed_s') or 0.0:.0f}s")
    return t('  Speedtest: ') + " · ".join(parts)


def _speedtest_reporter():
    """(progress callback, finish) for the terminal test.

    A terminal gets the live card redrawn in place, with a ticker so
    the clock and spinner still move if the CLI goes quiet or streams
    no progress at all. A pipe or a log gets one plain line per phase
    and at most one every five seconds, never a screenful of updates.
    """
    if not sys.stdout.isatty() or os.environ.get("TERM", "") == "dumb":
        seen = {"phase": None, "printed": None}

        def report_plain(snapshot):
            phase = snapshot.get("phase")
            if phase == "result":
                return  # the final card is next
            changed = phase != seen["phase"]
            elapsed = snapshot.get("elapsed_s") or 0.0
            if not changed and seen["printed"] is not None \
                    and elapsed - seen["printed"] < 5:
                return
            seen["phase"], seen["printed"] = phase, elapsed
            print(_speedtest_plain_line(snapshot, changed), flush=True)

        return report_plain, lambda: None

    lock = threading.Lock()
    stop = threading.Event()
    scales = {}
    live = {"snapshot": None, "received": 0.0, "drawn": 0}

    def draw():
        if live["snapshot"] is None:
            return
        snapshot = dict(live["snapshot"])
        snapshot["elapsed_s"] = ((snapshot.get("elapsed_s") or 0.0)
                                 + time.monotonic() - live["received"])
        lines = _speedtest_live_lines(snapshot, _term_width(), scales)
        out = ["\x1b[?25l" if not live["drawn"]
               else f"\r\x1b[{live['drawn']}A"]
        out += [f"\r\x1b[2K{line}\n" for line in lines]
        sys.stdout.write("".join(out))
        sys.stdout.flush()
        live["drawn"] = len(lines)

    def report(snapshot):
        with lock:
            live["snapshot"] = dict(snapshot)
            live["received"] = time.monotonic()
            draw()

    def tick():
        while not stop.wait(0.25):
            try:
                with lock:
                    draw()
            except (OSError, ValueError):
                return

    ticker = threading.Thread(target=tick, daemon=True)
    ticker.start()

    def finish():
        stop.set()
        ticker.join(timeout=2)
        with lock:
            if live["drawn"]:
                # The live card goes, cursor back: the final card (or
                # the error) is the thing left on screen.
                sys.stdout.write(f"\r\x1b[{live['drawn']}A\x1b[J\x1b[?25h")
                sys.stdout.flush()
                live["drawn"] = 0

    return report, finish


def speedtest(megabytes=None):
    """The terminal test: official Ookla live, then the result card.

    Always a fresh test; past ones are in the history, not shown here.
    """
    print(_accent(t('  Speedtest.net by Ookla'))
          + _dim(t('  ·  official CLI, multi-stream, about 30 seconds')))
    print(_dim(t("  Running it accepts Ookla's licence and GDPR terms; the result")))
    print(_dim(t('  is published at the result URL below, like the website.')))
    if megabytes is not None:
        print(_dim(t('  (--mb {p0} is ignored: Ookla chooses the test size itself)', p0=megabytes)))
    report, finish = _speedtest_reporter()
    try:
        result = run_speedtest(progress=report)
    finally:
        finish()
    width = _term_width()
    server = result["server_name"] or "—"
    if result["server_id"] is not None:
        server += t('  (id {p0})', p0=result['server_id'])
    place = ", ".join(part for part in (result["server_location"],
                                        result["server_country"]) if part)
    pairs = [
        (t('Ping'), t('{p0} ms   ·   jitter {p1} ms', p0=f"{result['ping_ms']:.2f}", p1=f"{result['jitter_ms']:.2f}")),
        (t('Packet loss'), t('not reported') if result["packet_loss"] is None
         else f"{result['packet_loss']:g}%"),
        (t('Server'), server),
        (t('Location'), place or "—"),
        ("ISP", result["isp"] or "—"),
        (t('Data used'), f"↓ {format_bytes(result['download_bytes'])}"
                      f"   ·   ↑ {format_bytes(result['upload_bytes'])}"),
        (t('Tested'), result["timestamp"]),
    ]
    rows = [
        f"{_accent(t('↓ DOWNLOAD'))}   "
        + _num(t('{p0} Mbps', p0=f"{result['download_mbps']:.2f}")),
        f"{_accent(t('↑ UPLOAD'))}     "
        + _num(t('{p0} Mbps', p0=f"{result['upload_mbps']:.2f}")),
        None,
        *_detail_rows(pairs, width),
    ]
    _print_box(t('SPEEDTEST · OOKLA'), rows, width, style="double")
    if result["result_url"]:
        # Unboxed and unwrapped, like the account links: a result URL
        # broken by a frame is one nobody can copy.
        print(f"\n  {_accent('▸')} {_head(t('Result'))}")
        print(result["result_url"])
    return result


def _speedtest_when(entry):
    raw = str(entry.get("timestamp") or "")
    try:
        moment = datetime.datetime.fromisoformat(
            raw.replace("Z", "+00:00") if raw.endswith("Z") else raw)
    except ValueError:
        return _clip(raw.replace("T", " "), 16) or "—"
    if moment.tzinfo is not None:
        moment = moment.astimezone()  # the server's own clock, like its logs
    return moment.strftime("%Y-%m-%d %H:%M")


def show_speedtest_history():
    """The terminal history: the last 20 tests, newest first."""
    history = speedtest_history()
    width = _term_width()
    if not history:
        _print_box(t('SPEEDTEST · HISTORY'),
                   [_dim(t('No speed tests yet.')),
                    _dim(t('Run Speedtest (Ookla); tests are kept here.'))],
                   width, style="double")
        return history

    def number(entry, key):
        value = _speedtest_number(entry.get(key))
        return "—" if value is None else f"{value:,.2f}"

    inner = width - 4
    rows = []
    if width >= 68:
        server_room = inner - 53
        rows.append(_dim(f"{'#':>2} {'DATE':<16} "
                         f"{'SERVER':<{server_room}} {t('PING ms'):>8} "
                         f"{t('↓ Mbps'):>11} {t('↑ Mbps'):>11}"))
        rows.append(None)
        for index, entry in enumerate(history, 1):
            server = _clip(str(entry.get("server_name")
                               or entry.get("server_location") or "—"),
                           server_room)
            rows.append(
                _dim(f"{index:>2} {_speedtest_when(entry):<16}") + " "
                + _head(_pad(server, server_room)) + " "
                + _num(f"{number(entry, 'ping_ms'):>8}") + " "
                + _num(f"{number(entry, 'download_mbps'):>11}") + " "
                + _num(f"{number(entry, 'upload_mbps'):>11}"))
    else:
        for index, entry in enumerate(history, 1):
            server = str(entry.get("server_name")
                         or entry.get("server_location") or "—")
            rows.append(_clip(f"{index}. {_speedtest_when(entry)} · "
                              f"{server}", inner))
            rows.append(_clip(
                t('   ping {p0} ms · ↓ {p1} · ↑ {p2} Mbps', p0=number(entry, 'ping_ms'), p1=number(entry, 'download_mbps'), p2=number(entry, 'upload_mbps')), inner))
    _print_box(t('SPEEDTEST · HISTORY'), rows, width, style="double")
    links = [(index, str(entry["result_url"]))
             for index, entry in enumerate(history, 1)
             if entry.get("result_url")]
    if links:
        # Unboxed and unwrapped, numbered as in the table.
        print(f"\n  {_accent('▸')} {_head(t('Result links'))}")
        for index, url in links:
            print(f"{index}. {url}")
    return history


# --- Speed limit (tc) ------------------------------------------------------

def default_interface(proc_root="/proc"):
    try:
        with open(f"{proc_root}/net/route", encoding="utf-8") as fh:
            for line in fh.read().splitlines()[1:]:
                fields = line.split()
                if len(fields) > 2 and fields[1] == "00000000":
                    return fields[0]
    except OSError:
        pass
    return None


def tc_commands(iface, mbps):
    """Egress HTB plus ingress policing, both at the same rate.

    Whole-interface, because that is what tc can do honestly here: it caps
    the server, not one account. Per-account caps would need packet marks
    per user, which Xray and sshd do not set.
    """
    rate = f"{mbps:g}mbit" if isinstance(mbps, float) else f"{mbps}mbit"
    burst = f"{max(64, int(float(mbps) * 16))}k"
    commands = [
        ["tc", "qdisc", "add", "dev", iface, "root", "handle", "1:",
         "htb", "default", "10"],
        ["tc", "class", "add", "dev", iface, "parent", "1:", "classid",
         "1:10", "htb", "rate", rate, "ceil", rate, "burst", burst],
        ["tc", "qdisc", "add", "dev", iface, "parent", "1:10", "handle",
         "10:", "fq_codel"],
        ["tc", "qdisc", "add", "dev", iface, "handle", "ffff:", "ingress"],
    ]
    for prio, proto in ((1, "ip"), (2, "ipv6")):
        commands.append(
            ["tc", "filter", "add", "dev", iface, "parent", "ffff:",
             "protocol", proto, "prio", str(prio), "u32", "match", "u32",
             "0", "0", "police", "rate", rate, "burst", burst, "drop",
             "flowid", ":1"])
    return commands


def _tc_clear(iface):
    system_run(["tc", "qdisc", "del", "dev", iface, "root"], check=False)
    system_run(["tc", "qdisc", "del", "dev", iface, "ingress"], check=False)


# Default-like egress qdiscs fq pacing may replace. Anything else --
# HTB, CAKE, TBF, mqprio, a provider's or operator's own tree -- is
# left exactly as found.
_FQ_REPLACEABLE = ("fq", "fq_codel", "pfifo_fast", "pfifo", "codel", "sfq")


def _qdisc_rows(show):
    """(kind, handle, root, parent) rows from `tc qdisc show` text."""
    rows = []
    for line in (show or "").splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0] != "qdisc":
            continue
        rows.append({
            "kind": fields[1], "handle": fields[2],
            "root": fields[3] == "root",
            "parent": fields[4] if fields[3] == "parent"
                      and len(fields) > 4 else None})
    return rows


def fq_qdisc_plan(iface, show):
    """Next tc commands toward fq pacing, from `tc qdisc show` text.

    [] means fq is already in place, None means the tree is custom and
    must be left alone. fq is the qdisc BBR pacing is designed for:
    net.core.default_qdisc=fq never reached the live interface (the
    device exists before the sysctl file is applied, so it kept the
    kernel's mq + fq_codel), which is why this runs at boot instead.
    A multiqueue device keeps its mq root and gets fq on each queue --
    never one fq root serializing every queue behind one lock. The
    kernel-created mq has handle 0 and children tc cannot modify
    directly, so that state plans only recreating the root with an
    explicit handle; the caller re-reads the real parents and plans
    again. Ingress/clsact are not egress and are never touched here.
    """
    rows = [r for r in _qdisc_rows(show)
            if r["kind"] not in ("ingress", "clsact")]
    roots = [r for r in rows if r["root"]]
    if len(roots) != 1:
        return None
    root = roots[0]
    if root["kind"] == "mq":
        leaves = [r for r in rows if not r["root"]]
        if not leaves or any(r["kind"] not in _FQ_REPLACEABLE
                             or not r["parent"] for r in leaves):
            return None
        if all(r["kind"] == "fq" for r in leaves):
            return []
        if root["handle"] == "0:" or any(r["parent"].startswith(":")
                                         for r in leaves):
            return [["tc", "qdisc", "replace", "dev", iface, "root",
                     "handle", "1:", "mq"]]
        return [["tc", "qdisc", "replace", "dev", iface, "parent",
                 r["parent"], "fq", "pacing"]
                for r in leaves if r["kind"] != "fq"]
    if root["kind"] == "fq" and len(rows) == 1:
        return []
    if root["kind"] in _FQ_REPLACEABLE and len(rows) == 1:
        return [["tc", "qdisc", "replace", "dev", iface, "root",
                 "fq", "pacing"]]
    return None


def _fq_codel_fallback(iface):
    """Best effort: put fq_codel back after a failed fq change, so a
    half-converted tree never stays half-converted."""
    try:
        result = subprocess.run(["tc", "qdisc", "show", "dev", iface],
                                capture_output=True, text=True, timeout=10)
        rows = [r for r in _qdisc_rows(result.stdout)
                if r["kind"] not in ("ingress", "clsact")]
        roots = [r for r in rows if r["root"]]
        if len(roots) != 1:
            return
        root = roots[0]
        commands = []
        if root["kind"] == "mq" and root["handle"] != "0:":
            commands = [["tc", "qdisc", "replace", "dev", iface,
                         "parent", r["parent"], "fq_codel"]
                        for r in rows if not r["root"] and r["parent"]
                        and not r["parent"].startswith(":")]
        elif root["kind"] in _FQ_REPLACEABLE and len(rows) == 1:
            commands = [["tc", "qdisc", "replace", "dev", iface,
                         "root", "fq_codel"]]
        for command in commands:
            subprocess.run(command, capture_output=True, text=True,
                           timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


def apply_fq_pacing(iface):
    """fq pacing on the default interface, best effort and never fatal.

    Pacing is an optimization, not a service: a kernel without sch_fq
    or a tc that refuses must not fail the boot unit or the install,
    so tc's own error goes to stderr (the journal), fq_codel is put
    back, and the caller carries on. A stored HTB speed limit is the
    opposite -- the operator asked for it, so its failure stays loud.
    Recreating a qdisc drops what was queued in it at that instant;
    TCP retransmits and UDP loses a brief burst, which is why this
    runs at boot/install and on clearing a limit, never on a timer.
    """
    try:
        for _ in range(4):
            result = subprocess.run(
                ["tc", "qdisc", "show", "dev", iface],
                capture_output=True, text=True, timeout=10)
            if result.returncode:
                return False
            plan = fq_qdisc_plan(iface, result.stdout)
            if not plan:
                return True        # already fq, or a custom tree
            for command in plan:
                done = subprocess.run(command, capture_output=True,
                                      text=True, timeout=10)
                if done.returncode:
                    if done.stderr.strip():
                        print(done.stderr.strip(), file=sys.stderr)
                    _fq_codel_fallback(iface)
                    return False
        return False
    except (OSError, subprocess.SubprocessError):
        return False


# Route fields `ip route show` can print that initcwnd may replay
# exactly. Anything else -- multipath, nexthops, encap, nhid, a
# source-specific or linkdown route, a field a newer iproute2 invents
# -- is custom routing and is left alone, never reconstructed from a
# guess. Text, not `ip -j`, on purpose: the JSON drops the `lock` on
# mtu/rtt/cwnd, so it cannot preserve a route exactly.
_ROUTE_SIMPLE = ("dev", "proto", "scope", "src", "metric", "tos",
                 "pref", "congctl", "features", "realm", "hoplimit",
                 "advmss", "reordering", "window", "initrwnd",
                 "quickack", "fastopen_no_cookie", "ttl-propagate")
_ROUTE_LOCKABLE = ("mtu", "rtt", "rttvar", "ssthresh", "cwnd")


def initcwnd_command(family, show):
    """The `ip route change` that adds initcwnd 20, or None.

    Linux starts a TCP connection with 10 segments in flight; 20
    measured about one round trip saved on every new connection the
    server sends on (150 ms / 50 Mbit/s: 64 KiB 666 to 513 ms, 1 MiB
    1293 to 1140, the same fixed saving at 16 MiB) and nothing
    steady-state. That is Xray download starts and TLS first flights,
    barely SSH, and never idle ping. 32 bought only ~50 ms more for a
    bigger first flight into an unknown carrier buffer, and initrwnd
    measured no effect at all, so neither is here. There is no sysctl:
    it is a route attribute, and `ip route change` replaces the whole
    route, so the existing one is replayed field for field -- gateway,
    dev, proto, metric, src, onlink, mtu lock, RA expiry and the rest
    -- from what `ip route show default table main` printed. Two
    printed forms iproute2 will not read back are normalised and only
    those: `expires 1699sec` to `1699`, and the `lock` it prints on
    rto_min but sets itself (both proved in a netns against the real
    iproute2). None -- no command -- for no default, more than one
    default in main, multipath or any field not known exactly, and
    for a route that already carries an initcwnd: 20 is done, and
    another value is the operator's own choice, not ours to override.
    Main table only; policy routing in other tables is not touched.
    """
    lines = [line.strip() for line in (show or "").splitlines()
             if line.strip()]
    if len(lines) != 1:
        return None
    tokens = lines[0].split()
    if not tokens or tokens[0] != "default":
        return None
    out, seen, index = ["default", "table", "main"], set(), 1
    while index < len(tokens):
        key = tokens[index]
        if key in seen or key == "initcwnd":
            return None
        seen.add(key)
        index += 1
        if key == "onlink":
            out.append(key)
            continue
        if index >= len(tokens):
            return None
        value = tokens[index]
        if key == "table":
            if value != "main":
                return None
            index += 1            # already written above
        elif key == "via":
            out.append(key)
            if value in ("inet", "inet6"):
                out.append(value)
                index += 1
                if index >= len(tokens):
                    return None
                value = tokens[index]
            out.append(value)
            index += 1
        elif key in _ROUTE_LOCKABLE or key == "rto_min":
            out.append(key)
            if value == "lock":
                if key != "rto_min":
                    out.append(value)
                index += 1
                if index >= len(tokens):
                    return None
                value = tokens[index]
            out.append(value)
            index += 1
        elif key == "expires":
            stripped = value[:-3] if value.endswith("sec") else value
            if not stripped.isdigit():
                return None
            out += [key, stripped]
            index += 1
        elif key in _ROUTE_SIMPLE:
            out += [key, value]
            index += 1
        else:
            return None
    if "dev" not in seen:
        return None
    return (["ip", family, "route", "change"] + out
            + ["initcwnd", "20"])


def apply_initcwnd(report=True):
    """initcwnd 20 on the one main-table default per family, best
    effort and never fatal, like fq pacing: an optimization must not
    fail a boot, an install or the enforce timer, and a route that is
    absent, custom or already set is simply left as found. The boot
    unit (limit-speed apply) is the first attempt; enforce repeats
    the check, which is what covers a DHCP or RA route that appears
    after network-online, and a renewal that replaces the route and
    drops the attribute -- already-20 is a read and no write, so the
    repeat churns nothing, and its failures stay quiet there instead
    of filling the journal every 15 seconds. Runtime only, on
    purpose: nothing is written to netplan or networkd, so uninstall
    and rollback remove the units that reapply it and the attribute
    itself goes at the next reboot or renewal; taking it off a live
    route during an uninstall would be a route change for a harmless
    20. Independent of tc, so a stored HTB speed limit keeps it too.
    """
    if TEST_MODE or not shutil.which("ip"):
        return False
    done = True
    for family in ("-4", "-6"):
        try:
            result = subprocess.run(
                ["ip", family, "route", "show", "default", "table",
                 "main"], capture_output=True, text=True, timeout=10)
            if result.returncode:
                continue          # no such family on this box
            command = initcwnd_command(family, result.stdout)
            if not command:
                continue
            changed = subprocess.run(command, capture_output=True,
                                     text=True, timeout=10)
            if changed.returncode:
                done = False
                if report and changed.stderr.strip():
                    print(changed.stderr.strip(), file=sys.stderr)
        except (OSError, subprocess.SubprocessError):
            done = False
    return done


def apply_speed_limit(state):
    """Apply the stored limit. No limit stored is success, not an error:
    the boot unit calls this on every start, and with no limit it puts
    fq pacing on the default interface instead (best effort, custom
    trees left alone -- see apply_fq_pacing). A stored limit wins:
    HTB with its fq_codel leaf is exactly what it always was.
    initcwnd 20 goes on first either way -- a route attribute and a
    qdisc are independent, and it is best effort, so it can fail
    neither the boot nor a stored limit's loud failure below."""
    if not TEST_MODE:
        apply_initcwnd()
    mbps = state.get("speed_limit_mbps") or 0
    if not mbps:
        if not TEST_MODE:
            iface = default_interface()
            if iface and shutil.which("tc"):
                apply_fq_pacing(iface)
        print(t('no speed limit set'))
        return 0
    if TEST_MODE:
        print(t('(test mode) would apply {p0} Mbit/s', p0=mbps))
        return 0
    iface = default_interface()
    if not iface or not shutil.which("tc"):
        die(t('no default interface or no tc (iproute2) on this box'))
    _tc_clear(iface)
    for command in tc_commands(iface, mbps):
        system_run(command)
    print(t('speed limit {p0} Mbit/s each way on {p1} (whole interface, not per account)', p0=mbps, p1=iface))
    return 0


def ensure_speed_limit(state):
    """Called by enforce: repair a vanished qdisc, never churn a live one
    (rebuilding HTB every minute would reset queues under real traffic).
    Persistence across reboots is the boot unit calling limit-speed apply,
    with the rate itself kept in the state file."""
    if TEST_MODE:
        return
    # A late DHCP/RA route, or a renewal that replaced one, gets its
    # initcwnd back here; already set is a read and no write.
    apply_initcwnd(report=False)
    if not state.get("speed_limit_mbps"):
        return
    iface = default_interface()
    if not iface or not shutil.which("tc"):
        return
    result = subprocess.run(["tc", "qdisc", "show", "dev", iface],
                            capture_output=True, text=True, timeout=10)
    if "htb" not in result.stdout:
        try:
            apply_speed_limit(state)
        except (ManageError, subprocess.CalledProcessError) as exc:
            print(t('could not reapply speed limit: {p0}', p0=exc), file=sys.stderr)


def limit_speed(state, action, mbps=None):
    if action == "apply":
        return apply_speed_limit(state)
    if action == "status":
        print(t('stored limit: {p0}', p0=state.get('speed_limit_mbps') or 'none')
              + (" Mbit/s" if state.get("speed_limit_mbps") else ""))
        iface = default_interface()
        if iface and shutil.which("tc") and not TEST_MODE:
            for args in (["tc", "qdisc", "show", "dev", iface],
                         ["tc", "class", "show", "dev", iface]):
                result = subprocess.run(args, capture_output=True, text=True)
                print(result.stdout.strip())
        return 0
    if action == "clear":
        state["speed_limit_mbps"] = 0
        save_state(state)
        if not TEST_MODE:
            iface = default_interface()
            if iface:
                _tc_clear(iface)
                # Back to fq pacing, not whatever the kernel recreates.
                if shutil.which("tc"):
                    apply_fq_pacing(iface)
        print(t('speed limit cleared'))
        return 0
    if action != "set":
        die(t('limit-speed takes set, clear, status or apply'))
    try:
        rate = float(mbps)
    except (TypeError, ValueError):
        rate = 0
    # Finite and positive; no ceiling beyond that, so the terminal's
    # accepted range is unchanged apart from inf/nan, which tc and the
    # JSON state file could never honestly hold.
    if not math.isfinite(rate) or rate <= 0:
        die(t('give a positive rate, e.g. limit-speed set 50'))
    state["speed_limit_mbps"] = rate if rate % 1 else int(rate)
    save_state(state)
    return apply_speed_limit(state)



# --- Autobackup and rclone ------------------------------------------------

def backup_dir():
    return f"{ETC_DIR}/backups"


def _rclone_copy(state, path, required=False):
    remote = state.get("rclone_remote") or ""
    if not remote:
        return
    if not shutil.which("rclone") and not TEST_MODE:
        message = t('rclone remote {p0} is set but rclone is not installed', p0=remote)
        if required:
            die(message)
        print(t('warning: {p0}; local backup kept', p0=message))
        return
    result = system_run(["rclone", "copy", path, remote], check=False)
    if result.returncode != 0:
        if required:
            die(t('rclone copy to {p0} failed', p0=remote))
        print(t('warning: rclone copy to {p0} failed; local backup kept', p0=remote))
    else:
        print(t('copied to rclone remote {p0}', p0=remote))


def auto_backup(state, keep=7, rclone_required=False):
    """Non-interactive daily backup with rotation, for the timer.

    Same 0600 payload as `backup`, into /etc/vps-autoscript/backups,
    keeping the newest `keep` files, and copied with rclone when a remote
    is configured. A failed rclone copy never fails the local backup.
    """
    os.makedirs(backup_dir(), exist_ok=True)
    if not TEST_MODE:
        os.chmod(backup_dir(), 0o700)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    path = backup(state, f"{backup_dir()}/vps-autoscript-backup-{stamp}.json")
    files = sorted(
        (os.path.join(backup_dir(), n) for n in os.listdir(backup_dir())
         if n.startswith("vps-autoscript-backup-") and n.endswith(".json")),
        key=lambda p: (os.path.getmtime(p), p))
    for old in files[:-keep] if keep > 0 else ():
        os.unlink(old)
        print(t('rotated out {p0}', p0=old))
    _rclone_copy(state, path, required=rclone_required)
    return path


def _timer_control(candidates, action, label):
    if action not in ("enable", "disable", "status"):
        # Never guess: a typo here used to mean "disable".
        die(t('{p0} takes enable, disable or status', p0=label))
    unit = next((u for u in candidates if TEST_MODE or unit_exists(u)), None)
    if unit is None:
        die(t('no {p0} timer unit found ({p1}); the installer provides it, this command only switches it', p0=label, p1=' or '.join(candidates)))
    if action == "status":
        print(f"{unit}")
        if not TEST_MODE:
            for query in ("is-enabled", "is-active"):
                result = subprocess.run(["systemctl", query, unit],
                                        capture_output=True, text=True)
                print(f"  {query}: {result.stdout.strip() or 'unknown'}")
            result = subprocess.run(["systemctl", "list-timers", "--no-pager",
                                     unit], capture_output=True, text=True)
            if result.stdout.strip():
                print(result.stdout.strip())
        return unit
    verb = "enable" if action == "enable" else "disable"
    system_run(["systemctl", verb, "--now", unit])
    print(f"{label} {verb}d ({unit})")
    return unit


def autobackup_settings(state, action):
    _timer_control(["vps-autoscript-backup.timer",
                    "vps-autoscript-autobackup.timer"], action, "autobackup")
    if action == "status":
        files = sorted(os.listdir(backup_dir())) if os.path.isdir(
            backup_dir()) else []
        print(t('backups in {p0}: {p1}', p0=backup_dir(), p1=len(files))
              + (t(', newest {p0}', p0=files[-1]) if files else ""))
        print(t('rclone remote: {p0}', p0=state.get('rclone_remote') or t('not set')))


def rclone_backup(state, remote=None, clear=False):
    if clear:
        state["rclone_remote"] = ""
        save_state(state)
        print(t('rclone remote cleared; autobackup stays local'))
        return
    if remote:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+:[^\s]*", remote):
            die(t('remote must look like name:path, as configured in rclone itself (run rclone config first; no credentials live here)'))
        state["rclone_remote"] = remote
        save_state(state)
    if not state.get("rclone_remote"):
        die(t('no rclone remote set; use rclone-backup --remote name:path'))
    # The local backup is written first either way; an explicit rclone
    # request then fails loudly if the copy cannot be made.
    auto_backup(state, rclone_required=True)


def autokill_status():
    """The enforce timer as values, or None when there is no unit."""
    unit = "vps-autoscript-enforce.timer"
    if not TEST_MODE and not unit_exists(unit):
        return None
    return {"unit": unit, "enabled": _unit_enabled(unit),
            "active": _unit_active(unit)}


def autokill_settings(action):
    """The multi-login killer is the minutely enforce timer: IP limits for
    Xray, newest-session termination for SSH. This switches that timer."""
    return _timer_control(["vps-autoscript-enforce.timer"], action,
                          "autokill/enforce")


QUIC_NOTE = ("Forces YouTube and similar apps from QUIC to TCP inside "
             "Xray. Can help streaming on SMARTY/Three. Hysteria2, DNS, "
             "calls and games are not affected. Turn it off if an app "
             "needs QUIC.")


def quic_block(state, action="status"):
    """Optional Xray-only UDP 443 (QUIC) block, off by default.

    Stored in state.json, so account re-renders, installer reruns and
    backup/restore (which carry the whole state) all keep it.
    """
    action = (action or "status").lower()
    if action in ("enable", "on", "disable", "off", "toggle"):
        wanted = (not state.get("block_quic") if action == "toggle"
                  else action in ("enable", "on"))
        if wanted != bool(state.get("block_quic")):
            old = bool(state.get("block_quic"))
            state["block_quic"] = wanted
            try:
                render_xray(state)  # binary-tested before it is swapped in
            except BaseException:
                state["block_quic"] = old
                raise
            save_state(state)
    elif action != "status":
        die(t('quic-block action must be enable, disable, toggle or status'))
    print(t('QUIC block (Xray UDP 443): {p0}', p0=t('ON') if state.get('block_quic') else 'OFF'))
    print(t(QUIC_NOTE))
    return bool(state.get("block_quic"))


# --- Telegram bot controls and notifications -------------------------------

def _telegram_credentials(path=None):
    values = {}
    try:
        with open(path or TELEGRAM_ENV, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    key, value = line.split("=", 1)
                    values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        return None, []
    admins = [int(p) for p in values.get("TELEGRAM_ADMINS", "").split(",")
              if p.strip().isdigit()]
    return values.get("TELEGRAM_TOKEN") or None, admins


def notify(state, text):
    """Best-effort Telegram note to the admins. Never carries a secret,
    password or client link, and never fails the operation that sent it."""
    if TEST_MODE or not state.get("telegram_notify", True):
        return False
    token, admins = _telegram_credentials()
    if not token or not admins:
        return False
    sent = False
    for admin in admins:
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data=json.dumps({"chat_id": admin,
                             "text": f"[{state.get('domain', 'vps')}] {text}"}
                            ).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                response.read()
            sent = True
        except (OSError, urllib.error.URLError):
            pass  # a dead bot must not break account creation
    return sent


def bot_notification(state, action):
    if action == "status":
        token, admins = _telegram_credentials()
        print(t('notifications: {p0}; bot {p1}', p0='on' if state.get('telegram_notify', True) else 'off', p1=t('configured for ') + str(len(admins)) + ' admin(s)' if token else t('not set up (menu setup-telegram)')))
        return
    state["telegram_notify"] = action == "enable"
    save_state(state)
    print(t('Telegram notifications {p0} (account created, expired accounts removed; never secrets)', p0='enabled' if action == 'enable' else 'disabled'))


def bot_control(action):
    unit = "vps-autoscript-telegram"
    if action == "remove":
        system_run(["systemctl", "disable", "--now", unit], check=False)
        if os.path.isfile(TELEGRAM_ENV):
            os.unlink(TELEGRAM_ENV)
        print(t('Telegram bot stopped, disabled and its token file deleted'))
        return
    if action == "status":
        if TEST_MODE:
            print(t('bot status is not available in test mode'))
            return
        for query in ("is-enabled", "is-active"):
            result = subprocess.run(["systemctl", query, unit],
                                    capture_output=True, text=True)
            print(f"{unit} {query}: {result.stdout.strip() or 'unknown'}")
        return
    if action not in ("start", "stop", "restart"):
        die(t('bot takes start, stop, restart, status or remove'))
    if action == "start" and not _telegram_credentials()[0]:
        die(t('no bot configured yet; run menu setup-telegram'))
    system_run(["systemctl", action, unit])
    print(t('Telegram bot {p0}ed', p0=action) if action != "stop"
          else t('Telegram bot stopped'))


# --- Web panel (web_panel.py, HTTPS 2083) -----------------------------------
# No default password: an unconfigured panel serves only a first-visit
# setup page guarded by a random one-time code, which status below shows
# the owner. The password prompt, credential and code files are
# web_panel.py's alone -- this file never sees a panel password, it only
# runs the subprocess and works the systemd unit around it.

def _web_panel_path():
    """web_panel.py as installed, else beside this file (a repo checkout)."""
    candidates = [f"{LIB_DIR}/web_panel.py",
                  os.path.join(os.path.dirname(
                      os.path.realpath(__file__)), "web_panel.py")]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return candidates[0]


def _web_panel_run(*args):
    path = _web_panel_path()
    if not os.path.isfile(path):
        die(t('{p0} is missing; rerun install.sh (or menu update --yes) to install the web panel', p0=path))
    # Hand over the paths this process is using, so an ETC_DIR or port
    # override can never leave the two files talking about different
    # credential files. stdio is inherited: set-password prompts the
    # owner on the terminal, hidden, and nothing is captured here.
    env = {**os.environ, "VPS_AUTOSCRIPT_PANEL_AUTH": WEB_PANEL_AUTH,
           "VPS_AUTOSCRIPT_PANEL_PORT": str(WEB_PANEL_PORT)}
    return subprocess.run([sys.executable, path, *args], env=env)


def _web_panel_setup_code():
    """Pending one-time code from web_panel.py, or '' when configured."""
    path = _web_panel_path()
    if not os.path.isfile(path):
        return ""
    env = {**os.environ, "VPS_AUTOSCRIPT_PANEL_AUTH": WEB_PANEL_AUTH,
           "VPS_AUTOSCRIPT_PANEL_PORT": str(WEB_PANEL_PORT)}
    try:
        out = subprocess.run([sys.executable, path, "setup-code"], env=env,
                             capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def _web_panel_unit_present():
    return TEST_MODE or unit_exists(WEB_PANEL_UNIT)


def web_panel_control(state, action="status", yes=False):
    url = _web_panel_url(state)
    if action == "status":
        configured = _web_panel_configured()
        print(t('web panel: {p0}  {p1}', p0='configured' if configured else t('not set up'), p1=url))
        print(t('unit:      {p0} {p1}', p0=WEB_PANEL_UNIT, p1=_unit_state(WEB_PANEL_UNIT))
              + ("" if TEST_MODE else
                 f", {'enabled' if _unit_enabled(WEB_PANEL_UNIT) else 'disabled'}"))
        print(t('port:      TCP {p0} ', p0=WEB_PANEL_PORT)
              + (t('listening') if WEB_PANEL_PORT in listening_ports()["tcp"]
                 else t('not listening')))
        print(t('code:      {p0}', p0=_web_panel_path())
              + ("" if os.path.isfile(_web_panel_path()) else t('  (MISSING)')))
        if not configured:
            code = _web_panel_setup_code()
            if code:
                print(t('setup code: {p0}', p0=code))
            print(t('no default password exists. Open the URL above and create the admin account with that one-time code (or in the terminal: menu web-panel setup)'))
        return
    if action == "setup":
        if _web_panel_run("set-password").returncode != 0:
            die(t('the panel password was not set; nothing was changed'))
        if not _web_panel_configured():
            die(t('set-password reported success but {p0} is still absent; the panel is NOT set up', p0=WEB_PANEL_AUTH))
        if not _web_panel_unit_present():
            print(t('password set, but the {p0} unit is missing; rerun install.sh to install it, then: menu web-panel start', p0=WEB_PANEL_UNIT))
            return
        # Restart, not just start: a reset password must take over from a
        # panel that is already running on the old one.
        system_run(["systemctl", "enable", WEB_PANEL_UNIT])
        system_run(["systemctl", "restart", WEB_PANEL_UNIT])
        print(t('web panel ready: {p0}', p0=url) if TEST_MODE
              or _unit_active(WEB_PANEL_UNIT)
              else t('password set and the unit enabled, but it is not active; see: journalctl -u {p0}', p0=WEB_PANEL_UNIT))
        return
    if action in ("start", "restart"):
        if not _web_panel_unit_present():
            die(t('the {p0} unit is missing; rerun install.sh', p0=WEB_PANEL_UNIT))
        if action == "start":
            system_run(["systemctl", "enable", "--now", WEB_PANEL_UNIT])
        else:
            system_run(["systemctl", "restart", WEB_PANEL_UNIT])
        print(t('web panel {p0}: {p1}', p0=t('enabled and started') if action == 'start' else 'restarted', p1=url))
        return
    if action == "stop":
        # Disabled as well as stopped, so a reboot or an installer rerun
        # does not quietly bring back a panel the owner switched off.
        system_run(["systemctl", "disable", "--now", WEB_PANEL_UNIT],
                   check=False)
        print(t('web panel stopped and disabled (password kept; menu web-panel start switches it back on)'))
        return
    if action == "clear":
        if not _web_panel_configured():
            print(t('no panel credentials to clear'))
            return
        if not yes:
            try:
                answer = input("type YES to delete the web panel "
                               "credentials: ").strip()
            except EOFError:
                answer = ""
            if answer != "YES":
                print(t('cancelled; the panel credentials are untouched'))
                return
        # Down first, so nothing keeps serving on credentials that are
        # about to stop existing; back up after, serving only the
        # first-visit setup page under a fresh one-time code.
        system_run(["systemctl", "stop", WEB_PANEL_UNIT], check=False)
        if os.path.isfile(_web_panel_path()):
            if _web_panel_run("clear-credentials").returncode != 0:
                die(t('clear-credentials failed; the panel is stopped, but check {p0} by hand', p0=WEB_PANEL_AUTH))
        elif os.path.isfile(WEB_PANEL_AUTH):
            os.unlink(WEB_PANEL_AUTH)  # panel code gone; still honour this
        if _web_panel_unit_present():
            system_run(["systemctl", "enable", "--now", WEB_PANEL_UNIT],
                       check=False)
        code = _web_panel_setup_code()
        print(t('web panel credentials deleted; first-visit setup is ready at {p0}', p0=url))
        if code:
            print(t('setup code: {p0}', p0=code))
        return
    die(t('web-panel takes status, setup, start, stop, restart or clear'))


# --- Cloudflare DNS, update, SlowDNS, UDP ----------------------------------

def zone_candidates(domain):
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def _cloudflare(token, method, path, payload=None, opener=None):
    request = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4{path}",
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json"},
        method=method)
    try:
        with (opener or urllib.request.urlopen)(request, timeout=30) as r:
            body = json.loads(r.read().decode())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        die(t('Cloudflare API {p0} {p1} failed (HTTP {p2}): {p3}', p0=method, p1=path, p2=exc.code, p3=detail))
    if not body.get("success"):
        die(t('Cloudflare API error: {p0}', p0=body.get('errors')))
    return body.get("result")


def cloudflare_dns(state, domain=None, ip=None, proxied=False,
                   token=None, quiet=False):
    """Point an A record at this server with the operator's own token.

    The token comes from $CLOUDFLARE_API_TOKEN or a hidden prompt, is used
    for this one run and is never stored. DNS-only by default, because a
    proxied record breaks most of these protocols outright.
    """
    domain = domain or state["domain"]
    if not DOMAIN_RE.match(domain):
        die(t('that does not look like a domain: {p0}', p0=domain))
    ip = ip or server_ipv4()
    if not ip or ipaddress.ip_address(ip).is_private:
        die(t("this server's route address is {p0}, which is not a public A record; give --ip with the public address", p0=ip or 'unknown'))
    # Explicit parameter (a panel, in memory only), then the
    # environment, then the hidden terminal prompt.
    token = token or os.environ.get("CLOUDFLARE_API_TOKEN")
    if not token:
        token = getpass.getpass(t('Cloudflare API token (Zone DNS edit)') + ": ")
    token = token.strip()
    if not token:
        die(t('no Cloudflare token given'))
    zone = None
    for candidate in zone_candidates(domain):
        zones = _cloudflare(token, "GET",
                            f"/zones?name={urllib.parse.quote(candidate)}")
        if zones:
            zone = zones[0]
            break
    if not zone:
        die(t('no Cloudflare zone found for {p0} with that token', p0=domain))
    records = _cloudflare(
        token, "GET",
        f"/zones/{zone['id']}/dns_records?type=A&name="
        f"{urllib.parse.quote(domain)}")
    payload = {"type": "A", "name": domain, "content": ip, "ttl": 120,
               "proxied": bool(proxied)}
    if records:
        _cloudflare(token, "PUT",
                    f"/zones/{zone['id']}/dns_records/{records[0]['id']}",
                    payload)
        action = "updated"
    else:
        _cloudflare(token, "POST", f"/zones/{zone['id']}/dns_records", payload)
        action = "created"
    others = max(0, len(records or []) - 1)
    # The terminal's own two sentences, reused, not a panel copy.
    template = ('updated A record {p0} -> {p1} in zone {p2} ({p3})'
                if action == "updated" else
                'created A record {p0} -> {p1} in zone {p2} ({p3})')
    message = (t(template, p0=domain, p1=ip, p2=zone['name'],
                 p3=t('proxied') if proxied else t('DNS only'))
               + (t('; {p0} other A record(s) for that name were left alone',
                    p0=others) if others else ""))
    if not quiet:   # a panel thread must not print into a capture
        print(message)
    # Secret-free by construction: panels show this, never the token.
    return {"action": action, "domain": domain, "ip": ip,
            "zone": zone["name"], "proxied": bool(proxied),
            "other_records": others, "message": message}


# --- Released versions: check, update, repair, rollback ------------------
#
# install.sh carries SCRIPT_VERSION and, only after its verification has
# passed, writes the marker at VERSION_FILE: edition, version, the
# SHA-256 of the exact installer file that ran (empty when it was piped
# in and there was no file to hash), and when. versions.json on main
# lists the releases; each entry names an exact commit and the SHA-256
# of that commit's install.sh, so a moved branch can never change what
# a version means. See RELEASING.md for how a release is made.
#
# A panel only ever sends a version and an action (update, repair or
# rollback). Everything else -- whether that action is allowed for this
# install, which commit it is, what hash it must have -- is resolved
# and checked here, again at download time and again before the file
# runs. The detached job still carries only the SHA-256; the release
# record beside the download says what that hash was verified as.

_VERSION_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_RELEASE_ACTIONS = ("update", "repair", "rollback")
_INSTALLER_MAX = 5_000_000
_VERSIONS_MAX = 1_000_000


def version_tuple(version):
    """(major, minor, patch) for a strict X.Y.Z, else None.

    No leading zeros, no suffixes, and short enough that a version can
    always ride in a Telegram callback. Numeric, so 1.10.0 is newer
    than 1.9.0, which a text sort would get backwards.
    """
    if not isinstance(version, str) or len(version) > 20:
        return None
    match = _VERSION_RE.fullmatch(version)
    return tuple(int(part) for part in match.groups()) if match else None


def installed_version(path=None):
    """The validated version marker, or None when there is not one.

    Missing, unreadable, another edition's, or malformed are all the
    same honest answer -- unknown -- never a guess. An empty
    installer_sha256 is valid: the installer was piped in, so there was
    no exact file to hash.
    """
    try:
        with open(path or VERSION_FILE, encoding="utf-8") as fh:
            marker = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(marker, dict) or marker.get("edition") != EDITION:
        return None
    if version_tuple(marker.get("version")) is None:
        return None
    digest = marker.get("installer_sha256") or ""
    if not isinstance(digest, str) or (
            digest and not re.fullmatch(r"[0-9a-f]{64}", digest)):
        return None
    installed_at = marker.get("installed_at")
    return {"edition": EDITION, "version": marker["version"],
            "installer_sha256": digest,
            "installed_at": installed_at if isinstance(installed_at, str)
            else ""}


def _version_suffix():
    """' · v1.0.0' for a header, or nothing when unknown."""
    marker = installed_version()
    return f" · v{marker['version']}" if marker else ""


def version_badge():
    """Prominent header badge; unknown is said, never guessed."""
    marker = installed_version()
    if marker:
        return f"[ v{marker['version']} ]"
    return f"[ {t('Installed version')}: {t('unknown')} ]"


def validate_versions_manifest(data):
    """A versions.json this edition can trust, releases oldest first.

    Strict on purpose: the right edition, exactly the known fields,
    strict versions with no duplicates, full commit and installer
    hashes, a real release date and a state format. Anything else is
    refused whole rather than partly believed.
    """
    def invalid():
        die(t('the versions list is not valid; refusing to use it'))

    if not isinstance(data, dict) or set(data) != {"edition", "versions"}:
        invalid()
    if data["edition"] != EDITION or not isinstance(data["versions"], list):
        invalid()
    versions, seen, commits = [], set(), set()
    for entry in data["versions"]:
        if not isinstance(entry, dict) or set(entry) != {
                "version", "commit", "installer_sha256", "released",
                "state_version"}:
            invalid()
        version = entry["version"]
        if version_tuple(version) is None or version in seen:
            invalid()
        if not isinstance(entry["commit"], str) or not re.fullmatch(
                r"[0-9a-f]{40}", entry["commit"]) \
                or entry["commit"] in commits:
            invalid()
        if not isinstance(entry["installer_sha256"], str) \
                or not re.fullmatch(r"[0-9a-f]{64}",
                                    entry["installer_sha256"]):
            invalid()
        released = entry["released"]
        if not isinstance(released, str) or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}", released):
            invalid()
        try:
            datetime.date.fromisoformat(released)
        except ValueError:
            invalid()
        state_version = entry["state_version"]
        if not isinstance(state_version, int) \
                or isinstance(state_version, bool) or state_version < 1:
            invalid()
        seen.add(version)
        commits.add(entry["commit"])
        versions.append({key: entry[key] for key in (
            "version", "commit", "installer_sha256", "released",
            "state_version")})
    versions.sort(key=lambda e: version_tuple(e["version"]))
    return {"edition": EDITION, "versions": versions}


def _fetch_bytes(url, limit, opener=None, timeout=30):
    try:
        with (opener or urllib.request.urlopen)(url, timeout=timeout) \
                as response:
            return response.read(limit + 1)
    except (OSError, ValueError) as exc:
        die(t('could not fetch {p0}: {p1}', p0=url, p1=exc))


def fetch_versions(opener=None, url=None):
    """The released versions list from main, validated."""
    body = _fetch_bytes(url or VERSIONS_URL, _VERSIONS_MAX, opener)
    if len(body) > _VERSIONS_MAX:
        die(t('the versions list is not valid; refusing to use it'))
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        die(t('the versions list is not valid; refusing to use it'))
    return validate_versions_manifest(data)


def _current_state_version(state=None):
    if state is None:
        try:
            state = load_state()
        except ManageError:
            return STATE_VERSION
    value = state.get("version") if isinstance(state, dict) else None
    if not isinstance(value, int) or isinstance(value, bool):
        return STATE_VERSION
    return max(STATE_VERSION, value)


def _status_from(manifest):
    versions = manifest["versions"]
    marker = installed_version()
    latest = versions[-1] if versions else None
    status = {"state": "empty", "installed": marker, "latest": latest,
              "versions": versions, "previous": [], "repair": None,
              "installed_release": None, "error": ""}
    if not versions:
        return status
    if marker is None:
        # No marker: the latest release, or one below it with a warning.
        # The latest itself is an update, never a "rollback" to unknown.
        status.update(state="unknown", previous=versions[:-1])
        return status
    current = version_tuple(marker["version"])
    status["previous"] = [e for e in versions
                          if version_tuple(e["version"]) < current]
    matching = next((e for e in versions
                     if e["version"] == marker["version"]), None)
    status["installed_release"] = matching
    if matching and marker["installer_sha256"] != \
            matching["installer_sha256"]:
        # A different file than the release, or no hash at all (piped
        # in): reinstalling that exact version is the repair.
        status["repair"] = matching
    if current < version_tuple(latest["version"]):
        status["state"] = "update"
    elif current > version_tuple(latest["version"]):
        status["state"] = "newer"
    elif status["repair"]:
        status["state"] = "repair"
    else:
        status["state"] = "latest"
    return status


def update_status(state=None, manifest=None, opener=None):
    """Where this install stands: empty, latest, update, repair, newer,
    unknown or error. A fetch or list failure is a state with the reason
    in it, so a panel can show it instead of dying."""
    try:
        manifest = (validate_versions_manifest(manifest)
                    if manifest is not None else fetch_versions(opener))
    except ManageError as exc:
        return {"state": "error", "installed": installed_version(),
                "latest": None, "versions": [], "previous": [],
                "repair": None, "installed_release": None,
                "error": str(exc)}
    return _status_from(manifest)


def update_status_message(status):
    """The one sentence every surface shows for a status."""
    marker, latest = status["installed"], status["latest"]
    if status["state"] == "error":
        return status["error"]
    if status["state"] == "empty":
        return t('No released versions are listed yet, so there is nothing to update or roll back to.')
    if status["state"] == "latest":
        message = t('You are on the latest version ({p0}).',
                    p0=latest["version"])
    elif status["state"] == "update":
        message = t('Version {p0} is available.', p0=latest["version"])
    elif status["state"] == "newer":
        message = t('The installed version ({p0}) is newer than the latest release ({p1}).',
                    p0=marker["version"], p1=latest["version"])
    elif status["state"] == "unknown":
        message = t('The installed version is unknown (no version marker). You can install the latest release ({p0}), or a previous one at your own risk.',
                    p0=latest["version"])
    else:   # repair, said below
        message = ""
    if status["repair"]:
        repair = t('This install does not match the released {p0} installer, so it can be repaired by reinstalling that exact version.',
                   p0=status["repair"]["version"])
        message = f"{message} {repair}".strip()
    return message


def release_action_label(action, version):
    if action == "rollback":
        return t('Rollback to {p0}', p0=version)
    if action == "repair":
        return t('Repair {p0}', p0=version)
    return t('Update to {p0}', p0=version)


def update_actions(status):
    """The check screen's offers: update and/or repair, never rollback
    (that has its own list and its own warning)."""
    actions = []
    if status["state"] in ("update", "unknown") and status["latest"]:
        actions.append(("update", status["latest"]))
    if status.get("installed_release"):
        actions.append(("repair", status["installed_release"]))
    return [{"action": action, "version": entry["version"],
             "released": entry["released"],
             "label": release_action_label(action, entry["version"])}
            for action, entry in actions]


def rollback_warning():
    return t('Rollback reinstalls an older script over this server. It keeps accounts, settings and certificates, but it is not a snapshot: packages are not downgraded, newer files or units may remain, and an older script may refuse a newer OS. A backup is taken first.')


def _eligible_release(status, version, action, state=None):
    """The release a version+action may install on this server, or die.

    Update is only ever the latest, repair only the installed version
    whose file does not match, rollback only a listed version below
    this install (below the latest when the install is unknown). A
    release for an older state format than this server's is refused
    outright: old code misreading new state is how accounts get lost.
    """
    if action not in _RELEASE_ACTIONS or version_tuple(version) is None:
        die(t('that version or action is not available for this install; check for updates again'))
    if action == "update":
        offered = ([status["latest"]]
                   if status["state"] in ("update", "unknown")
                   and status["latest"] else [])
    elif action == "repair":
        offered = ([status["installed_release"]]
                   if status.get("installed_release") else [])
    else:
        offered = status["previous"]
    entry = next((e for e in offered if e["version"] == version), None)
    if entry is None:
        die(t('that version or action is not available for this install; check for updates again'))
    if entry["state_version"] < _current_state_version(state):
        die(t('version {p0} is for an older state format than this server uses; refusing to install it',
              p0=version))
    return entry


def _verify_installer(script, entry):
    """Size, SHA-256, edition and SCRIPT_VERSION, all as released."""
    digest = hashlib.sha256(script).hexdigest()
    text = script.decode("utf-8", "replace")
    edition = re.search(r'(?m)^SCRIPT_EDITION="([^"]+)"$', text)
    version = re.search(r'(?m)^SCRIPT_VERSION="([^"]+)"$', text)
    if not 1000 <= len(script) <= _INSTALLER_MAX \
            or digest != entry["installer_sha256"] \
            or not edition or edition.group(1) != EDITION \
            or not version or version.group(1) != entry["version"]:
        die(t('the downloaded installer for {p0} did not match the released version, edition or SHA-256; refusing it',
              p0=entry["version"]))
    return digest


def download_release(version, action, state=None, manifest=None,
                     opener=None):
    """Download one released installer from its exact commit, verified.

    Under the system-jobs directory, never /tmp: the Telegram unit has
    PrivateTmp=yes, so a detached job could not see a bot's mkstemp
    file. The name carries the SHA-256, the record beside it says which
    release and action that hash was verified as, and run_update
    re-verifies both, so confirming installs the exact file shown.
    """
    manifest = (validate_versions_manifest(manifest)
                if manifest is not None else fetch_versions(opener))
    entry = _eligible_release(_status_from(manifest), version, action,
                              state)
    url = f"{REPO_RAW_BASE}/{entry['commit']}/install.sh"
    script = _fetch_bytes(url, _INSTALLER_MAX, opener, timeout=60)
    digest = _verify_installer(script, entry)
    directory = os.path.join(_ensure_system_jobs_dir(), "downloads")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(directory, 0o700)
    path = os.path.join(directory, f"install-{digest}.sh")
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".install-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(script)
        os.chmod(tmp, 0o700)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    record = {"edition": EDITION, "version": entry["version"],
              "action": action, "commit": entry["commit"],
              "installer_sha256": digest,
              "state_version": entry["state_version"],
              "released": entry["released"], "url": url,
              "bytes": len(script)}
    atomic_write(os.path.join(directory, f"install-{digest}.json"),
                 json.dumps(record, indent=2) + "\n", 0o600)
    return {**record, "sha256": digest, "path": path}


def _downloaded_release(digest):
    """(path, release record) for a download, everything re-verified."""
    if not re.fullmatch(r"[0-9a-f]{64}", str(digest or "")):
        die(t('update needs the SHA-256 of a downloaded installer'))
    directory = os.path.join(SYSTEM_JOBS_DIR, "downloads")
    path = os.path.join(directory, f"install-{digest}.sh")
    try:
        with open(path, "rb") as fh:
            script = fh.read()
    except OSError:
        die(t('that downloaded installer is no longer here; download it again'))
    if hashlib.sha256(script).hexdigest() != digest:
        die(t('the downloaded installer no longer matches its SHA-256; refusing to run it'))
    try:
        with open(os.path.join(directory, f"install-{digest}.json"),
                  encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, ValueError):
        record = None
    if not isinstance(record, dict) or record.get("edition") != EDITION \
            or version_tuple(record.get("version")) is None \
            or record.get("action") not in _RELEASE_ACTIONS \
            or not re.fullmatch(r"[0-9a-f]{40}",
                                str(record.get("commit") or "")) \
            or record.get("installer_sha256") != digest \
            or not isinstance(record.get("state_version"), int) \
            or isinstance(record.get("state_version"), bool) \
            or record["state_version"] < 1 \
            or record.get("bytes") != len(script):
        die(t('that downloaded installer has no valid release record; download it again'))
    _verify_installer(script, record)
    return path, record


def _downloaded_update(digest):
    return _downloaded_release(digest)[0]


def downloaded_release(version, action, state=None, manifest=None,
                       opener=None):
    """The already-downloaded installer for a version+action.

    What a web confirmation resolves to: the client sent only the
    version and the action, the released list is read again here, and
    the file on disk must still be that release's exact installer.
    """
    manifest = (validate_versions_manifest(manifest)
                if manifest is not None else fetch_versions(opener))
    entry = _eligible_release(_status_from(manifest), version, action,
                              state)
    path, record = _downloaded_release(entry["installer_sha256"])
    if record["version"] != entry["version"] \
            or record["action"] != action \
            or record["commit"] != entry["commit"]:
        die(t('that downloaded installer has no valid release record; download it again'))
    return {**record, "sha256": entry["installer_sha256"], "path": path}


def run_update(state, digest):
    """Run one already-downloaded, hash-reverified release installer.

    A backup first, and a failed backup means nothing runs. The
    installer is pointed at its own commit, so the components it
    fetches and hash-checks are that release's, never a branch's.
    """
    path, record = _downloaded_release(digest)
    if record["state_version"] < _current_state_version(state):
        die(t('version {p0} is for an older state format than this server uses; refusing to install it',
              p0=record["version"]))
    try:
        backup(state)
    except Exception as exc:
        die(t('the backup before installing failed, so nothing was run: {p0}',
              p0=exc))
    bot_active = _unit_active("vps-autoscript-telegram")
    env = dict(os.environ,
               VPS_AUTOSCRIPT_RAW=f"{REPO_RAW_BASE}/{record['commit']}")
    system_run(["bash", path, "--domain", state["domain"],
                "--skip-dns-check"], env=env)
    if bot_active:
        # The installer restarts the stack but not the bot, which would
        # otherwise keep running the old code from memory. Active only:
        # an update never switches a bot on.
        system_run(["systemctl", "restart", "vps-autoscript-telegram"],
                   check=False)
        print(t('Telegram bot restarted on the new code'))


def version_report():
    marker = installed_version()
    print(f"{BRAND_NAME} · {DISPLAY_NAME}")
    print(f"{t('Installed version')}: "
          f"{marker['version'] if marker else t('unknown')}")
    if marker:
        print(EDITION + (f" · {marker['installed_at']}"
                         if marker["installed_at"] else ""))
    return marker


def _print_update_status(status):
    marker = status["installed"]
    print(f"{t('Installed version')}: "
          f"{marker['version'] if marker else t('unknown')}")
    if status["state"] == "error":
        die(status["error"])
    print(update_status_message(status))


def _print_download(info):
    print(t('downloaded {p0}\n  {p1} bytes, sha256 {p2}\n  saved to {p3}',
            p0=info['url'], p1=info['bytes'], p2=info['sha256'],
            p3=info['path']))


def update_script(state, yes=False, repair=False):
    """Check the releases and, only with --yes, install the latest.

    Without --yes it downloads the exact release installer, shows the
    size and sha256, and stops: piping the internet into bash unseen is
    how the old scripts got their reputation. A repair-only install is
    repaired; the latest, an empty list or a newer install has nothing
    to do and says so.
    """
    status = update_status(state)
    _print_update_status(status)
    actions = update_actions(status)
    if repair:
        actions = [a for a in actions if a["action"] == "repair"]
    elif not status["repair"]:
        # A clean install is a no-op without --repair.
        actions = [a for a in actions if a["action"] == "update"]
    if not actions:
        return status
    chosen = next((a for a in actions if a["action"] == "update"),
                  actions[0])
    info = download_release(
        chosen["version"], chosen["action"], state,
        manifest={"edition": EDITION, "versions": status["versions"]})
    _print_download(info)
    if not yes:
        print(t('not run. Run the same command with --yes to install it.'))
        return info
    run_update(state, info["sha256"])
    return info


def rollback_script(state, version=None, yes=False):
    """The previous releases, or one of them installed with --yes."""
    status = update_status(state)
    _print_update_status(status)
    if not status["previous"]:
        print(t('No previous versions are available.'))
        return status
    if version is None:
        print(t('Previous versions') + ":")
        for entry in reversed(status["previous"]):
            print(f"  {entry['version']} · {entry['released']}")
        print(t('Run menu rollback VERSION to choose one.'))
        return status
    print(rollback_warning())
    info = download_release(
        version, "rollback", state,
        manifest={"edition": EDITION, "versions": status["versions"]})
    _print_download(info)
    if not yes:
        print(t('not run. Run the same command with --yes to install it.'))
        return info
    run_update(state, info["sha256"])
    return info

# --- DNSTT (DNS tunnel to OpenSSH) and the UDP 53 multiplexer ------------------
#
# UDP 53 belongs to the multiplexer, not to any one tunnel: non-DNS
# traffic goes to Hysteria on 127.0.0.1:443, and TXT queries under the
# delegated DNSTT zone go to dnstt-server on 127.0.0.1:10053, whose
# upstream is OpenSSH on 127.0.0.1:2223 (root denied on that loopback
# route; SSH-WS stays on Dropbear). So DNSTT can be set up and taken away
# without touching Hysteria on 53, and iodine SlowDNS cannot share the
# port with either of them. DNSTT is slow and needs real NS delegation;
# nothing here can create those records at the registrar.

def _unit_state(unit):
    if TEST_MODE:
        return t('unknown (test mode)')
    if not unit_exists(unit):
        return t('not installed')
    result = subprocess.run(["systemctl", "is-active", unit],
                            capture_output=True, text=True)
    return result.stdout.strip() or "unknown"


def _unit_enabled(unit):
    if TEST_MODE or not unit_exists(unit):
        return False
    return subprocess.run(["systemctl", "is-enabled", "--quiet", unit],
                          capture_output=True).returncode == 0


def _restart_present(unit):
    """Restart a unit that exists; an absent one is the installer's job."""
    if TEST_MODE or not unit_exists(unit):
        return False
    system_run(["systemctl", "restart", unit])
    return True


def _udp53_existing():
    try:
        with open(UDP53_CONFIG, encoding="utf-8") as fh:
            config = json.load(fh)
        return config if isinstance(config, dict) else {}
    except (OSError, ValueError):
        return {}


def _mux_ipv4():
    """The address the multiplexer listens on, else the route address."""
    candidate = str(_udp53_existing().get("listen_ip") or "")
    try:
        parsed = ipaddress.ip_address(candidate)
        # The multiplexer binds one specific address and refuses the
        # wildcard, which would collide with systemd-resolved.
        if isinstance(parsed, ipaddress.IPv4Address) and not parsed.is_unspecified:
            return candidate
    except ValueError:
        pass
    return server_ipv4()


def _write_udp53(zone, required=True):
    """The multiplexer's whole config, keeping its listen address."""
    listen_ip = _mux_ipv4()
    if not listen_ip:
        if required:
            die(t("cannot work out this server's IPv4 address for the UDP 53 multiplexer; fix the network or write listen_ip into {p0} first", p0=UDP53_CONFIG))
        print(t('warning: no server IPv4 known, so {p0} was left alone', p0=UDP53_CONFIG))
        return None
    config = {"listen_ip": listen_ip, "listen_port": 53,
              "zone": zone or "", "dnstt": "127.0.0.1:10053",
              "hysteria": "127.0.0.1:443"}
    # No secret in here, and the multiplexer need not run as root.
    atomic_write(UDP53_CONFIG, json.dumps(config, indent=2) + "\n", 0o644)
    return config


def _dnstt_mtu_value(value):
    """One of DNSTT_MTUS for an int or digit text, else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    # int exactly: 512.0 equals 512 in a tuple, and is not a choice
    # any panel or the CLI can have saved.
    return value if type(value) is int and value in DNSTT_MTUS else None


def dnstt_mtu(state):
    """The saved MTU; missing or invalid is the 1231 default.

    An explicit valid value is kept exactly (see the migration
    note at DNSTT_MTUS).

    state["dnstt"]["mtu"] is additive, so the state version stays:
    older code reads the keys it knows and ignores this one, and a
    backup from before the selector simply has no mtu to restore.
    """
    info = state.get("dnstt") if isinstance(state, dict) else None
    value = _dnstt_mtu_value(info.get("mtu")) \
        if isinstance(info, dict) else None
    return DNSTT_DEFAULT_MTU if value is None else value


def _write_dnstt_env(domain, mtu):
    """The unit's whole env file, MTU always explicit."""
    atomic_write(DNSTT_ENV, f"DNSTT_DOMAIN={domain}\n"
                            f"DNSTT_MTU={mtu}\n", 0o644)


def sync_dnstt_env(state):
    """Rewrite an existing dnstt.env from state; True when written.

    The installer runs this on every rerun before the unit starts, so
    an env file from before the selector (domain only) gains the
    saved MTU and an invalid stored value becomes 1231. An absent
    env file is DNSTT switched off and stays absent -- enable and
    disable keep their exact meaning. The unit also carries
    Environment=DNSTT_MTU=1231 under the file, so even a domain-only
    env can never expand to an empty -mtu.
    """
    if not os.path.isfile(DNSTT_ENV):
        return False
    info = state.get("dnstt") if isinstance(state, dict) else None
    domain = info.get("domain") if isinstance(info, dict) else None
    if not (isinstance(domain, str) and DOMAIN_RE.match(domain)):
        domain = None
        try:
            with open(DNSTT_ENV, encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("DNSTT_DOMAIN="):
                        domain = line.split("=", 1)[1].strip().strip('"')
        except OSError:
            return False
        if not (domain and DOMAIN_RE.match(domain)):
            return False   # nothing honest to write; leave it alone
    _write_dnstt_env(domain, dnstt_mtu(state))
    return True


def _dnstt_pubkey():
    try:
        with open(f"{DNSTT_DIR}/server.pub", encoding="utf-8") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def _print_dnstt_records(ns, tns, ip, pubkey):
    print(t('DNS records to create at your DNS provider (exact):'))
    print(f"  A    {tns}  ->  {ip or '<this server IPv4>'}")
    print(t('  NS   {p0}  ->  {p1}', p0=ns, p1=tns))
    print(t('  (no AAAA for either name, and no other record under {p0})', p0=ns))
    print(t('DNSTT domain: {p0}', p0=ns))
    print(t('public key:   {p0}', p0=pubkey or 'missing'))
    print(t('upstream:     OpenSSH on 127.0.0.1:2223'))
    print(t('client: run dnstt-client against a DNS resolver on UDP 53 with this domain and public key, listening locally (say 127.0.0.1:1080), then SSH to that local port with an ordinary SSH account from this menu. It is a DNS tunnel: slow, and only as good as the resolver in the middle.'))


def _dnstt_names(state, ns=None, tns=None):
    """Validated (delegated zone, nameserver name), with the t./tns.
    defaults. Shared by the terminal menu and the Telegram panel, so
    both refuse exactly the same names."""
    domain = state["domain"].lower()
    ns = (ns or f"t.{domain}").strip().lower().rstrip(".")
    tns = (tns or f"tns.{domain}").strip().lower().rstrip(".")
    for label, value in ((t('NS domain'), ns), (t('nameserver name'), tns)):
        if not DOMAIN_RE.match(value):
            die(t('that {p0} does not look like a domain: {p1}', p0=label, p1=value))
    if ns == domain:
        die(t('refusing to delegate {p0} itself to DNSTT; use a subdomain such as t.{p1}', p0=domain, p1=domain))
    if tns == ns or tns.endswith("." + ns):
        die(t('the nameserver name {p0} must not be under the delegated zone {p1}: resolvers would need the zone to find the server that serves it', p0=tns, p1=ns))
    return ns, tns


def dnstt(state, action, ns=None, tns=None, mtu=None):
    action = (action or "status").strip().lower()
    if action == "show":
        action = "status"
    if mtu is not None and action != "mtu":
        die(t('only dnstt mtu takes an MTU value'))
    info = state.setdefault("dnstt", {})
    if action == "status":
        if info.get("enabled"):
            print(t('DNSTT: enabled'))
        elif info.get("domain"):
            print(t('DNSTT: set up but disabled (Hysteria on UDP 53 is unaffected)'))
        else:
            print(t('DNSTT: not set up. UDP 53 is the multiplexer, so Hysteria on 53 works without it; set it up with: menu dnstt setup'))
        for unit in (DNSTT_UNIT, UDP53_UNIT, HYSTERIA_UNIT):
            print(f"{unit}: {_unit_state(unit)}")
        print(t('multiplexer zone: {p0}', p0=_udp53_existing().get('zone') or '(none)'))
        print(t('DNSTT MTU: {p0}', p0=dnstt_mtu(state)))
        if info.get("domain"):
            ip = _mux_ipv4()
            _print_dnstt_records(info["domain"], info.get("tns", ""),
                                 None if ip == "0.0.0.0" else ip,
                                 _dnstt_pubkey())
        elif _dnstt_pubkey():
            print(t('public key: {p0}', p0=_dnstt_pubkey()))
        return
    if action == "mtu":
        wanted = _dnstt_mtu_value(mtu)
        if wanted is None:
            die(t('DNSTT MTU must be 1231, 1232, 1024 or 512'))
        if wanted == dnstt_mtu(state):
            sync_dnstt_env(state)   # an old env gains the explicit MTU
            print(t('DNSTT MTU is already {p0}; nothing restarted', p0=wanted))
            return wanted
        enabled = bool(info.get("enabled") and info.get("domain"))
        if enabled and not TEST_MODE and not unit_exists(DNSTT_UNIT):
            die(t('unit {p0} is not installed; rerun the installer', p0=DNSTT_UNIT))
        info["mtu"] = wanted
        save_state(state)
        if not enabled:
            sync_dnstt_env(state)
            print(t('DNSTT MTU set to {p0}; it applies when DNSTT is set up', p0=wanted))
            return wanted
        _write_dnstt_env(info["domain"], wanted)
        # DNSTT only: the multiplexer zone and Hysteria are untouched,
        # and dnstt-server reads -mtu at start, so this one restart
        # is the whole apply. Live DNSTT sessions drop, as on Restart.
        system_run(["systemctl", "restart", DNSTT_UNIT])
        if not TEST_MODE:
            time.sleep(1)
            if not _unit_active(DNSTT_UNIT):
                die(t('{p0} is not active after restart; see: journalctl -u {p1}', p0=DNSTT_UNIT, p1=DNSTT_UNIT))
        print(t('DNSTT MTU set to {p0}; DNSTT restarted', p0=wanted))
        return wanted
    if action == "disable":
        if TEST_MODE or unit_exists(DNSTT_UNIT):
            system_run(["systemctl", "disable", "--now", DNSTT_UNIT],
                       check=False)
        # The unit is conditional on this file, so removing it is what
        # keeps a stray "systemctl start" from reviving a tunnel the
        # multiplexer no longer routes to. Keys and state stay, so
        # setting it up again keeps the same public key.
        try:
            os.unlink(DNSTT_ENV)
        except OSError:
            pass
        info["enabled"] = False
        save_state(state)
        _write_udp53("", required=False)
        _restart_present(UDP53_UNIT)
        print(t('DNSTT disabled and the multiplexer zone cleared; Hysteria on UDP 53 keeps working. Keys kept, so setup again reuses the same public key'))
        return
    if action == "restart":
        if not info.get("enabled"):
            die(t('DNSTT is not enabled; set it up first'))
        if info.get("domain"):
            _write_dnstt_env(info["domain"], dnstt_mtu(state))
        if not TEST_MODE:
            for unit in (DNSTT_UNIT, UDP53_UNIT):
                if not unit_exists(unit):
                    die(t('unit {p0} is not installed; rerun the installer', p0=unit))
            system_run(["systemctl", "restart", DNSTT_UNIT])
            _restart_present(UDP53_UNIT)
            time.sleep(1)
            for unit in (DNSTT_UNIT, UDP53_UNIT):
                if not _unit_active(unit):
                    die(t('{p0} is not active after restart; see: journalctl -u {p1}', p0=unit, p1=unit))
        print(t('DNSTT and the UDP 53 multiplexer restarted'))
        return
    if action != "setup":
        die(t('dnstt takes setup, status, mtu, restart or disable'))
    ns, tns = _dnstt_names(state, ns, tns)
    ip = _mux_ipv4()
    if not ip or ip == "0.0.0.0":
        ip = server_ipv4()
    if not ip:
        die(t("cannot work out this server's IPv4 address, so there is no honest A record to print"))
    if not TEST_MODE:
        if not os.access(DNSTT_BIN, os.X_OK):
            die(t('{p0} is not present; rerun the installer before setting DNSTT up', p0=DNSTT_BIN))
        for unit in (DNSTT_UNIT, UDP53_UNIT):
            if not unit_exists(unit):
                die(t('unit {p0} is not installed; rerun the installer before setting DNSTT up', p0=unit))
    key, pub = f"{DNSTT_DIR}/server.key", f"{DNSTT_DIR}/server.pub"
    if os.path.isfile(key) != os.path.isfile(pub):
        die(t('only one of {p0} and {p1} exists; restore the pair or remove both on purpose, because generating over half a keypair would silently change the public key clients hold', p0=key, p1=pub))
    if not os.path.isfile(key):
        if not os.access(DNSTT_BIN, os.X_OK):
            die(t('{p0} is not present, so no DNSTT keypair can be generated', p0=DNSTT_BIN))
        os.makedirs(DNSTT_DIR, exist_ok=True)
        # Run for real even in test mode when a binary is there: it only
        # writes the two key files it was pointed at.
        result = subprocess.run(
            [DNSTT_BIN, "-gen-key", "-privkey-file", key,
             "-pubkey-file", pub], capture_output=True, text=True,
            timeout=30)
        if result.returncode != 0 or not (os.path.isfile(key)
                                          and os.path.isfile(pub)):
            die(t('dnstt-server -gen-key failed: ')
                + (result.stdout + result.stderr).strip()[:300])
    os.chmod(DNSTT_DIR, 0o700)
    os.chmod(key, 0o600)
    os.chmod(pub, 0o644)
    pubkey = _dnstt_pubkey()
    if not pubkey:
        die(t('{p0} is empty; refusing to set DNSTT up without a public key', p0=pub))
    if _unit_active("vps-autoscript-slowdns") or _unit_enabled(
            "vps-autoscript-slowdns"):
        print(t('iodine SlowDNS holds UDP 53 and cannot share it with the multiplexer, so vps-autoscript-slowdns is being disabled'))
        system_run(["systemctl", "disable", "--now",
                    "vps-autoscript-slowdns"], check=False)
    # The chosen MTU survives setup and reconfigure: replacing the
    # whole dnstt dict must not quietly put a carrier that needed
    # 512 back on the 1231 default. Restart, not enable --now,
    # so a unit already
    # running the old domain picks the new env up now.
    mtu = dnstt_mtu(state)
    _write_dnstt_env(ns, mtu)
    state["dnstt"] = {"domain": ns, "tns": tns, "enabled": True,
                      "mtu": mtu}
    save_state(state)
    _write_udp53(ns)
    if not TEST_MODE:
        system_run(["systemctl", "enable", DNSTT_UNIT])
        system_run(["systemctl", "restart", DNSTT_UNIT])
        _restart_present(UDP53_UNIT)
        time.sleep(1)
        for unit in (DNSTT_UNIT, UDP53_UNIT):
            if not _unit_active(unit):
                die(t('{p0} is not active after DNSTT setup; see: journalctl -u {p1}', p0=unit, p1=unit))
    print(t('DNSTT up on 127.0.0.1:10053 behind the UDP 53 multiplexer, upstream OpenSSH 127.0.0.1:2223. It answers nothing until these records exist and have propagated:'))
    _print_dnstt_records(ns, tns, ip, pubkey)


SLOWDNS_NOTE = ("SlowDNS here is iodine, and it is not DNSTT. Where the "
                "UDP 53 multiplexer is installed the port is Hysteria "
                "plus DNSTT, so iodine stays off; see: menu dnstt status")


def slowdns_status(state):
    """Real SlowDNS status, including whether setup can honestly run."""
    if unit_exists(UDP53_UNIT):
        refusal = t('UDP 53 is the Hysteria/DNSTT multiplexer on this server, so iodine cannot have the port as well. Use DNSTT (menu dnstt setup) for a DNS tunnel, or remove the multiplexer on purpose first')
    elif not os.access(SLOWDNS_SETUP, os.X_OK):
        refusal = t('{p0} is not present; SlowDNS (iodine) is an optional installer extra and needs an NS delegation for a subdomain as well, so there is nothing honest to run', p0=SLOWDNS_SETUP)
    else:
        refusal = None
    units = {}
    for unit in ("iodine", "vps-autoscript-slowdns", DNSTT_UNIT, UDP53_UNIT):
        if unit_exists(unit):
            result = subprocess.run(["systemctl", "is-active", unit],
                                    capture_output=True, text=True)
            units[unit] = result.stdout.strip() or "unknown"
    return {"script_present": os.path.isfile(SLOWDNS_SETUP),
            "script_path": SLOWDNS_SETUP,
            "udp53_listening": 53 in listening_ports()["udp"],
            "units": units, "setup_possible": refusal is None,
            "refusal": refusal, "note": SLOWDNS_NOTE}


def slowdns(state, action, extra=(), ns=None, password=None):
    if action == "setup":
        status = slowdns_status(state)
        if status["refusal"]:
            die(status["refusal"])
        env = {**os.environ, "DOMAIN": state["domain"]}
        if ns is not None or password is not None:
            # A panel form: the same rules the setup script enforces,
            # the password by environment only, never argv or a file
            # here, and its output captured for the panel.
            if not DOMAIN_RE.match(ns or ""):
                die(t('that does not look like a domain: {p0}', p0=ns))
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", password or ""):
                die(t('password must be 1-32 characters of A-Za-z0-9._-'))
            env["SLOWDNS_PASSWORD"] = password
            result = system_run([SLOWDNS_SETUP, "--ns", ns], env=env,
                                check=False, capture_output=True, text=True,
                                timeout=180)
            output = ((result.stdout or "") + (result.stderr or "")
                      ).replace(password, "<password>").strip()
            if result.returncode != 0:
                die(output[-1000:] or t('SlowDNS setup failed'))
            return output or t('SlowDNS setup done')
        system_run([SLOWDNS_SETUP, *extra], env=env)
        return
    status = slowdns_status(state)
    print(t('setup script: {p0} ({p1})',
            p0=t('present') if status['script_present'] else t('absent'),
            p1=status['script_path']))
    print(t('UDP 53: {p0}',
            p0=t('listening') if status['udp53_listening']
            else t('not listening')))
    for unit, value in status["units"].items():
        print(f"{unit}: {value}")
    print(t(status["note"]))
    return status

def udp_status():
    ports = listening_ports()
    # udpgw is a TCP gateway carrying UDP, not a UDP listener.
    for proto, port, what in (("tcp", 7100, "udpgw"), ("tcp", 7200, "udpgw"),
                              ("tcp", 7300, "udpgw"), ("udp", 1194, t('OpenVPN UDP')),
                              ("udp", 8388, t('Shadowsocks UDP')),
                              ("udp", 443, t('Hysteria2 direct'))):
        print(f"{proto} {port:<6} {what:<24} "
              f"{'listening' if port in ports[proto] else t('not listening')}")
    # A 53 socket alone proves nothing (systemd-resolved has one), and a
    # redirect range has no socket at all, so both are checked properly.
    print(t('udp {p0} {p1} {p2}  zone {p3}', p0=f"{53:<6}", p1=f"{'multiplexer':<24}", p2=_unit_state(UDP53_UNIT), p3=_udp53_existing().get('zone') or '(none)'))
    print(t('udp {p0} {p1} {p2}', p0=f"{'10053':<6}", p1=f"{t('DNSTT (loopback)'):<24}", p2=_unit_state(DNSTT_UNIT)))
    redirect = _hopping_redirect()
    print(t('udp {p0} {p1} ', p0=f"{'20000-30000':<6}", p1=f"{t('Hysteria hopping'):<24}")
          + (t('redirect to 443 present') if redirect
             else t('not checked') if redirect is None
             else t('redirect MISSING')))
    print(t('udp {p0} {p1} {p2}', p0=f"{53:<6}", p1=f"{t('iodine SlowDNS'):<24}", p2='listening' if _unit_active('vps-autoscript-slowdns') else 'off'))
    for unit in dict.fromkeys(OPTIONAL_SERVICES + SERVICES):
        if ("udpgw" in unit or "udp" in unit or "hysteria" in unit
                or "dnstt" in unit or unit == "danted") \
                and unit_exists(unit):
            result = subprocess.run(["systemctl", "is-active", unit],
                                    capture_output=True, text=True)
            print(f"{unit}: {result.stdout.strip()}")
    print(t('UDP for clients is Hysteria2 on 443, on 53 through the multiplexer and by port hopping, DNSTT to SSH if it was set up, badvpn-udpgw through the SSH tunnel, and OpenVPN and Shadowsocks UDP'))



# --------------------------------------------------------------------------
# Detached System & Tools jobs, and in-memory secret tools
#
# Change domain, TLS work, update and uninstall restart or delete the
# panel asking, so they must never run in a panel process, thread or
# child: systemd's default KillMode=control-group would kill all of
# those halfway. Each job is a transient systemd unit in its own
# cgroup, running the hidden `system-job run <id>` entry point. The job
# id is the only argument; parameters (never secrets) live in a
# root-only record, and the worker's stdout and stderr are the job log
# at file-descriptor level, so Certbot, apt, systemctl and installer
# output is captured as well as this file's own prints. Panels poll the
# record, so an outcome survives a panel restart, a domain change and a
# full update. Speedtest keeps its own long-standing thread and flock;
# it restarts nothing and this lock does not change its behaviour.
# --------------------------------------------------------------------------

_SYSTEM_JOB_TOOLS = ("restart-services", "change-domain",
                     "dropbear-version",
                     "fix-tls-certificate", "renew-tls-certificate",
                     "clear-cache", "clear-logs", "update-script",
                     "uninstall")
_SYSTEM_JOB_TIMEOUTS = {"restart-services": 600, "change-domain": 900,
                        "dropbear-version": 1800,
                        "fix-tls-certificate": 900,
                        "renew-tls-certificate": 900, "clear-cache": 600,
                        "clear-logs": 600, "update-script": 3600,
                        "uninstall": 900}
_SYSTEM_JOB_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_SECRET_TOOLS = {}
_SECRET_TOOLS_LOCK = threading.Lock()


def system_tool(tool_id):
    """(number, id, label, hint, kind) for a registry id, or die."""
    for number, (tid, label, hint, kind) in enumerate(SYSTEM_TOOLS, 1):
        if tid == tool_id:
            return number, tid, label, hint, kind
    die(t('no such system tool: {p0}', p0=tool_id))


def system_group(group):
    """(number, id, label, first, last) for a group number or id, or die."""
    for number, (gid, label, first, last) in enumerate(
            SYSTEM_TOOL_GROUPS, 1):
        if group in (number, gid, str(number)):
            return number, gid, label, first, last
    die(t('no such system tool: {p0}', p0=group))


def system_group_tools(group):
    """[(number, id, label, hint, kind)] for one group, terminal order."""
    _number, _gid, _label, first, last = system_group(group)
    return [(n, *tool) for n, tool in enumerate(SYSTEM_TOOLS, 1)
            if first <= n <= last]


def system_tool_group(tool_id):
    """The group tuple an option belongs to, for exact Back navigation."""
    number = system_tool(tool_id)[0]
    return next(system_group(n) for n, (_g, _l, first, last)
                in enumerate(SYSTEM_TOOL_GROUPS, 1)
                if first <= number <= last)


def _boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _ensure_system_jobs_dir():
    os.makedirs(SYSTEM_JOBS_DIR, mode=0o700, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(SYSTEM_JOBS_DIR, 0o700)
    return SYSTEM_JOBS_DIR


def _system_job_paths(job_id):
    if not _SYSTEM_JOB_ID_RE.match(str(job_id or "")):
        die(t('that is not a system job id'))
    return (os.path.join(SYSTEM_JOBS_DIR, f"{job_id}.json"),
            os.path.join(SYSTEM_JOBS_DIR, f"{job_id}.log"))


def _write_system_job(record):
    _ensure_system_jobs_dir()
    path, _log = _system_job_paths(record["id"])
    atomic_write(path, json.dumps(record, indent=2) + "\n", 0o600)


def _job_interrupted(record):
    if record.get("state") != "running":
        return False
    boot = _boot_id()
    if boot and record.get("boot_id") and record["boot_id"] != boot:
        return True
    timeout = _SYSTEM_JOB_TIMEOUTS.get(record.get("tool"), 900)
    return time.time() - float(record.get("created") or 0) > timeout + 600


def _read_system_job(job_id):
    path, _log = _system_job_paths(job_id)
    try:
        with open(path, encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict) or record.get("id") != job_id:
        return None
    if _job_interrupted(record):
        record["state"] = "interrupted"
        record["error"] = t('the server rebooted, or the job outlived its timeout, before it could report')
        record["finished"] = record.get("finished") or time.time()
        with contextlib.suppress(OSError):
            _write_system_job(record)
    return record


def system_jobs(limit=20):
    """Job records, newest first. Reading never takes the lock."""
    try:
        names = os.listdir(SYSTEM_JOBS_DIR)
    except OSError:
        return []
    records = []
    for name in names:
        if name.endswith(".json") and _SYSTEM_JOB_ID_RE.match(name[:-5]):
            record = _read_system_job(name[:-5])
            if record:
                records.append(record)
    records.sort(key=lambda r: float(r.get("created") or 0), reverse=True)
    return records[:limit]


def running_system_job():
    return next((r for r in system_jobs() if r.get("state") == "running"),
                None)


def latest_system_job():
    jobs = system_jobs(limit=1)
    return jobs[0] if jobs else None


def system_job(job_id, log_chars=12000):
    """One record plus a capped log tail, for a panel job screen."""
    record = _read_system_job(job_id)
    if record is None:
        die(t('that system job is no longer on record'))
    _path, log = _system_job_paths(job_id)
    if record.get("tool") == "uninstall":
        log = UNINSTALL_LOG_PATH
    try:
        with open(log, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - log_chars * 4))
            tail = fh.read().decode("utf-8", "replace")
    except OSError:
        tail = ""
    record = dict(record)
    record["log_tail"] = tail[-log_chars:]
    record["elapsed"] = max(
        0, int((record.get("finished") or time.time())
               - float(record.get("created") or time.time())))
    return record


@contextlib.contextmanager
def system_mutation_lock():
    """One mutating system operation at a time, across every surface.

    The flock covers synchronous and secret-bearing work; a detached
    job's running record covers the job after its starter lets go.
    Reads and status views never come here.
    """
    _ensure_system_jobs_dir()
    fh = open(os.path.join(SYSTEM_JOBS_DIR, ".lock"), "a+",
              encoding="utf-8")
    try:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            die(t('another system operation is already running; wait for it to finish'))
        running = running_system_job()
        if running:
            die(t('{p0} is already running (started {p1}); one system operation at a time',
                  p0=t(running.get('label') or running.get('tool')),
                  p1=time.strftime('%H:%M:%S', time.localtime(
                      float(running.get('created') or 0)))))
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()


def _validate_system_job(tool_id, params):
    """Whitelisted tool, whitelisted parameter shape. Re-run in the
    worker, because a button or a record is never proof by itself."""
    if tool_id not in _SYSTEM_JOB_TOOLS:
        die(t('{p0} does not run as a detached system job', p0=tool_id))
    params = dict(params or {})
    if tool_id == "dropbear-version":
        choice = str(params.get("choice") or "")
        if set(params) != {"choice"} or (
                choice != "latest"
                and choice not in DROPBEAR_VERSIONS):
            die("dropbear-version needs latest or a pinned release")
        return {"choice": choice}
    if tool_id == "change-domain":
        if set(params) != {"domain"} or not DOMAIN_RE.match(
                str(params.get("domain") or "")):
            die(t('change domain needs one valid new domain'))
        return {"domain": str(params["domain"])}
    if tool_id == "update-script":
        digest = str(params.get("sha256") or "")
        if set(params) != {"sha256"} or not re.fullmatch(
                r"[0-9a-f]{64}", digest):
            die(t('update needs the SHA-256 of a downloaded installer'))
        return {"sha256": digest}
    if params:
        die(t('{p0} takes no parameters', p0=tool_id))
    return {}


def _prune_system_jobs(keep=20):
    for record in system_jobs(limit=1000)[keep:]:
        if record.get("state") == "running":
            continue
        for path in _system_job_paths(record["id"]):
            with contextlib.suppress(OSError):
                os.unlink(path)


def start_system_job(tool_id, params=None, surface="panel"):
    """Record one job and start it as a transient systemd unit.

    A short delay in the worker lets the panel deliver its answer
    before a restart or uninstall takes the panel away. No secret may
    be a parameter: the validator above accepts a domain, an installer
    hash, or nothing.
    """
    if tool_id == "dropbear-version":
        tid, label = tool_id, _db_t("Dropbear version")
    else:
        _number, tid, label, _hint, _kind = system_tool(tool_id)
    params = _validate_system_job(tid, params)
    if tid == "change-domain":
        check_new_domain(load_state(), params["domain"])
    if tid == "update-script":
        _downloaded_update(params["sha256"])   # exists, hash still matches
    with system_mutation_lock():
        record = {"id": secrets.token_hex(8), "tool": tid, "label": label,
                  "params": params,
                  "surface": surface if surface in ("terminal", "telegram",
                                                    "web") else "panel",
                  "state": "running", "created": time.time(),
                  "finished": None, "error": "", "boot_id": _boot_id(),
                  "delay": 5 if tid == "uninstall" else 2}
        _write_system_job(record)
        # --no-block is load-bearing: without it systemd-run waits for
        # the oneshot to finish, so the panel request blocks for the
        # whole job (and dies with the panel on a restart, or times
        # out below on an update) instead of answering at once.
        cmd = ["systemd-run", "--no-block",
               f"--unit=vps-autoscript-system-job-{record['id']}",
               "--collect", "--service-type=oneshot"]
        # Path and repo overrides only, never a secret, so a layout
        # still finds its own records and state.
        for name in ("VPS_AUTOSCRIPT_ETC_DIR", "VPS_AUTOSCRIPT_STATE",
                     "VPS_AUTOSCRIPT_SYSTEM_JOBS",
                     "VPS_AUTOSCRIPT_UNINSTALL_LOG",
                     "VPS_AUTOSCRIPT_VERSION_FILE",
                     "VPS_AUTOSCRIPT_RAW_BASE"):
            if os.environ.get(name):
                cmd.append(f"--setenv={name}={os.environ[name]}")
        cmd += [sys.executable, os.path.abspath(__file__),
                "system-job", "run", record["id"]]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True,
                                    timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            record.update(state="failed", finished=time.time(),
                          error=t('could not start the detached job: {p0}', p0=exc))
            _write_system_job(record)
            die(record["error"])
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()[-500:]
            record.update(state="failed", finished=time.time(),
                          error=(t('could not start the detached job: {p0}',
                                   p0=detail) if detail else
                                 t('could not start the detached job')))
            _write_system_job(record)
            die(record["error"])
        _prune_system_jobs()
        return record


def _run_system_job_tool(record):
    tool_id = record["tool"]
    params = _validate_system_job(tool_id, record.get("params"))
    if tool_id == "restart-services":
        restart_services()
        print("\n" + t('After restart:'))
        service_status()
    elif tool_id == "clear-cache":
        clear_cache()
    elif tool_id == "clear-logs":
        clear_logs()
    elif tool_id == "dropbear-version":
        dropbear_switch(params["choice"])
    elif tool_id == "change-domain":
        change_domain(load_state(), params["domain"])
    elif tool_id in ("fix-tls-certificate", "renew-tls-certificate"):
        before = _cert_days()
        print(t('certificate days left before: {p0}',
                p0=t('unknown') if before is None else before))
        (fix_cert if tool_id == "fix-tls-certificate"
         else cert_renew)(load_state())
        after = _cert_days()
        print(t('certificate days left after: {p0}',
                p0=t('unknown') if after is None else after))
    elif tool_id == "update-script":
        run_update(load_state(), params["sha256"])
    elif tool_id == "uninstall":
        uninstall(load_state(), yes=True)


def run_system_job(job_id):
    """The transient unit's entry point. State is reloaded here, never
    trusted from button-tap time, and the log is this process's real
    stdout/stderr so child tools are captured too."""
    record = _read_system_job(job_id)
    if record is None or record.get("state") != "running":
        die(t('that system job is not waiting to run'))
    _path, log_path = _system_job_paths(job_id)
    if record["tool"] == "uninstall":
        # Outside every tree the uninstall removes; there will be no
        # panel left to report to, so this file is the report.
        log_path = UNINSTALL_LOG_PATH
    os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
    time.sleep(max(0, min(10, float(record.get("delay") or 0))))
    saved = (os.dup(1), os.dup(2), sys.stdout, sys.stderr)
    error = ""
    try:
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.dup2(fd, 1)
            os.dup2(fd, 2)
        finally:
            os.close(fd)
        sys.stdout = open(1, "w", buffering=1, closefd=False)
        sys.stderr = open(2, "w", buffering=1, closefd=False)
        # The record's label is the English registry key; the log's own
        # lines are in the saved language (main() set it before the
        # worker ran), child-tool output stays as the tool printed it.
        print(t('{p0} — started {p1}', p0=t(record['label']),
                p1=time.strftime('%Y-%m-%d %H:%M:%S')))
        timeout = _SYSTEM_JOB_TIMEOUTS.get(record["tool"], 900)
        if threading.current_thread() is threading.main_thread():
            def _timed_out(_signum, _frame):
                raise ManageError(
                    t('{p0} timed out after {p1} seconds',
                      p0=t(record['label']), p1=timeout))
            signal.signal(signal.SIGALRM, _timed_out)
            signal.setitimer(signal.ITIMER_REAL, timeout)
        try:
            _run_system_job_tool(record)
        finally:
            if threading.current_thread() is threading.main_thread():
                signal.setitimer(signal.ITIMER_REAL, 0)
        print(t('{p0} — done', p0=t(record['label'])))
    except BaseException as exc:      # the record must say what happened
        if isinstance(exc, subprocess.CalledProcessError):
            error = t('command failed ({p0}): {p1}', p0=exc.returncode,
                      p1=' '.join(map(str, exc.cmd)))
        else:
            error = str(exc) or exc.__class__.__name__
        with contextlib.suppress(Exception):
            print(t('{p0} — failed: {p1}', p0=t(record['label']),
                    p1=error))
    finally:
        with contextlib.suppress(Exception):
            sys.stdout.flush()
            sys.stderr.flush()
        os.dup2(saved[0], 1)
        os.dup2(saved[1], 2)
        os.close(saved[0])
        os.close(saved[1])
        sys.stdout, sys.stderr = saved[2], saved[3]
    record.update(state="failed" if error else "done",
                  finished=time.time(), error=error)
    # A successful uninstall deleted its own job directory on purpose;
    # never recreate a piece of the project to say it is gone.
    if record["tool"] != "uninstall" or os.path.isdir(SYSTEM_JOBS_DIR):
        _write_system_job(record)
        _prune_system_jobs()
    return 1 if error else 0


def start_secret_tool(tool_id, fn):
    """Run a secret-bearing tool in this process, in a thread.

    Cloudflare and legacy SlowDNS restart no panel, so their token or
    password stays in memory only: no job file, no log, no argv, no
    stored result beyond the backend's own secret-free sentence. The
    mutating lock is taken before the thread starts, so a refusal is
    immediate, and held until the thread finishes.
    """
    _number, tid, label, _hint, _kind = system_tool(tool_id)
    lock = system_mutation_lock()
    lock.__enter__()
    job_id = secrets.token_hex(8)
    record = {"id": job_id, "tool": tid, "label": label, "state": "running",
              "created": time.time(), "finished": None, "error": "",
              "result": ""}
    with _SECRET_TOOLS_LOCK:
        finished = [k for k, v in _SECRET_TOOLS.items()
                    if v["state"] != "running"]
        for key in finished[:-20]:
            _SECRET_TOOLS.pop(key, None)
        _SECRET_TOOLS[job_id] = record

    def worker():
        try:
            result = fn()
            record["result"] = (result.get("message", "")
                                if isinstance(result, dict)
                                else str(result or ""))
            record["state"] = "done"
        except BaseException as exc:
            record["error"] = str(exc) or exc.__class__.__name__
            record["state"] = "failed"
        finally:
            record["finished"] = time.time()
            lock.__exit__(None, None, None)

    threading.Thread(target=worker, name=f"system-{tid}",
                     daemon=True).start()
    return dict(record)


def secret_tool_status(job_id):
    with _SECRET_TOOLS_LOCK:
        record = _SECRET_TOOLS.get(str(job_id or ""))
        record = dict(record) if record else None
    if record is None:
        die(t('that operation is no longer in memory; a panel restart forgets secret-bearing work on purpose'))
    record["elapsed"] = max(
        0, int((record.get("finished") or time.time()) - record["created"]))
    record["log_tail"] = record.get("result") or ""
    return record


# --------------------------------------------------------------------------
# Interactive menu
# --------------------------------------------------------------------------

def _ask(label, default=None):
    hint = f" {_dim(f'[{default}]')}" if default is not None else ""
    answer = input(f"  {_accent('›')} {label}{hint}: ").strip()
    return answer or ("" if default is None else str(default))


def _ask_int(label, default=None):
    while True:
        answer = _ask(label, default)
        try:
            return int(answer)
        except ValueError:
            print(_warn(t('  {p0} is not a whole number — try again', p0=f"{answer!r}")))


def _ask_float(label, default=0):
    while True:
        answer = _ask(label, default)
        try:
            return float(answer)
        except ValueError:
            print(_warn(t('  {p0} is not a number — try again', p0=f"{answer!r}")))


def _ask_float_or_none(label):
    while True:
        answer = _ask(label + t(' (blank = leave alone, 0 = unlimited)'))
        if answer == "":
            return None
        try:
            return float(answer)
        except ValueError:
            print(_warn(t('  {p0} is not a number — try again', p0=f"{answer!r}")))


def _ask_kind(label="kind (ssh/vmess/vless/trojan/shadowsocks/hysteria)"):
    return normalize_kind(_ask(label))



def _ask_username(state, kind):
    while True:
        name = _ask(t('username'))
        try:
            check_name(name)
            if kind == "ssh" and name == "root":
                die(t('refusing to manage the root account'))
            if find_account(state, kind, name, required=False):
                die(t('{p0} account {p1} already exists', p0=kind, p1=f"{name!r}"))
            if kind == "ssh" and not TEST_MODE:
                try:
                    pwd.getpwnam(name)
                except KeyError:
                    pass
                else:
                    die(t('system user {p0} already exists', p0=f"{name!r}"))
            return name
        except ManageError as exc:
            print(_warn(t('  {p0} — try again', p0=exc)))


def _ask_password(system_account=False, optional=False):
    """The seller chooses it. Visible on purpose: it is printed on the
    customer card seconds later, and a hidden prompt only buys typos."""
    label = (t('password (blank = generate a random one)') if optional
             else t('password (your choice)'))
    while True:
        answer = _ask(label)
        if not answer and optional:
            return None
        try:
            return check_password(answer, system_account=system_account)
        except ManageError as exc:
            print(_warn(t('  {p0} — try again', p0=exc)))


def _create_ssh_account(state, presentation="ssh"):
    name = _ask_username(state, "ssh")
    password = _ask_password(system_account=True)
    days = _ask_int(t('days'), 30)
    add_ssh(state, name, days, password=password,
            quota_gb=_ask_float(t('quota GB (e.g. 50 = 50 GB, 0 = unlimited)'), 0),
            ip_limit=_ask_int(t('session limit (0 = unlimited)'), 0),
            presentation=presentation)


def _pause():
    try:
        input(_dim(t('\n  press Enter to return ')))
    except EOFError:
        raise
    except KeyboardInterrupt:
        print()


def _run_action(fn):
    """Run one menu action; errors become a tidy line, never a crash."""
    print()
    try:
        fn()
    except (ManageError, ValueError, OSError,
            subprocess.CalledProcessError) as exc:
        print(f"  {_bad('✗')} {exc}")
    except KeyboardInterrupt:
        print(_warn(t('\n  cancelled')))
    _pause()


def _choose(entries):
    """A validated menu choice, or None for 0. EOF leaves the menu."""
    while True:
        try:
            choice = input(f"\n  {_accent('›')} {t('Select')} "
                           f"{_dim(f'[0-{len(entries)}]')}: ").strip()
        except KeyboardInterrupt:
            print()
            return None
        if choice == "0":
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(entries):
            return int(choice) - 1
        print(_warn(t('  {p0} is not on this menu — pick 0 to {p1}', p0=f"{choice!r}", p1=len(entries))))


def _submenu(state, title, entries, note=""):
    """entries: [(label, hint, fn)]. Loops until 0 or EOF."""
    while True:
        _clear()
        width = _term_width()
        print("\n".join(_mini_header(state, title, width, note)))
        print("\n".join(_menu_box(
            t('MENU'), [(label, hint) for label, hint, _fn in entries], width)))
        index = _choose(entries)
        if index is None:
            return
        _run_action(entries[index][2])


_PROTO_TITLES = {"ssh": "SSH", "vmess": "VMESS", "vless": "VLESS",
                 "trojan": "TROJAN", "shadowsocks": "SHADOWSOCKS",
                 "hysteria": "HYSTERIA2"}


def _protocol_menu(state, kind):
    title = _PROTO_TITLES[kind]
    is_ssh = kind == "ssh"
    # Hysteria counts devices, and the UDP 53 multiplexer hides the real
    # client IP from it, so calling this an IP limit would be a lie.
    limit_label = (t('session limit') if is_ssh
                   else t('device limit') if kind == "hysteria" else t('IP limit'))

    def create():
        if is_ssh:
            _create_ssh_account(state)
            return
        name = _ask_username(state, kind)
        if kind == "hysteria":
            # Chosen, never silently random: a trial is the automatic one.
            password = _ask_password()
            days = _ask_int(t('days'), 30)
            add_hysteria(state, name, days,
                         quota_gb=_ask_float(t('quota GB (e.g. 50 = 50 GB, 0 = unlimited)'), 0),
                         ip_limit=_ask_int(t('device limit (0 = unlimited)'), 0),
                         password=password)
            return
        # Trojan/Shadowsocks have a human password, so the seller gets to
        # choose it; VMess/VLESS identities are UUIDs and stay generated.
        password = (_ask_password(optional=True)
                    if kind in ("trojan", "shadowsocks") else None)
        days = _ask_int(t('days'), 30)
        add_xray(state, kind, name, days,
                 quota_gb=_ask_float(t('quota GB (e.g. 50 = 50 GB, 0 = unlimited)'), 0),
                 ip_limit=_ask_int(t('IP limit (0 = unlimited)'), 0),
                 password=password)

    def make_trial():
        days = _ask_int(t('days'), 1)
        trial(state, kind, days,
              quota_gb=_ask_float(t('quota GB (e.g. 50 = 50 GB, 0 = unlimited)'), 0),
              ip_limit=_ask_int(t('{p0} (0 = unlimited)', p0=limit_label), 0))

    def limits():
        name = _ask(t('username'))
        quota = _ask_float_or_none(t('quota GB (e.g. 50 = 50 GB)'))
        limit = _ask_float_or_none(limit_label)
        set_limits(state, kind, name, quota_gb=quota,
                   ip_limit=None if limit is None else int(limit))

    entries = [
        (t('Create account'), "", create),
        (t('Trial account'), t('auto name + password')
         if kind in ("ssh", "hysteria") else t('auto name + secret'),
         make_trial),
        (t('Renew account'), "", lambda: renew(
            state, kind, _ask(t('username')), _ask_int(t('extra days'), 30),
            reset_usage=_ask("reset usage? (y/N)").lower() == "y")),
        (t('Delete account'), "", lambda: delete(state, kind,
                                              _ask(t('username')))),
        (t('Check login'), t('online now'), lambda: online(state, kind)),
        (t('Member list'), "", lambda: member_list(state, kind)),
        (t('Show account'), "links" if not is_ssh else "details",
         lambda: show_account(state, kind, _ask(t('username')))),
        (t('Set quota / limit'), "",
         limits),
        (t('Check quota / limits'), "",
         lambda: check_limit_report(state, kind)),
        (t('Lock account'), "", lambda: lock(state, kind, _ask(t('username')))),
        (t('Unlock account'), "", lambda: unlock(
            state, kind, _ask(t('username')),
            reset_usage=_ask("reset usage too? (y/N)").lower() == "y")),
        (t('Kick user'), t('drop devices') if kind == "hysteria" else t('drop sessions'),
         lambda: kick(state, kind, _ask(t('username (blank = all)')) or None)),
        (t('Expired accounts'), "", lambda: expired_report(state)),
    ]
    if is_ssh:
        entries.append((_db_t("Dropbear version"),
                        dropbear_choice(),
                        lambda: _dropbear_version_menu(state)))
    count = _account_counts(state)[kind]
    _submenu(state, t('{p0} MENU', p0=title), entries,
             note=t('{p0} account(s)', p0=count)
                  + (t(' · UDP 53/443 · hopping') if kind == "hysteria"
                     else ""))


def _openvpn_menu(state):
    def client_files():
        ensure_openvpn_client_files(state)
        url = download_url(state)
        if not url:
            print(t('  no download token on this server yet'))
            return
        print(t('  OpenVPN client files:'))
        print(url)
        print(url + "client-udp.ovpn")
        print(url + "client-tcp.ovpn")

    entries = [
        (t('Create SSH/OpenVPN account'), t('your username + password'),
         lambda: _create_ssh_account(state)),
        (t('Trial account'), t('auto name + password'), lambda: trial(
            state, "ssh", _ask_int(t('days'), 1),
            quota_gb=_ask_float(t('quota GB (e.g. 50 = 50 GB, 0 = unlimited)'), 0),
            ip_limit=_ask_int(t('session limit (0 = unlimited)'), 0))),
        (t('Renew account'), "", lambda: renew(
            state, "ssh", _ask(t('username')), _ask_int(t('extra days'), 30))),
        (t('Delete account'), "", lambda: delete(state, "ssh",
                                              _ask(t('username')))),
        (t('Check login'), t('SSH + OpenVPN'), lambda: online(state, "ssh")),
        (t('Member list'), "", lambda: member_list(state, "ssh")),
        (t('Client files'), t('.ovpn downloads'), client_files),
        (t('UDP status'), "7100/7200/7300", udp_status),
        (t('Ports'), "", ports_report),
        (t('SlowDNS status'), "", lambda: slowdns(state, "status")),
        (t('SlowDNS setup'), t('iodine, no mux'),
         lambda: slowdns(state, "setup")),
        (t('Restart services'), "", restart_services),
    ]
    _submenu(state, t('OPENVPN & UDP MENU'), entries,
             note=t('TCP/UDP 1194 · 443/80 · udpgw · SOCKS5'))


def _dnstt_mtu_selector(state):
    """1231 / 1232 / 1024 / 512, the same order and words as every panel."""
    current = dnstt_mtu(state)
    print(_head(t('DNSTT MTU')))
    print(t('DNSTT MTU: {p0}', p0=current))
    print(_dim(t(DNSTT_MTU_NOTE)))
    entries = [(t(label), t('● current') if mtu == current else "")
               for mtu, label in DNSTT_MTU_OPTIONS]
    print("\n".join(_menu_box("MTU", entries)))
    index = _choose(entries)
    if index is not None:
        dnstt(state, "mtu", mtu=DNSTT_MTUS[index])


def _dnstt_menu(state):
    """DNSTT's own menu. Accounts stay SSH accounts in state; this is
    the DNS-tunnel view of them, never a second account list."""

    def records():
        info = state.get("dnstt", {})
        if not info.get("domain"):
            print(t('  DNSTT is not set up yet. The records will be:'))
            _print_dnstt_records(f"t.{state['domain']}",
                                 f"tns.{state['domain']}",
                                 _mux_ipv4(), _dnstt_pubkey())
            return
        ip = _mux_ipv4()
        _print_dnstt_records(info["domain"], info.get("tns", ""),
                             None if ip == "0.0.0.0" else ip,
                             _dnstt_pubkey())

    def check_login():
        online(state, "dnstt")
        print(_dim(t(DNSTT_SHARED_NOTE) + "."))

    def limits():
        name = _ask(t('username'))
        quota = _ask_float_or_none(t('quota GB (e.g. 50 = 50 GB)'))
        limit = _ask_float_or_none(t('session limit'))
        set_limits(state, "ssh", name, quota_gb=quota,
                   ip_limit=None if limit is None else int(limit))

    def setup():
        info = state.get("dnstt", {})
        dnstt(state, "setup",
              ns=_ask(t('delegated domain'),
                      info.get("domain") or f"t.{state['domain']}"),
              tns=_ask(t('nameserver name'),
                       info.get("tns") or f"tns.{state['domain']}"))

    entries = [
        (t('Create account'), t('DNSTT card'),
         lambda: _create_ssh_account(state, presentation="dnstt")),
        (t('Trial account'), t('auto name + password'), lambda: trial(
            state, "ssh", _ask_int(t('days'), 1),
            quota_gb=_ask_float(t('quota GB (e.g. 50 = 50 GB, 0 = unlimited)'), 0),
            ip_limit=_ask_int(t('session limit (0 = unlimited)'), 0),
            presentation="dnstt")),
        (t('Renew account'), "", lambda: renew(
            state, "ssh", _ask(t('username')), _ask_int(t('extra days'), 30))),
        (t('Delete account'), "", lambda: delete(state, "ssh",
                                              _ask(t('username')))),
        (t('Check login'), t('OpenSSH sessions'), check_login),
        (t('Member list'), t('SSH accounts'),
         lambda: member_list(state, "ssh")),
        (t('Show account'), t('DNSTT card'), lambda: show_dnstt(
            state, find_account(state, "ssh", _ask(t('username'))))),
        (t('Set quota / limit'), "", limits),
        (t('Check limits'), "", lambda: check_limit_report(state, "ssh")),
        (t('Lock account'), "", lambda: lock(state, "ssh",
                                          _ask(t('username')))),
        (t('Unlock account'), "", lambda: unlock(
            state, "ssh", _ask(t('username')))),
        (t('Kick user'), t('drop sessions'), lambda: kick(
            state, "ssh", _ask(t('username (blank = all)')) or None)),
        (t('Expired accounts'), "", lambda: expired_report(state)),
        (t('Status'), t('domain · key · upstream'),
         lambda: dnstt(state, "status")),
        (t('DNS records'), t('A + NS to create'), records),
        (t('Setup / reconfigure'), t('keeps key'), setup),
        (t('DNSTT MTU'), t('1231 default'),
         lambda: _dnstt_mtu_selector(state)),
        (t('Restart DNSTT'), t('mux too'), lambda: dnstt(state, "restart")),
        (t('Disable DNSTT'), t('keeps Hysteria 53'),
         lambda: dnstt(state, "disable")),
    ]
    info = state.get("dnstt", {})
    note = (t('UDP 53 · ') + info["domain"] if info.get("enabled")
            and info.get("domain") else t('UDP 53 · not enabled'))
    _submenu(state, t('DNSTT MENU'), entries,
             note=t('{p0} SSH account(s) · {p1}', p0=len(state['ssh']), p1=note))


def _accounts_menu(state):
    entries = [
        (t('Member list'), t('every protocol'), lambda: member_list(state)),
        (t('All accounts + links'), "", lambda: list_accounts(state)),
        (t('Show one account'), "", lambda: show_account(
            state, _ask_kind(), _ask(t('username')))),
        (t('Who is online'), "", lambda: online(state)),
        (t('Check quota / limits'), "", lambda: check_limit_report(state)),
        (t('Expired / expiring'), "", lambda: expired_report(state)),
        (t('Remove expired'), "", lambda: prune(state)),
        (t('Enforce limits now'), "quota/IP/devices", lambda: enforce_locked(sync=state)),
        (t('Kick online users'), "", lambda: kick(
            state, _ask(t('kind or all'), "all"),
            _ask(t('username (blank = all)')) or None)),
        (t('Autokill multi-login'), "", lambda: autokill_settings(
            _ask(t('enable/disable/status'), "status").lower())),
    ]
    _submenu(state, t('ALL ACCOUNTS'), entries)


# --- System & Tools, styled for the terminal ------------------------------
# The same structured data the panels use; the CLI reports stay plain and
# scriptable. Boxes wrap by terminal columns, so CJK, combining marks
# and RTL text keep the frame on a phone as well as a desktop.

def _dot(level):
    return {"green": "🟢", "amber": "🟡", "red": "🔴"}.get(level, "⚪")


def _result_box(title, rows, width=None):
    width = width or _term_width()
    wrapped = []
    for row in rows:
        if row is None or _vlen(row) <= width - 4:
            wrapped.append(row)
        else:
            # Long coloured rows lose the colour, never the words.
            wrapped += _wrap(_ANSI_RE.sub("", str(row)), width - 4)
    print("\n".join(_box(title, wrapped, width)))


def _label_row(label, value):
    return f"{_head(label)}: {value}"


def _terminal_service_status(state):
    data = service_status_data(state)
    healthy = [s for s in data["services"] if s["state"] == "green"]
    attention = [s for s in data["services"]
                 if s["state"] in ("amber", "red")]
    unknown = [s for s in data["services"] if s["state"] is None]
    print("  " + t('{p0} healthy · {p1} need attention',
                   p0=len(healthy), p1=len(attention)))
    print("  " + _dim(t('Functional checks: units active and key ports listening.')))
    if attention:
        _result_box(t('Needs attention'),
                    [f"{_dot(s['state'])} {s['label']}" for s in attention])
    elif healthy:
        print("  🟢 " + t('All services healthy.'))
    if healthy:
        _result_box(t('Healthy'),
                    [" · ".join(f"🟢 {s['label']}" for s in healthy)])
    if unknown:
        _result_box(t('unknown'),
                    [" · ".join(f"⚪ {s['label']}" for s in unknown)])
    if data["optional"]:
        _result_box(t('Optional'),
                    [" · ".join(f"{_dot(s['state'])} {s['label']}"
                                for s in data["optional"])])


def _terminal_ports():
    rows = ports_status()
    up = [r for r in rows if r["level"] == "green"]
    attention = [r for r in rows if r["level"] in ("amber", "red")]
    print("  " + t('{p0} up · {p1} need attention',
                   p0=len(up), p1=len(attention)))
    groups = ((t('Public ports'),
               [r for r in rows if not r["loopback"]
                and r["proto"] != "udp"]),
              ("UDP", [r for r in rows if not r["loopback"]
                       and r["proto"] == "udp"]),
              (t('Loopback'), [r for r in rows if r["loopback"]]))
    for title, group in groups:
        if group:
            _result_box(title, [
                f"{_dot(r['level'])} {r['proto']} {r['ports']}  "
                f"{t(r['what'])}"
                + ("" if r["level"] == "green" else f"  [{r['mark']}]")
                for r in group])


def _ports_menu(state):
    """Option 3: the saved policy above the five PORTS_OPTIONS, the
    same names and order as Telegram and the web panel. Status is
    reread every visit, so a change is never shown stale; 0 is Back
    to the exact group, as every terminal submenu does it."""
    def close_all():
        print("  🟡 " + t(PORTS_CLOSE_ALL_WARNING))
        if _ask(t('Type YES to go ahead')) == "YES":
            change_ports("close-all")
        else:
            print(t('  cancelled'))

    actions = {
        "view": _terminal_ports,
        "open-all": lambda: change_ports("open-all"),
        "close-all": close_all,
        "open": lambda: change_ports(
            "open", _ask(t('Port number (1-65535)'))),
        "close": lambda: change_ports(
            "close", _ask(t('Port number (1-65535)'))),
    }
    while True:
        _clear()
        width = _term_width()
        print("\n".join(_mini_header(state, t('Ports'), width,
                                     note=t('System & Tools'))))
        _result_box(t('Status'), ports_setting_lines(), width)
        print("\n".join(_menu_box(
            t('MENU'), [(t(label), "") for _id, label in PORTS_OPTIONS],
            width)))
        index = _choose(PORTS_OPTIONS)
        if index is None:
            return
        _run_action(actions[PORTS_OPTIONS[index][0]])


def _terminal_system_info(state):
    data = system_info_data(state)
    rows = [_label_row(t('Domain'), data["domain"]),
            _label_row(t('Installed version'),
                       f"{DISPLAY_NAME} "
                       f"{data['version'] or t('unknown')}"),
            _label_row("OS", data["os"]),
            _label_row(t('Kernel'),
                       f"{data['kernel']}  {data['machine']}")]
    if data["ram_total"] is not None:
        rows.append(_label_row("RAM", t(
            '{p0} total · {p1} available · swap {p2}',
            p0=format_bytes(data["ram_total"]),
            p1=format_bytes(data["ram_available"]),
            p2=format_bytes(data["swap"]))))
    rows += [_label_row(t('Disk'), t(
                 '{p0} used of {p1} · {p2} free',
                 p0=format_bytes(data["disk_used"]),
                 p1=format_bytes(data["disk_total"]),
                 p2=format_bytes(data["disk_free"]))),
             _label_row(t('Uptime'), data["uptime"]),
             _label_row(t('Load'),
                        ", ".join(f"{n:.2f}" for n in data["load"])),
             _label_row(t('Certificate'),
                        t('unknown') if data["cert_days"] is None
                        else t('{p0} day(s) left', p0=data["cert_days"]))]
    _result_box(t('Server'), rows)
    a = data["accounts"]
    _result_box(t('Accounts'), [t(
        '{p0} SSH · {p1} Xray · {p2} hysteria · {p3} disabled',
        p0=a["ssh"], p1=a["xray"], p2=a["hysteria"], p3=a["disabled"])])
    rows = [_label_row("TCP", ", ".join(map(str, data["tcp_listening"]))
                       or t('none')),
            _label_row("UDP", ", ".join(map(str, data["udp_listening"]))
                       or t('none'))]
    if data["tcp_missing"]:
        rows.append("🟡 " + t('TCP expected but NOT listening: ')
                    + ", ".join(map(str, data["tcp_missing"])))
    rows += [_label_row("Hysteria2", data["hysteria_unit"]),
             _label_row("UDP 53", data["udp53_unit"]),
             _label_row("DNSTT", data["dnstt_unit"]
                        + (f" · {data['dnstt_domain']}"
                           if data["dnstt_domain"] else "")),
             _label_row(t('Web panel'), data["web_url"])]
    _result_box(t('Ports'), rows)


def _terminal_bandwidth():
    data = bandwidth_data()
    if data["totals"]:
        today_rx, today_tx, month_rx, month_tx = data["totals"]
        _result_box(t('Bandwidth'), [
            _label_row(t('Today'), f"↓ {format_bytes(today_rx)}  "
                                   f"↑ {format_bytes(today_tx)}"),
            _label_row(t('Month'), f"↓ {format_bytes(month_rx)}  "
                                   f"↑ {format_bytes(month_tx)}")])
    else:
        print("  🟡 " + (t('vnstat has no data yet; it needs a little time on a fresh server')
                         if data["vnstat"] else
                         t('vnstat not available; interface counters since boot:')))
    if data["interfaces"]:
        _result_box(t('Interface'), [
            _label_row(r["name"], f"↓ {format_bytes(r['received'])}  "
                                  f"↑ {format_bytes(r['sent'])}")
            for r in data["interfaces"]])


def _terminal_speed_limit(state):
    limit = state.get("speed_limit_mbps")
    rows = [t('stored limit: {p0}', p0=limit or 'none')
            + (" Mbit/s" if limit else "")]
    if default_interface():
        rows.append(_label_row(t('Interface'), default_interface()))
    _result_box(t('Speed limit'), rows)


def _terminal_autokill():
    status = autokill_status()
    if status is None:
        print("  🟡 " + t('no {p0} timer unit found ({p1}); the installer provides it, this command only switches it',
                          p0="autokill/enforce",
                          p1="vps-autoscript-enforce.timer"))
        return
    _result_box(t('Timer'), [
        f"{'🟢' if status['active'] else '⚪'} {status['unit']}",
        _label_row(t('Status'),
                   f"{t('enabled') if status['enabled'] else t('DISABLED')}"
                   f" · {t('active') if status['active'] else t('inactive')}")])


def _terminal_slowdns(state):
    status = slowdns_status(state)
    rows = [_label_row(t('Setup script'),
                       (t('present') if status["script_present"]
                        else t('absent')) + f" · {status['script_path']}"),
            _label_row("UDP 53", t('listening')
                       if status["udp53_listening"]
                       else t('not listening'))]
    rows += [f"{'🟢' if value == 'active' else '⚪'} {unit} · {value}"
             for unit, value in status["units"].items()]
    _result_box("SlowDNS", rows)
    print("  " + t(status["note"]))
    if status["refusal"]:
        print("  🟡 " + status["refusal"])
    return status


def _terminal_job(record):
    rows = [_label_row(t('State:'), t(record["state"])),
            _label_row(t('Elapsed'), f"{record.get('elapsed', 0)}s")]
    if record.get("error"):
        rows.append("🟡 " + record["error"])
    _result_box(t(record["label"]), rows)
    if record.get("log_tail"):
        _result_box(t('Log tail'),
                    record["log_tail"][-2600:].splitlines() or [""])


def _system_nav_lines(width):
    """[P] Previous [N] Next / [0] Back [M] Main menu, two aligned
    columns at any width."""
    column = (width - 6) // 2
    def row(left, right):
        return (_pad(_clip(left, column), column) + _dim("│ ")
                + _clip(right, column))
    return [None,
            row(f"[P] {t('Previous')}", f"[N] {t('Next')}"),
            row(f"[0] {_db_t('Back')}", f"[M] {t('Main menu')}")]


def _system_index_lines(state, width=None, job=None):
    width = width or _term_width()
    rows = []
    for number, (_gid, label, first, last) in enumerate(
            SYSTEM_TOOL_GROUPS, 1):
        rows.append(f"{_num(str(number).rjust(2))}  {_head(t(label))}  "
                    + _dim(t('Options {p0}–{p1}', p0=first, p1=last)))
    if job:
        rows += [None, f"[J] {t('Job status / result')} · "
                       f"{t(job['label'])} · {t(job['state'])}"]
    rows += [None, f"[M] {t('Main menu')}"]
    return (_mini_header(state, t('SYSTEM & TOOLS'), width)
            + _box(t('MENU'), [
                row if row is None or _vlen(row) <= width - 4
                else _clip(_ANSI_RE.sub("", str(row)), width - 4)
                for row in rows], width))


def _system_group_lines(state, group, width=None):
    width = width or _term_width()
    number, _gid, label, _first, _last = system_group(group)
    rows = []
    for n, _tid, name, hint, _kind in system_group_tools(number):
        text = f"{_num(str(n).rjust(2))}  {_head(t(name))}"
        if hint and _vlen(text) + 2 + _vlen(t(hint)) <= width - 4:
            text += _dim(f"  {t(hint)}")
        rows.append(text if _vlen(text) <= width - 4
                    else _clip(_ANSI_RE.sub("", text), width - 4))
    return (_mini_header(state, f"{t(label)} · {number}/4", width,
                         note=t('System & Tools'))
            + _box(t('MENU'), rows + _system_nav_lines(width), width))


def _system_prompt():
    """One key, lower-cased; None on EOF, Back on Ctrl-C."""
    try:
        return input(f"\n  {_accent('›')} {t('Select')}: ").strip().lower()
    except EOFError:
        return None
    except KeyboardInterrupt:
        print()
        return "b"


def _update_menu(state):
    """Option 18: the installed version, a check, and the previous
    releases. Nothing is fetched until one of the two is chosen, and
    nothing runs until RUN (or ROLLBACK) is typed for the exact,
    hash-checked file that was downloaded."""

    def install(status, action, version):
        if action == "rollback":
            print(rollback_warning())
        info = download_release(
            version, action, state,
            manifest={"edition": EDITION, "versions": status["versions"]})
        _print_download(info)
        word = "ROLLBACK" if action == "rollback" else "RUN"
        prompt = (t('Type ROLLBACK to install that exact file')
                  if action == "rollback"
                  else t('Type RUN to install that exact file'))
        if _ask(prompt) == word:
            run_update(state, info["sha256"])
        else:
            print(t('  cancelled'))

    def choose(status, offers):
        if not offers:
            return
        for number, offer in enumerate(offers, 1):
            print(f"  {number}  {offer['label']} · {offer['released']}")
        index = _choose(offers)
        if index is not None:
            install(status, offers[index]["action"],
                    offers[index]["version"])

    def check():
        status = update_status(state)
        _print_update_status(status)
        choose(status, update_actions(status))

    def previous():
        status = update_status(state)
        _print_update_status(status)
        if not status["previous"]:
            print(t('No previous versions are available.'))
            return
        print(rollback_warning())
        choose(status, [{"action": "rollback",
                         "version": entry["version"],
                         "released": entry["released"],
                         "label": release_action_label(
                             "rollback", entry["version"])}
                        for entry in reversed(status["previous"])])

    marker = installed_version()
    _submenu(state, t('Update script'),
             [(t('Check for updates'), "", check),
              (t('Previous versions'), "", previous)],
             note=f"{t('Installed version')}: "
                  f"{marker['version'] if marker else t('unknown')}")


def _system_menu(state):
    """Four short groups, then the original numbers. Previous and Next
    wrap between groups, Back is the index from a group and the exact
    group after an option, Main menu leaves. EOF leaves cleanly."""
    def speed_prompt():
        _terminal_speed_limit(state)
        action = _ask(t('set/clear/status'), "status").lower()
        if action != "status":
            limit_speed(state, action,
                        _ask_float("Mbit/s", 0) if action == "set" else None)

    def autokill_prompt():
        print("  " + t(AUTOKILL_NOTE))
        _terminal_autokill()
        action = _ask(t('enable/disable/status'), "status").lower()
        if action != "status":
            autokill_settings(action)

    def slowdns_prompt():
        _terminal_slowdns(state)
        if _ask(t('setup/status'), "status").lower() == "setup":
            slowdns(state, "setup")

    def uninstall_prompt():
        print("  🟡 " + t(SYSTEM_TOOL_DETAILS["uninstall"]))
        if _ask(t('type DELETE to go ahead')) == "DELETE":
            uninstall(state, yes=True)
            raise SystemExit(0)
        print(t('  cancelled'))

    def quic_prompt():
        on = quic_block(state, "status")
        print(t('  [1] 🟢 ON{p0}', p0='  (current)' if on else ''))
        print(t('  [2] 🔴 OFF{p0}', p0='' if on else '  (current)'))
        print(t('  [0] Back'))
        choice = _ask(t('choose 1/2/0'), "0").lower()
        action = {"1": "enable", "on": "enable", "enable": "enable",
                  "2": "disable", "off": "disable",
                  "disable": "disable"}.get(choice)
        if action:
            quic_block(state, action)
        elif choice not in ("0", "status", "back"):
            print(t('  cancelled — choose 1 for ON or 2 for OFF'))

    functions = {
        "service-status": lambda: _terminal_service_status(state),
        "restart-services": restart_services,
        "ports": lambda: _ports_menu(state),
        "system-information": lambda: _terminal_system_info(state),
        "bandwidth": _terminal_bandwidth,
        "speedtest": lambda: speedtest(),
        "speedtest-history": lambda: show_speedtest_history(),
        "change-domain": lambda: change_domain(state, _ask(t('new domain'))),
        "fix-tls-certificate": lambda: fix_cert(state),
        "renew-tls-certificate": lambda: cert_renew(state),
        "cloudflare-dns": lambda: cloudflare_dns(state),
        "clear-cache": clear_cache,
        "clear-logs": clear_logs,
        "speed-limit": speed_prompt,
        "autokill-multi-login": autokill_prompt,
        "quic-block": quic_prompt,
        "slowdns": slowdns_prompt,
        "update-script": lambda: _update_menu(state),
        "uninstall": uninstall_prompt,
    }
    # The registry, whole and in order; groups only page it.
    tools = {tid: (label, hint, functions[tid])
             for tid, label, hint, _kind in SYSTEM_TOOLS}

    def run_group(number):
        """'index', 'main', or the next group number to show."""
        while True:
            _clear()
            print("\n".join(_system_group_lines(state, number)))
            choice = _system_prompt()
            if choice is None:
                return "main"
            if choice in ("b", "0"):
                return "index"
            if choice == "m":
                return "main"
            if choice == "p":
                return (number - 2) % 4 + 1
            if choice == "n":
                return number % 4 + 1
            offered = {str(n): tid for n, tid, *_rest
                       in system_group_tools(number)}
            if choice not in offered:
                print(_warn(t('  {p0} is not on this menu',
                              p0=f"{choice!r}")))
                continue
            tid = offered[choice]
            label, _hint, fn = tools[tid]
            _clear()
            print("\n".join(_mini_header(
                state, f"{choice}. {t(label)}", _term_width(),
                note=f"{t(system_group(number)[2])} · {number}/4")))
            try:
                _run_action(fn)
            except EOFError:
                return "main"
            # The loop redraws this exact group, result or cancel alike.

    while True:
        _clear()
        job = latest_system_job()
        print("\n".join(_system_index_lines(state, job=job)))
        choice = _system_prompt()
        if choice is None or choice in ("m", "b", "0"):
            return
        if choice == "j" and job:
            try:
                _run_action(lambda: _terminal_job(system_job(job["id"])))
            except EOFError:
                return
            continue
        if choice not in ("1", "2", "3", "4"):
            print(_warn(t('  {p0} is not on this menu', p0=f"{choice!r}")))
            continue
        number = int(choice)
        while isinstance(number, int):
            number = run_group(number)
        if number == "main":
            return

def _backup_menu(state):
    entries = [
        (t('Backup now'), "", lambda: backup(
            state, _ask(t('path (blank = /root/...)')) or None)),
        (t('Restore backup'), "", lambda: state.update(
            restore(_ask(t('backup path'))))),
        (t('Dated backup'), "rotated", lambda: auto_backup(state)),
        (t('Autobackup settings'), "", lambda: autobackup_settings(
            state, _ask(t('enable/disable/status'), "status").lower())),
        (t('Rclone backup'), "", lambda: rclone_backup(
            state, _ask(t('remote name:path (blank = stored)')) or None)),
    ]
    _submenu(state, t('BACKUP & RESTORE'), entries)


def _telegram_menu(state):
    entries = [
        (t('Set up bot'), t('your token'), lambda: setup_telegram()),
        (t('Bot status'), "", lambda: bot_control("status")),
        (t('Start bot'), "", lambda: bot_control("start")),
        (t('Stop bot'), "", lambda: bot_control("stop")),
        (t('Restart bot'), "", lambda: bot_control("restart")),
        (t('Notifications'), "", lambda: bot_notification(
            state, _ask(t('enable/disable/status'), "status").lower())),
        (t('Remove bot'), "", lambda: bot_control("remove")),
    ]
    _submenu(state, t('TELEGRAM BOT'), entries,
             note=t('admin-only · your own token'))


def _auto_reboot_menu(state):
    """Main-menu auto reboot: live status above the four intervals, so
    the countdown on screen is systemd's, refreshed every visit."""
    while True:
        _clear()
        width = _term_width()
        print("\n".join(_mini_header(state, t('AUTO REBOOT'), width,
                                     note=t('6h · 12h · 24h · 30d'))))
        try:
            status = auto_reboot_status()
        except ManageError as exc:
            print(f"  {_bad('✗')} {exc}")
            _pause()
            return
        rows = [
            _kv(t('Status'), ("● " if status["enabled"] else "○ ")
                + status["interval_label"], 13),
            _kv(t('Timezone'), status["timezone"] + t(' (VPS default)'), 13),
            _kv(t('Server time'), status["now_display"], 13),
            _kv(t('Next reboot'), (
                t('{p0} (in {p1})', p0=status['next_reboot_display'], p1=status['countdown'])
                if status["next_reboot_display"] else "—"), 13),
            _dim(t('Counted from when the timer starts, then from each boot —')),
            _dim(t('not a fixed clock time; a manual reboot resets it.')),
        ]
        if status["warning"]:
            rows.append(_warn("⚠ " + status["warning"]))
        print("\n".join(_box(t('STATUS'), rows, width)))
        entries = [(option["label"],
                    "current" if option["value"] == status["interval"]
                    else "",
                    lambda value=option["value"]: reboot_settings(value))
                   for option in status["options"]]
        entries.append((t('Disable auto reboot'),
                        "" if status["enabled"] else "current",
                        lambda: reboot_settings("off")))
        print("\n".join(_menu_box(
            t('MENU'), [(label, hint) for label, hint, _fn in entries],
            width)))
        index = _choose(entries)
        if index is None:
            return
        _run_action(entries[index][2])


def _banner_menu(state):
    def edit():
        _enabled, current = read_banner()
        print(current)
        print(_dim(t('  Type the new banner, line by line. Tunnel apps render')))
        print(_dim(t('  HTML: end lines with <br>, colour with <font color="#00E5FF">.')))
        print(_dim(t('  END on its own line saves, CANCEL keeps the old one.')))
        lines = []
        while True:
            line = input("  │ ")
            if line.strip() == "CANCEL":
                print(t('  cancelled'))
                return
            if line.strip() == "END":
                break
            lines.append(line)
        banner_action("set", "\n".join(lines) + "\n")

    def confirm(action, label):
        def run():
            if _ask(f"type YES to {label}").upper() == "YES":
                banner_action(action)
            else:
                print(t('  cancelled'))
        return run

    entries = [
        (t('View banner'), t('what SSH apps see'),
         lambda: banner_action("show")),
        (t('Edit banner'), t('type a new one'), edit),
        (t('Reset to default'), "techclin",
         confirm("reset", t('reset the banner'))),
        (t('Enable banner'), "", lambda: banner_action("enable")),
        (t('Disable banner'), t('keeps the text'),
         confirm("disable", t('disable the banner'))),
    ]
    enabled, _text = read_banner()
    _submenu(state, t('BANNER MESSAGE'), entries,
             note=t('SSH connection message · ')
                  + (t('enabled') if enabled else t('DISABLED')))


def _web_panel_menu(state):
    def clear():
        if _ask(t("type YES to delete the panel credentials")).upper() == "YES":
            web_panel_control(state, "clear", yes=True)
        else:
            print(t('  cancelled'))

    entries = [
        (t('Status & URL'), _web_panel_url(state),
         lambda: web_panel_control(state, "status")),
        (t('Set / reset password'), t('yours, 10+ characters'),
         lambda: web_panel_control(state, "setup")),
        (t('Enable & start'), "", lambda: web_panel_control(state, "start")),
        (t('Restart'), "", lambda: web_panel_control(state, "restart")),
        (t('Disable & stop'), t('keeps the password'),
         lambda: web_panel_control(state, "stop")),
        (t('Clear credentials'), t('deletes the password'), clear),
    ]
    _submenu(state, t('WEB PANEL'), entries,
             note=(_web_panel_url(state) if _web_panel_configured()
                   else t('awaiting setup · Status shows the code')))


def _language_menu(state):
    while True:
        current = i18n.get_language()
        entries = []
        for lang in i18n.LANGUAGES:
            mark = "✓ " if lang["code"] == current else ""
            entries.append((mark + lang["native_name"], lang["code"],
                            (lambda code=lang["code"]:
                             set_language(state, code))))
        _clear(); width = _term_width()
        print("\n".join(_mini_header(state, t("LANGUAGE"), width)))
        print("\n".join(_menu_box(t("MENU"),
              [(label, hint) for label, hint, _fn in entries], width)))
        index = _choose(entries)
        if index is None:
            return
        entries[index][2]()
        if banner_custom_kept():
            print(t("Your custom SSH banner was kept. Banner reset gives the translated default."))
            _pause()


def interactive(state):
    # Rebuilt every draw, so a language switch shows at once.
    while True:
        menus = [
            ("SSH", t('22 · WS · SSL'), lambda: _protocol_menu(state, "ssh")),
            ("VMess", t('WS · gRPC'), lambda: _protocol_menu(state, "vmess")),
            ("VLESS", t('WS · gRPC'), lambda: _protocol_menu(state, "vless")),
            ("Trojan", t('WS · gRPC'), lambda: _protocol_menu(state, "trojan")),
            ("Shadowsocks", t('WS · 8388'),
             lambda: _protocol_menu(state, "shadowsocks")),
            ("Hysteria2", t('UDP 53/443 · hopping'),
             lambda: _protocol_menu(state, "hysteria")),
            ("DNSTT", t('DNS tunnel · UDP 53'), lambda: _dnstt_menu(state)),
            (t('OpenVPN & UDP'), t('1194 · udpgw'), lambda: _openvpn_menu(state)),
            (t('All Accounts'), t('online · quota'), lambda: _accounts_menu(state)),
            (t('System & Tools'), t('ports · cert'), lambda: _system_menu(state)),
            (t('Backup & Restore'), "rclone", lambda: _backup_menu(state)),
            (t('Telegram Bot'), "panel", lambda: _telegram_menu(state)),
            (t('Banner Message'), t('SSH welcome · rules'),
             lambda: _banner_menu(state)),
            (t('Web Panel'), t('HTTPS {p0}', p0=WEB_PANEL_PORT),
             lambda: _web_panel_menu(state)),
            (t('Auto Reboot'), t('6h · 12h · 24h · 30d'),
             lambda: _auto_reboot_menu(state)),
            (t("Language"), i18n.native_name(), lambda: _language_menu(state)),
        ]
        _clear()
        width = _term_width()
        print("\n".join(_dashboard(state, width)))
        print("\n".join(_menu_box(
            t('MAIN MENU'), [(label, hint) for label, hint, _fn in menus],
            width, back=t('Exit'))))
        try:
            index = _choose(menus)
            if index is None:
                print(_dim(t('\n  bye — run  menu  any time to come back')))
                return
            menus[index][2]()
        except EOFError:
            print()
            return


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def init_state(domain, force=False, language=None):
    if not DOMAIN_RE.match(domain or ""):
        die(t('that does not look like a domain: {p0}', p0=domain))
    if os.path.isfile(STATE_PATH) and os.path.getsize(STATE_PATH) and not force:
        die(t('{p0} already exists; refusing to throw its accounts away (use init --force, or render to keep them)', p0=STATE_PATH))
    chosen = language or os.environ.get("VPS_AUTOSCRIPT_LANGUAGE")
    chosen = (i18n.normalize_lang(chosen) if i18n.is_supported(chosen)
              else _preseed_language() or "en")
    i18n.set_language(chosen)
    state = {"version": STATE_VERSION, "domain": domain, "language": chosen,
             "ssh": [], "xray": [],
             "hysteria": [], "dnstt": {},
             "hysteria_stats_secret": secrets.token_urlsafe(32)}
    # One seeded account per protocol, so the owner has working links on
    # day one and Shadowsocks has a real user to render. They are ordinary
    # accounts: metered, expiring, and deletable with delete <proto> admin.
    for proto in PROTOCOLS:
        state["xray"].append({
            "protocol": proto, "name": "admin", "secret": new_secret(proto),
            "expiry": expiry_date(30), **new_account_fields()})
    save_state(state)
    render_xray(state, restart=False)
    # No seeded Hysteria account: an empty userpass map renders a random
    # throwaway user, so the daemon can start without anybody holding a
    # password the owner never chose.
    render_hysteria(state, restart=False)
    return state


def build_parser():
    parser = argparse.ArgumentParser(
        prog="menu", description=t('unified-vps-panel account and service manager'))
    sub = parser.add_subparsers(dest="command")

    def limits(p, quota=True):
        if quota:
            p.add_argument("--quota-gb", type=float, default=0,
                           help=t('traffic quota in GB (e.g. 50 = 50 GB, 0 = unlimited)'))
        p.add_argument("--ip-limit", type=int, default=0,
                       help=t('distinct IPs (SSH: sessions, Hysteria: devices), 0 = unlimited'))

    p = sub.add_parser("init"); p.add_argument("domain")
    p.add_argument("--force", action="store_true")
    p = sub.add_parser("render"); p.add_argument("--no-restart",
                                                 action="store_true")
    p = sub.add_parser("render-hysteria")
    p.add_argument("--no-restart", action="store_true",
                   help=t('write hysteria.yaml without restarting the unit (a missing unit is never an error)'))
    # The installer, on every rerun: an existing dnstt.env rewritten
    # from state (saved MTU included), an absent one left absent.
    sub.add_parser("render-dnstt-env")
    sub.add_parser("refresh-openvpn-clients")
    p = sub.add_parser("openvpn-client-connect")
    p.add_argument("file", nargs="?")
    p = sub.add_parser("list"); p.add_argument("--brief", action="store_true")
    p = sub.add_parser("show"); p.add_argument("kind"); p.add_argument("name")
    p = sub.add_parser("add-ssh"); p.add_argument("name")
    p.add_argument("days", type=int); p.add_argument("--password")
    limits(p)
    p = sub.add_parser("add-xray"); p.add_argument("protocol")
    p.add_argument("name"); p.add_argument("days", type=int); limits(p)
    p.add_argument("--password", help=t('Trojan/Shadowsocks password of your choice; blank/omitted generates one'))
    p = sub.add_parser("add-hysteria", aliases=["add-hy2"])
    p.add_argument("name"); p.add_argument("days", type=int); limits(p)
    p.add_argument("--password",
                   help=t('password of your choice; omitted generates one and prints it on the card, as add-ssh does'))
    p = sub.add_parser("dnstt")
    p.add_argument("action", choices=("setup", "status", "show", "mtu", "restart", "disable"))
    p.add_argument("value", nargs="?",
                   help=t('MTU for the mtu action: 1231 (default), 1232, 1024 or 512'))
    p.add_argument("--ns", help=t('delegated domain (default t.<domain>)'))
    p.add_argument("--tns", help=t('nameserver name (default tns.<domain>)'))
    p = sub.add_parser("trial"); p.add_argument("kind")
    p.add_argument("days", type=int, nargs="?", default=1); limits(p)
    p = sub.add_parser("delete"); p.add_argument("kind"); p.add_argument("name")
    p = sub.add_parser("renew"); p.add_argument("kind"); p.add_argument("name")
    p.add_argument("days", type=int)
    p.add_argument("--reset-usage", action="store_true")
    p = sub.add_parser("set-limits"); p.add_argument("kind")
    p.add_argument("name")
    p.add_argument("--quota-gb", type=float)
    p.add_argument("--ip-limit", type=int)
    p = sub.add_parser("unlock"); p.add_argument("kind"); p.add_argument("name")
    p.add_argument("--reset-usage", action="store_true")
    sub.add_parser("prune", aliases=["delete-expired"])
    for name in ("enforce", "status", "restart", "cert-renew",
                 "system-info", "bandwidth", "clear-cache",
                 "clear-logs", "fix-cert", "udp-status", "watch-sessions"):
        sub.add_parser(name)
    # Commands stay English in every language; the answers do not.
    p = sub.add_parser("ports")
    p.add_argument("action", nargs="?", default="status",
                   choices=("status", "open-all", "close-all", "open",
                            "close", "apply", "verify"))
    p.add_argument("port", nargs="?")
    p.add_argument("--yes", action="store_true")
    p = sub.add_parser("dropbear-version")
    p.add_argument("action", nargs="?", default="status",
                   help="status (default), apply, latest, or a "
                        "pinned old release: "
                        + ", ".join(DROPBEAR_VERSIONS))
    p.add_argument("--yes", action="store_true",
                   help="confirm the switch (old versions miss "
                        "later security fixes)")
    p.add_argument("--no-restart", action="store_true",
                   help="with apply: write the drop-in only "
                        "(the installer restarts Dropbear)")
    p = sub.add_parser("online", aliases=["check-login"])
    p.add_argument("kind", nargs="?")
    p = sub.add_parser("check-limit", aliases=["quota"])
    p.add_argument("kind", nargs="?")
    p = sub.add_parser("expired", aliases=["xp"])
    p.add_argument("--within-days", type=int, default=3)
    p = sub.add_parser("lock"); p.add_argument("kind"); p.add_argument("name")
    p = sub.add_parser("kick", aliases=["tendang"])
    p.add_argument("kind", nargs="?", default="all")
    p.add_argument("name", nargs="?")
    p = sub.add_parser("speedtest")
    p.add_argument("--mb", type=int, default=None,
                   help=t('ignored: the official Ookla CLI chooses the test size itself (kept so old commands still run)'))
    sub.add_parser("speedtest-history")
    p = sub.add_parser("limit-speed")
    p.add_argument("action", choices=("set", "clear", "status", "apply"))
    p.add_argument("mbps", type=float, nargs="?")
    p = sub.add_parser("autobackup")
    p.add_argument("action", choices=("enable", "disable", "status"))
    p = sub.add_parser("rclone-backup")
    p.add_argument("--remote"); p.add_argument("--clear-remote",
                                               action="store_true")
    p = sub.add_parser("autokill")
    p.add_argument("action", choices=("enable", "disable", "status"))
    p = sub.add_parser("quic-block", aliases=["block-quic"])
    p.add_argument("action", nargs="?", default="status",
                   choices=("enable", "disable", "toggle", "status"))
    p = sub.add_parser("bot")
    p.add_argument("action",
                   choices=("start", "stop", "restart", "status", "remove"))
    p = sub.add_parser("bot-notification")
    p.add_argument("action", choices=("enable", "disable", "status"))
    p = sub.add_parser("cloudflare-dns")
    p.add_argument("domain", nargs="?"); p.add_argument("--ip")
    p.add_argument("--proxied", action="store_true")
    p = sub.add_parser("update"); p.add_argument("--yes", action="store_true")
    p.add_argument("--repair", action="store_true")
    sub.add_parser("version")
    p = sub.add_parser("rollback"); p.add_argument("version", nargs="?")
    p.add_argument("--yes", action="store_true")
    p = sub.add_parser("slowdns")
    p.add_argument("action", choices=("setup", "status"))
    p.add_argument("extra", nargs=argparse.REMAINDER)
    p = sub.add_parser("change-domain", aliases=["addhost"]); p.add_argument("domain")
    p.add_argument("--skip-dns-check", action="store_true")
    p.add_argument("--email")
    p = sub.add_parser("backup"); p.add_argument("path", nargs="?")
    p.add_argument("--auto", action="store_true",
                   help=t('dated backup in the backups directory, rotated, rclone-copied if a remote is set (for the timer)'))
    p.add_argument("--keep", type=int, default=7)
    p = sub.add_parser("restore"); p.add_argument("path")
    p = sub.add_parser("auto-reboot",
                       aliases=["autoreboot", "reboot-settings"])
    p.add_argument("action", nargs="?", default="status",
                   choices=("status", "ensure", "enable", "disable",
                            "off", "6h", "12h", "24h", "30d"),
                   help=t("status (default), an interval, or off; ensure is the installer's rerun-safe check"))
    p.add_argument("--interval", choices=("6h", "12h", "24h", "30d"),
                   help=t('with enable'))
    p.add_argument("--time", help=t('gone: intervals are not fixed times'))
    p = sub.add_parser("setup-telegram")
    p.add_argument("--admins", help=t('comma separated Telegram user ids; the token is read from $TELEGRAM_TOKEN or a hidden prompt, never from argv'))
    p = sub.add_parser("banner")
    p.add_argument("action", nargs="?", default="show",
                   choices=("show", "set", "reset", "enable", "disable", "ensure"))
    p.add_argument("--file", help=t('banner text file for set (- = stdin)'))
    p = sub.add_parser("web-panel", aliases=["panel"])
    p.add_argument("action", nargs="?", default="status",
                   choices=("status", "setup", "start", "stop", "restart",
                            "clear"),
                   help=t('status (default), setup = set/reset the owner password, start, stop, restart, clear'))
    p.add_argument("--yes", action="store_true",
                   help=t('clear without the typed-YES confirmation'))
    p = sub.add_parser("language"); p.add_argument("code", nargs="?")
    p = sub.add_parser("uninstall"); p.add_argument("--yes", action="store_true")
    # Hidden in practice: the transient unit start_system_job launches.
    p = sub.add_parser("system-job")
    p.add_argument("action", choices=("run",)); p.add_argument("job_id")
    return parser


def main(argv=None):
    i18n.set_language(_saved_language())
    args = build_parser().parse_args(argv)
    if not TEST_MODE and os.geteuid() != 0:
        die(t('run as root'))
    if args.command == "init":
        init_state(args.domain, args.force)
        return 0
    if args.command == "restore":
        restore(args.path)  # works before any state exists
        return 0
    if args.command == "banner":  # independent of state; installer uses it
        text = None
        if args.action == "set":
            if not args.file:
                die(t('banner set needs --file PATH (or --file - for stdin)'))
            text = (sys.stdin.read() if args.file == "-"
                    else open(args.file, encoding="utf-8").read())
        banner_action(args.action, text)
        return 0
    if args.command in ("auto-reboot", "autoreboot", "reboot-settings"):
        # Independent of the account state; the installer ensures it.
        reboot_settings(args.action, args.time, args.interval)
        return 0
    if args.command == "dropbear-version":
        dropbear_version_cli(args.action, args.yes,
                             restart=not args.no_restart)
        return 0
    if args.command == "system-job":
        return run_system_job(args.job_id)   # reloads state itself
    if args.command == "version":
        version_report()   # the marker alone; no state needed
        return 0
    if args.command == "ports":
        # ports.json alone; the installer applies it before any
        # account state exists, so this never loads state.
        ports_command(args.action, args.port, args.yes)
        return 0
    state = load_state()
    command = {"check-login": "online", "quota": "check-limit",
               "xp": "expired", "tendang": "kick",
               "delete-expired": "prune", "addhost": "change-domain",
               "add-hy2": "add-hysteria",
               "panel": "web-panel",
               }.get(args.command,
                                                     args.command)
    if command is None:
        interactive(state)
    elif command == "language":
        if args.code:
            print(t("language set to {p0}", p0=i18n.native_name(set_language(state, args.code))))
            if banner_custom_kept():
                print(t("Your custom SSH banner was kept. Banner reset gives the translated default."))
        else:
            for i, lang in enumerate(i18n.LANGUAGES, 1):
                mark = "✓" if lang["code"] == i18n.get_language() else " "
                print(f"{mark} {i:2}  {lang['native_name']}  ({lang['code']})")
    elif command == "render":
        render_xray(state, restart=not args.no_restart)
    elif command == "render-hysteria":
        restarted = render_hysteria(state, restart=not args.no_restart)
        print(t('{p0} written', p0=HYSTERIA_CONFIG)
              + (t(', {p0} restarted', p0=HYSTERIA_UNIT) if restarted else ""))
    elif command == "render-dnstt-env":
        sync_dnstt_env(state)
    elif command == "refresh-openvpn-clients":
        for path in ensure_openvpn_client_files(state):
            print(path)
    elif command == "list":
        list_accounts(state, brief=args.brief)
    elif command == "show":
        show_account(state, args.kind, args.name)
    elif command == "add-ssh":
        add_ssh(state, args.name, args.days, args.password, args.ip_limit,
                quota_gb=args.quota_gb)
    elif command == "add-xray":
        add_xray(state, args.protocol, args.name, args.days,
                 args.quota_gb, args.ip_limit, password=args.password)
    elif command == "add-hysteria":
        add_hysteria(state, args.name, args.days, args.quota_gb,
                     args.ip_limit, password=args.password)
    elif command == "dnstt":
        dnstt(state, args.action, ns=args.ns, tns=args.tns,
              mtu=args.value)
    elif command == "trial":
        trial(state, args.kind, args.days, args.quota_gb, args.ip_limit)
    elif command == "delete":
        delete(state, args.kind, args.name)
    elif command == "renew":
        renew(state, args.kind, args.name, args.days, args.reset_usage)
    elif command == "set-limits":
        set_limits(state, args.kind, args.name, args.quota_gb, args.ip_limit)
    elif command == "unlock":
        unlock(state, args.kind, args.name, args.reset_usage)
    elif command == "prune":
        prune(state)
    elif command == "enforce":
        enforce_locked()
    elif command == "watch-sessions":
        watch_sessions()
    elif command == "openvpn-client-connect":
        return openvpn_client_connect(state)
    elif command == "online":
        online(state, "dnstt" if (args.kind or "").lower() == "dnstt"
               else normalize_kind(args.kind) if args.kind else None)
    elif command == "check-limit":
        check_limit_report(state,
                           normalize_kind(args.kind) if args.kind else None)
    elif command == "expired":
        expired_report(state, args.within_days)
    elif command == "bandwidth":
        bandwidth()
    elif command == "clear-cache":
        clear_cache()
    elif command == "clear-logs":
        clear_logs()
    elif command == "fix-cert":
        fix_cert(state)
    elif command == "lock":
        lock(state, args.kind, args.name)
    elif command == "kick":
        kick(state, args.kind, args.name)
    elif command == "speedtest":
        speedtest(args.mb)
    elif command == "speedtest-history":
        show_speedtest_history()
    elif command == "limit-speed":
        return limit_speed(state, args.action, args.mbps)
    elif command == "autobackup":
        autobackup_settings(state, args.action)
    elif command == "rclone-backup":
        rclone_backup(state, args.remote, args.clear_remote)
    elif command == "autokill":
        autokill_settings(args.action)
    elif command in ("quic-block", "block-quic"):
        quic_block(state, args.action)
    elif command == "bot":
        bot_control(args.action)
    elif command == "bot-notification":
        bot_notification(state, args.action)
    elif command == "cloudflare-dns":
        cloudflare_dns(state, args.domain, args.ip, args.proxied)
    elif command == "update":
        update_script(state, args.yes, args.repair)
    elif command == "rollback":
        rollback_script(state, args.version, args.yes)
    elif command == "slowdns":
        slowdns(state, args.action, args.extra)
    elif command == "udp-status":
        udp_status()
    elif command == "status":
        service_status()
    elif command == "restart":
        restart_services()
    elif command == "cert-renew":
        cert_renew(state)
    elif command == "system-info":
        system_info(state)
    elif command == "change-domain":
        change_domain(state, args.domain, args.skip_dns_check, args.email)
    elif command == "backup":
        auto_backup(state, args.keep) if args.auto else backup(state,
                                                               args.path)
    elif command == "setup-telegram":
        setup_telegram(args.admins)
    elif command == "web-panel":
        web_panel_control(state, args.action, args.yes)
    elif command == "uninstall":
        uninstall(state, args.yes)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ManageError as exc:
        sys.exit(f"error: {exc}")
    except subprocess.CalledProcessError as exc:
        sys.exit(f"error: command failed ({exc.returncode}): "
                 f"{' '.join(map(str, exc.cmd))}")
    except BrokenPipeError:
        sys.exit(1)
