#!/usr/bin/env python3
"""Admin-only Telegram panel for unified-vps-panel.

Original code, standard library only. A proper inline-keyboard panel:
dashboard, a submenu per protocol, conversational account creation and
formatted cards with copyable links. Typed commands still work as a
fallback.

All account logic is manage.py's, imported as a module, so the bot can
never disagree with the terminal menu about what an account is. DNSTT
and OpenVPN accounts are SSH accounts, shown through their own cards.

Configuration comes from /etc/vps-autoscript/telegram.env (written 0600
by `menu setup-telegram`) or the environment, which wins:

    TELEGRAM_TOKEN=<bot token from @BotFather>
    TELEGRAM_ADMINS=<comma separated numeric Telegram user ids>

Only those ids are answered at all, messages and callbacks alike;
everyone else is ignored in silence. There is no token in this file and
the token is scrubbed out of every log line.
"""
import contextlib
import datetime
import html
import importlib.util
import inspect
import io
import json
import math
import os
import re
import secrets
import shlex
import shutil
import string
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ENV_PATH = os.environ.get("VPS_AUTOSCRIPT_TELEGRAM_ENV",
                          "/etc/vps-autoscript/telegram.env")
API_ROOT = os.environ.get("TELEGRAM_API_ROOT", "https://api.telegram.org")
MESSAGE_LIMIT = 4000          # Telegram's cap is 4096 characters
POLL_TIMEOUT = 50
PAGE_SIZE = 8

# --------------------------------------------------------------------------
# Language
# --------------------------------------------------------------------------
# manage.py owns the global language (state.json) and the catalogues:
# manage.t(message, **kwargs) with an English source string, named
# placeholders and an English fallback, manage.set_language(state, code),
# manage.load_state() setting the current language from state, and
# manage.i18n (LANGUAGES / LANGUAGE_CODES / normalize_lang / set_language
# / get_language / is_rtl / native_name). manage is loaded dynamically
# (Panel.mg), so t() here delegates to whichever manage module the panel
# bound; every t() first argument below stays a plain string literal so
# the catalogue can be extracted with the AST. If manage.py predates
# i18n, the English source is formatted directly -- the bot still works.
#
# RTL (ar/ur): Telegram does the bidi work itself. Dynamic values that
# must read left-to-right (domains, IPs, keys, links) already sit inside
# <code> tags, numbers are plain ASCII, and no directional controls are
# added here, so markup and placeholders survive reordering.

_MG = None


def _bind_manage(mg):
    global _MG
    _MG = mg
    return mg


def t(message, **kwargs):
    fn = getattr(_MG, "t", None)
    if callable(fn):
        return fn(message, **kwargs)
    if not kwargs:
        return message
    try:
        return message.format(**kwargs)
    except (KeyError, IndexError, ValueError):
        return message


# Fallback only, for a manage.py without i18n yet: the same fourteen
# codes, native names shown as they are (never translated).
_FALLBACK_LANGUAGES = [
    ("en", "English"), ("id", "Bahasa Indonesia"),
    ("ms", "Bahasa Melayu"), ("fr", "Français"), ("es", "Español"),
    ("pt-BR", "Português (Brasil)"), ("ru", "Русский"),
    ("ar", "العربية"), ("tr", "Türkçe"), ("ur", "اردو"),
    ("hi", "हिन्दी"), ("zh-CN", "简体中文"), ("ko", "한국어"),
    ("ja", "日本語"),
]


def _language_rows(mg):
    """[(code, native_name)] for all fourteen languages, in manage's
    order. manage.i18n.LANGUAGES may be a list of dicts / objects /
    tuples or a dict keyed by code; accept any of those shapes rather
    than guessing one, and fall back to the built-in list."""
    i18n = getattr(mg, "i18n", None)
    raw = getattr(i18n, "LANGUAGES", None)
    items = []
    if isinstance(raw, dict):
        items = [(code, value) for code, value in raw.items()]
    elif isinstance(raw, (list, tuple)):
        items = [(None, value) for value in raw]
    rows = []
    for key, value in items:
        if isinstance(value, dict):
            code = value.get("code") or key
            native = (value.get("native_name") or value.get("native")
                      or value.get("name"))
        elif isinstance(value, (list, tuple)):
            # (code, native_name, english_name, rtl) or, keyed by code,
            # (native_name, english_name, rtl)
            if key is not None and value and str(value[0]) != str(key):
                code, native = key, value[0] if value else None
            else:
                code = value[0] if value else key
                native = value[1] if len(value) > 1 else None
        elif isinstance(value, str):
            code, native = key, value
        else:
            code = getattr(value, "code", None) or key
            native = (getattr(value, "native_name", None)
                      or getattr(value, "native", None)
                      or getattr(value, "name", None))
        if code:
            if not native:
                fn = getattr(i18n, "native_name", None)
                native = fn(code) if callable(fn) else code
            rows.append((str(code), str(native)))
    codes = getattr(i18n, "LANGUAGE_CODES", None)
    if rows and isinstance(codes, (list, tuple)) and codes:
        order = {str(c): n for n, c in enumerate(codes)}
        rows.sort(key=lambda row: order.get(row[0], len(order)))
    return rows or list(_FALLBACK_LANGUAGES)


def _current_language(mg, state=None):
    i18n = getattr(mg, "i18n", None)
    code = None
    for fn in (getattr(i18n, "get_language", None),
               getattr(mg, "get_language", None)):
        if callable(fn):
            try:
                code = fn()
            except Exception:
                code = None
            if code:
                break
    if not code and isinstance(state, dict):
        code = state.get("language")
    code = str(code or "en")
    fn = getattr(i18n, "normalize_lang", None)
    if callable(fn):
        try:
            return str(fn(code) or code)
        except Exception:
            pass
    return code


# key -> (button label, manage.py kind). Protocol names are not
# translated; the one-line note is, in _proto_note() below.
PROTOCOLS = {
    "ssh": ("🔐 SSH", "ssh"),
    "vmess": ("🟣 VMess", "vmess"),
    "vless": ("🔵 VLESS", "vless"),
    "trojan": ("🟠 Trojan", "trojan"),
    "shadowsocks": ("⚫ Shadowsocks", "shadowsocks"),
    "hysteria": ("🚀 Hysteria2", "hysteria"),
    "dnstt": ("📡 DNSTT", "ssh"),
    "openvpn": ("🛡 OpenVPN", "ssh"),
}
TITLES = {key: label.split(" ", 1)[1] for key, (label, _k)
          in PROTOCOLS.items()}


def _proto_note(proto):
    return {
        "ssh": t("Dropbear · WS · any payload"),
        "vmess": t("WS · gRPC"),
        "vless": t("WS · gRPC"),
        "trojan": t("WS · gRPC"),
        "shadowsocks": t("WS · 8388"),
        "hysteria": t("UDP 53/443 · hopping"),
        "dnstt": t("DNS tunnel · UDP 53"),
        "openvpn": t("TCP/UDP 1194 · 443/80 · udpgw"),
    }[proto]


def _limit_prompt(proto):
    if proto in ("ssh", "dnstt", "openvpn"):
        return t("👥 Session limit?\n<i>0 = unlimited</i>")
    if proto == "hysteria":
        return t("👥 Device limit?\n<i>0 = unlimited</i>")
    return t("👥 IP limit?\n<i>0 = unlimited</i>")


def _limit_line(proto, limit):
    if proto in ("ssh", "dnstt", "openvpn"):
        return f"👥 <b>{esc(t('Session limit'))}:</b> {limit}"
    if proto == "hysteria":
        return f"👥 <b>{esc(t('Device limit'))}:</b> {limit}"
    return f"👥 <b>{esc(t('IP limit'))}:</b> {limit}"
PASSWORD_PROTOS = ("ssh", "dnstt", "openvpn", "hysteria", "trojan",
                   "shadowsocks")
QUOTA_PROTOS = ("ssh", "dnstt", "openvpn", "vmess", "vless", "trojan",
               "shadowsocks", "hysteria")
def _quota_prompt():
    return t("📊 Quota in GB?\n<i>e.g. 50 = 50 GB · 0 = unlimited</i>")

def _commands():
    """(typed name, description) for setMyCommands. The command names
    themselves are never translated; the descriptions are, so this is
    built fresh after a language switch as well as at startup."""
    return [
        ("menu", t("Open the panel")),
        ("status", t("Service status")),
        ("online", t("Who is connected now")),
        ("list", t("All accounts")),
        ("expired", t("Expired and expiring accounts")),
        ("ports", t("Port table")),
        ("system", t("System & Tools")),
        ("speedtest", t("Speedtest (Ookla)")),
        ("backup", t("Dated backup on the server")),
        ("banner", t("SSH banner message")),
        ("autoreboot", t("Auto reboot 6h/12h/24h/30d")),
        ("language", t("Language")),
        ("help", t("Typed commands")),
    ]

def _help_text():
    return t("""<b>⌨️ Typed commands</b>
The buttons do all of this — these are the fallback.

/menu — the panel
/status · /online [kind] · /list · /expired
/ports · /system · /speedtest · /backup
/addssh &lt;name&gt; &lt;days&gt; [sessions] [quota GB]
/addxray &lt;vmess|vless|trojan|shadowsocks&gt; &lt;name&gt; &lt;days&gt; [quota GB] [IP limit]
/addhysteria &lt;name&gt; &lt;days&gt; [quota GB] [devices]
/dnstt — DNSTT status and records
/banner — SSH banner message
/autoreboot — auto reboot 6h · 12h · 24h · 30d
/trial &lt;kind&gt; [days] [quota GB]
/delete &lt;kind&gt; &lt;name&gt; — asks to confirm
/checklogin [kind]
/language — panel language (all panels)

Kinds: ssh, vmess, vless, trojan, shadowsocks, hysteria, dnstt, openvpn.
Quotas and limits of 0 mean unlimited.""")


def esc(value):
    return html.escape(str(value), quote=False)


def btn(text, data):
    return {"text": text, "callback_data": data}


def kb(*rows):
    return {"inline_keyboard": [list(row) for row in rows if row]}


def bar(fraction, width=10):
    fraction = max(0.0, min(1.0, fraction or 0.0))
    filled = int(round(fraction * width))
    return "█" * filled + "░" * (width - filled)


def fit(lines, limit=MESSAGE_LIMIT):
    """Join lines without ever cutting an HTML tag in half."""
    out, size = [], 0
    for line in lines:
        if size + len(line) + 1 > limit - 40:
            out.append(t("<i>…truncated — use the buttons to page through</i>"))
            break
        out.append(line)
        size += len(line) + 1
    return "\n".join(out)


def _speedtest_terms():
    return t("Ookla Speedtest® CLI — personal, non-commercial use only "
             "under Ookla's terms. A test uses real bandwidth and sends "
             "the result to Ookla.")


def _st_number(value):
    """A finite float from manage.py's dict, or None. Ookla strings are
    escaped at render; numbers are never trusted to be numbers."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _st_mbps(value):
    number = _st_number(value)
    if number is None:
        return "—"
    if abs(number) >= 10000:
        return f"{number:,.0f}"
    if abs(number) >= 1000:
        return f"{number:,.1f}"
    return f"{number:,.2f}"


def _st_ms(value):
    number = _st_number(value)
    return "—" if number is None else f"{number:.2f}"


def _fmt_moment(moment):
    i18n = getattr(_MG, "i18n", None)
    if i18n is not None:
        return (f"{moment.day:02d} "
                f"{i18n.MONTHS[i18n.get_language()][moment.month - 1]} "
                f"{moment.year} · {moment:%H:%M}")
    return moment.strftime("%d %b %Y · %H:%M")


def _st_time(value):
    """ISO string (Ookla's own, usually ...Z) or epoch, readably; any
    other string is shown as it came, escaped by the caller."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            moment = datetime.datetime.fromtimestamp(
                value, datetime.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return str(value)
        return _fmt_moment(moment) + " UTC"
    text = str(value or "").strip()
    if not text:
        return "—"
    try:
        moment = datetime.datetime.fromisoformat(
            text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return text
    if moment.tzinfo is not None:
        moment = moment.astimezone(datetime.timezone.utc)
        return _fmt_moment(moment) + " UTC"
    return _fmt_moment(moment)


def _st_url(value):
    """The result link, only if it really is https on speedtest.net.
    It arrives from a network tool's JSON, so it is not linked blind."""
    text = str(value or "").strip()
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if (parts.scheme != "https" or parts.username or parts.password
            or port not in (None, 443)
            or not (host == "speedtest.net"
                    or host.endswith(".speedtest.net"))):
        return None
    return text


def _st_concurrent(message):
    return str(message) == t('a speed test is already running (terminal, Telegram or web panel); wait for it to finish, then try again') or bool(re.search(r"already|in progress|another speedtest|"
                          r"concurrent|is running", str(message),
                          re.IGNORECASE))

SPEEDTEST_PHASES = {
    "starting": "🔎",
    "ping": "🏓",
    "download": "⬇️",
    "upload": "⬆️",
    "result": "🏁",
}


def _st_phase_label(phase):
    return {
        "starting": t("Finding server"),
        "ping": t("Ping"),
        "download": t("Download"),
        "upload": t("Upload"),
        "result": t("Finishing up"),
    }[phase]
SPEEDTEST_EDIT_INTERVAL = 2.0   # seconds between live message edits


def _st_accepts_progress(fn):
    """True if run_speedtest can be called as fn(progress=...).

    Decided from the signature, never by trying and catching TypeError:
    a failed-looking call may already have run a real, bandwidth-burning
    test, and retrying it plain would run a second one."""
    if fn is None:
        return False
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    param = params.get("progress")
    if param is not None:
        return param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                              inspect.Parameter.KEYWORD_ONLY)
    return any(p.kind is inspect.Parameter.VAR_KEYWORD
               for p in params.values())


def _st_fraction(value):
    number = _st_number(value)
    return None if number is None else max(0.0, min(1.0, number))


def _st_nonnegative(value):
    number = _st_number(value)
    return number if number is not None and number >= 0 else None


def _st_snapshot(value):
    """One live-progress snapshot from manage.py, sanitised, or None.

    Known phases and keys only; fractions clamped, speeds finite and
    non-negative, strings trimmed and capped. The card renders whatever
    survives, so a stray event can never break (or bloat) the message."""
    if not isinstance(value, dict):
        return None
    phase = str(value.get("phase") or "").strip().lower()
    if phase not in SPEEDTEST_PHASES:
        return None
    snap = {"phase": phase,
            "overall": _st_fraction(value.get("overall")),
            "progress": _st_fraction(value.get("progress")),
            "elapsed_s": _st_nonnegative(value.get("elapsed_s")) or 0.0}
    for key in ("server_name", "server_location", "server_country", "isp"):
        raw = value.get(key)
        snap[key] = ("" if raw is None else str(raw)).strip()[:200]
    for key in ("ping_ms", "jitter_ms", "download_mbps", "upload_mbps"):
        snap[key] = _st_nonnegative(value.get(key))
    return snap


def _st_emoji_bar(fraction, width=12):
    if fraction is None:
        return "⬜" * width
    filled = int(round(max(0.0, min(1.0, fraction)) * width))
    return "🟦" * filled + "⬜" * (width - filled)


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

def load_env_file(path=ENV_PATH):
    values = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


def parse_admins(raw):
    admins = set()
    for part in str(raw or "").replace(";", ",").split(","):
        part = part.strip()
        if part.isdigit():
            admins.add(int(part))
    return admins


def load_config(env=None, path=ENV_PATH):
    env = os.environ if env is None else env
    merged = {**load_env_file(path), **{k: v for k, v in env.items() if v}}
    token = (merged.get("TELEGRAM_TOKEN") or "").strip()
    admins = parse_admins(merged.get("TELEGRAM_ADMINS"))
    if not token:
        raise SystemExit(f"no TELEGRAM_TOKEN in {path} or the environment; "
                         f"run: menu setup-telegram")
    if not admins:
        raise SystemExit("no TELEGRAM_ADMINS configured; a bot with no admin "
                         "list would answer anybody, so it refuses to start")
    return token, admins


def manage_path():
    candidates = [os.environ.get("VPS_AUTOSCRIPT_MANAGE"),
                  os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "manage.py"),
                  "/usr/local/lib/vps-autoscript/manage.py"]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return "/usr/local/lib/vps-autoscript/manage.py"


def load_manage():
    spec = importlib.util.spec_from_file_location("vps_manage",
                                                  manage_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # The bot replies with the card itself; a second notification message
    # for the same action would just be spam.
    module.notify = lambda state, text: False
    return _bind_manage(module)


def is_admin(user_id, admins):
    try:
        return int(user_id) in admins
    except (TypeError, ValueError):
        return False


def parse_command(text):
    text = (text or "").strip()
    if not text.startswith("/"):
        return None, []
    try:
        parts = shlex.split(text)
    except ValueError:
        parts = text.split()
    if not parts:
        return None, []
    command = parts[0][1:].split("@", 1)[0].lower()
    return (command or None), parts[1:]


def _number(value, label, integer=True, positive=False):
    # label is an internal key ("days" / "quota GB" / "limit"); only its
    # translated name reaches the operator.
    name = {"days": t("days"), "quota GB": t("quota GB"),
            "limit": t("limit")}.get(label, label)
    try:
        number = int(value) if integer else float(value)
    except (TypeError, ValueError):
        raise ValueError(t("{label} must be a number", label=name))
    if number < 0 or (positive and number == 0):
        raise ValueError(t("{label} must be positive", label=name)
                         if positive
                         else t("{label} must be 0 or more", label=name))
    return number


def _proto(value):
    key = {"ss": "shadowsocks", "hy2": "hysteria",
           "hysteria2": "hysteria"}.get((value or "").lower(),
                                         (value or "").lower())
    if key not in PROTOCOLS:
        raise ValueError(t("kind must be {kinds}", kinds=", ".join(PROTOCOLS)))
    return key


# --------------------------------------------------------------------------
# The panel: screens are (HTML text, inline keyboard)
# --------------------------------------------------------------------------

class Panel:
    def __init__(self, mg=None):
        self.mg = _bind_manage(mg if mg is not None else load_manage())
        self.toast = None
        # One Speedtest thread per bot. manage.py holds the real
        # cross-process lock (terminal / web / here); this only stops
        # a double tap spawning a second thread to be refused.
        self._speedtest_guard = threading.Lock()
        self._speedtest_running = False
        self._system_pending = {}   # one-time System & Tools confirmations

    def state(self):
        # manage.load_state() also sets the current language from
        # state.json, so a switch made in the terminal or web panel
        # applies on the next Telegram screen, no restart needed.
        return self.mg.load_state()

    def refresh_language(self):
        """Fresh state (so, fresh language) for screens that need no
        state of their own. A state file that cannot be read must not
        take a banner or Speedtest screen down with it; those screens
        then render in the language already current."""
        try:
            return self.state()
        except Exception:
            return None

    def accounts(self, state, proto):
        kind = PROTOCOLS[proto][1]
        if kind == "ssh":
            return list(state["ssh"])
        if kind == "hysteria":
            return list(state.get("hysteria", []))
        return [a for a in state["xray"] if a["protocol"] == kind]

    def _quiet(self, fn, *args, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return fn(*args, **kwargs)

    def _capture(self, fn, *args, **kwargs):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            result = fn(*args, **kwargs)
        return result, buffer.getvalue()

    @staticmethod
    def _notices(text):
        """manage.py lines the operator must see: an account brought
        back by raising its quota, or why it is still disabled."""
        # manage.py prints these in the panel language, so match the
        # translated template prefixes, not English words.
        def prefix(template):
            return t(template).split("{")[0].strip()
        good = prefix('re-enabled {p0} {p1} (was disabled: {p2})')
        keep = tuple(x for x in (good,
                                 prefix('still disabled ({p0}); unlock it explicitly'),
                                 prefix('warning: {p0}'),
                                 "re-enabled ", "still disabled", "warning:") if x)
        return [("✅ " if line.strip().startswith((good, "re-enabled ")) else "🟡 ")
                + esc(line) for line in (text or "").splitlines()
                if line.strip().startswith(keep)]

    # -- dashboard -------------------------------------------------------

    def _resources(self):
        mem = {}
        try:
            with open("/proc/meminfo", encoding="utf-8") as fh:
                for line in fh:
                    key, _, rest = line.partition(":")
                    if rest.split():
                        mem[key] = int(rest.split()[0]) * 1024
        except (OSError, ValueError):
            pass
        total = mem.get("MemTotal", 0)
        used = total - mem.get("MemAvailable", 0)
        return used, total, shutil.disk_usage("/")

    def dashboard(self):
        mg, state = self.mg, self.state()
        ram_used, ram_total, disk = self._resources()
        cert = mg._cert_days()
        traffic = mg._vnstat_totals()
        counts = mg._account_counts(state)
        online = mg._online_count(state)
        states = mg._service_states(state)
        green = sum(1 for v in states.values() if v == "green")
        lines = [
            f"⚡ <b>{esc(mg.BRAND_NAME)}</b>",
            f"<b>{esc(mg.DISPLAY_NAME)}</b> "
            f"<b>{esc(mg.version_badge())}</b>",
            t("<i>premium tunnel panel</i>"),
            "",
            f"🌐 <b>{esc(state['domain'])}</b>",
            t("🖥 <code>{ip}</code> · ⏱ {uptime} · load {load}",
              ip=esc(mg.server_ipv4() or t("unknown")),
              uptime=esc(mg._human_uptime()),
              load=f"{os.getloadavg()[0]:.2f}"),
            "",
            t("🧠 RAM  <code>{bar}</code> {used}/{total}",
              bar=bar(ram_used / ram_total if ram_total else 0),
              used=esc(mg._compact_bytes(ram_used)),
              total=esc(mg._compact_bytes(ram_total))),
            t("💾 Disk <code>{bar}</code> {used}/{total}",
              bar=bar(disk.used / disk.total if disk.total else 0),
              used=esc(mg._compact_bytes(disk.used)),
              total=esc(mg._compact_bytes(disk.total))),
        ]
        if traffic:
            lines.append(t("📊 Today ↓ {down} · ↑ {up}",
                           down=esc(mg.format_bytes(traffic[0])),
                           up=esc(mg.format_bytes(traffic[1]))))
            lines.append(t("📅 Month ↓ {down} · ↑ {up}",
                           down=esc(mg.format_bytes(traffic[2])),
                           up=esc(mg.format_bytes(traffic[3]))))
        lines += [
            (t("🔒 Cert —") if cert is None
             else t("🔒 Cert <b>EXPIRED</b>") if cert < 0
             else t("🔒 Cert {days} day(s) left", days=cert)),
            t("🟢 Services {green}/{total} healthy · 👥 <b>{online} "
              "online</b>", green=green, total=len(states), online=online),
            "",
            t("<b>Accounts</b>"),
            f"SSH {counts['ssh']} · VMess {counts['vmess']}"
            f" · VLESS {counts['vless']} · Trojan {counts['trojan']}",
            f"Shadowsocks {counts['shadowsocks']}"
            f" · Hysteria2 {counts['hysteria']}",
            t("<i>DNSTT and OpenVPN share the SSH accounts.</i>"),
        ]
        keys = list(PROTOCOLS)
        rows = [[btn(PROTOCOLS[k][0], f"p|{k}") for k in keys[i:i + 2]]
                for i in range(0, len(keys), 2)]
        rows += [
            [btn(t("📈 Status"), "status"), btn(t("👥 Online"), "online")],
            [btn(t("🗂 All Accounts"), "all|0"),
             btn(t("⏰ Expired"), "expired")],
            [btn("🛠 " + t("System & Tools"), "system")],
            [btn("🚀 " + t("Speedtest (Ookla)"), "speedtest")],
            [btn(t("💾 Backup"), "backup"),
             btn(t("📜 Banner Message"), "banner")],
            [btn(t("🔁 Auto Reboot"), "autoreboot"),
             btn(t("🌐 Language"), "language")],
            [btn(t("🔄 Refresh"), "refresh|menu")],
        ]
        return fit(lines), kb(*rows)

    # -- status / system ---------------------------------------------------

    def status_screen(self):
        mg, state = self.mg, self.state()
        states = mg._service_states(state)
        # Service labels are manage.py's keys, not translated here.
        groups = [
            (t("🌐 Core"), ("HAProxy", "nginx", "Xray")),
            (t("🔐 SSH"), ("SSH", "Dropbear", "WebSocket", "Payload",
                           "SSH-SSL")),
            (t("🚀 UDP"), ("Hysteria", "UDP53", "DNSTT", "UDP gw")),
            (t("🧰 Services"), ("OpenVPN", "SOCKS5", "Fail2ban", "vnStat")),
        ]
        icons = {"green": "🟢", "amber": "🟡", "red": "🔴", None: "⚪"}
        lines = [t("📈 <b>Service status</b>"),
                 t("<i>Green means running and its ports listening.</i>")]
        seen = set()
        for title, labels in groups:
            present = [x for x in labels if x in states]
            if not present:
                continue
            lines += ["", f"<b>{title}</b>"]
            for label in present:
                seen.add(label)
                lines.append(f"{icons[states[label]]} {esc(label)}")
        for label in states:
            if label not in seen:
                lines.append(f"{icons[states[label]]} {esc(label)}")
        optional = []
        if not state.get("dnstt", {}).get("enabled"):
            optional.append(t("⚪ DNSTT — not enabled"))
        try:
            reboot = mg.auto_reboot_status()
            if not reboot["enabled"]:
                optional.append(t("⚪ Auto Reboot — off, optional"))
            elif reboot["next_reboot_display"]:
                optional.append(t(
                    "🟢 Auto Reboot — {interval} · next {when} "
                    "(in {countdown})",
                    interval=esc(reboot["interval_label"]),
                    when=esc(reboot["next_reboot_display"]),
                    countdown=esc(reboot["countdown"])))
            else:
                optional.append(t("🟢 Auto Reboot — {interval}",
                                  interval=esc(reboot["interval_label"])))
        except Exception:
            optional.append(t("🟡 Auto Reboot — status unavailable"))
        active = mg._unit_active("vps-autoscript-slowdns")
        optional.append(t("🟢 SlowDNS (iodine) — on") if active
                        else t("⚪ SlowDNS (iodine) — off, optional"))
        lines += ["", t("<b>Optional</b>")] + optional
        rows = [[btn(t("🔄 Refresh"), "refresh|status"),
                 btn(t("🔌 Ports"), "ports")]]
        if not state.get("dnstt", {}).get("enabled"):
            rows.append([btn(t("🛰 Setup DNSTT"), "dnstt|setup")])
        rows.append([btn(t("⬅️ Main menu"), "menu")])
        return fit(lines), kb(*rows)

    def quic_screen(self, notice=None):
        state = self.state()
        on = bool(state.get("block_quic"))
        lines = [self._system_title("quic-block", "🎬")]
        if notice:
            lines += ["", notice]
        # QUIC_NOTE is manage.py's English catalogue key; t() here.
        lines += ["",
                  t("Current status: 🟢 <b>ON</b> · Xray UDP 443") if on
                  else t("Current status: 🔴 <b>OFF</b> · Xray UDP 443"),
                  "", f"<i>{esc(t(self.mg.QUIC_NOTE))}</i>"]
        return fit(lines), self._system_rows(
            "quic-block",
            [btn(t("🟢 ON") + (" ✅" if on else ""), "quic|enable"),
             btn(t("🔴 OFF") + ("" if on else " ✅"), "quic|disable")])

    def do_quic(self, action):
        state = self.state()
        changed = bool(state.get("block_quic")) != (action == "enable")
        with self.mg.system_mutation_lock():
            on = self._quiet(self.mg.quic_block, state, action)
        if changed:
            notice = (t("✅ <b>QUIC block ON.</b> <i>Xray restarted; "
                        "reconnect the VPN to test.</i>") if on else
                      t("✅ <b>QUIC block OFF.</b> <i>Xray restarted; "
                        "reconnect the VPN to test.</i>"))
        else:
            notice = (t("✅ <b>QUIC block ON.</b> <i>Already in that "
                        "state.</i>") if on else
                      t("✅ <b>QUIC block OFF.</b> <i>Already in that "
                        "state.</i>"))
        return self.quic_screen(notice)

    def ports_screen(self, notice=None):
        """Option 3: the saved policy, then manage.PORTS_OPTIONS in
        terminal order. Callback data stays short ASCII."""
        self.refresh_language()
        lines = [self._system_title("ports")]
        if notice:
            lines += ["", notice]
        setting = self.mg.ports_setting_lines()
        lines += ["", f"<b>{esc(setting[0])}</b>"]
        lines += [esc(line) for line in setting[1:-1]]
        lines += ["", f"<i>{esc(setting[-1])}</i>"]
        rows = [[btn(f"{number}. {t(label)}", f"st|ports|{option}")]
                for number, (option, label)
                in enumerate(self.mg.PORTS_OPTIONS, 1)]
        return fit(lines), self._system_rows("ports", *rows)

    def _ports_view_screen(self):
        self.refresh_language()
        return fit(self._ports_lines()), kb(
            [btn(t("🔄 Refresh"), "st|ports|view")],
            [btn(t("⬅️ Back"), "st|ports"),
             btn(t("⚡ Main menu"), "menu")])

    # -- System & Tools -----------------------------------------------------
    # The 19 terminal options, from manage.SYSTEM_TOOLS and nothing else:
    # same numbers, names, hints, backends and validators. Long or
    # self-killing work is a detached manage.py job; secret-bearing work
    # is an in-memory thread; reads are manage.py structured data.

    _SYSTEM_ICONS = {
        "service-status": "📈", "restart-services": "🔄", "ports": "🔌",
        "system-information": "🖥", "bandwidth": "📊", "speedtest": "🚀",
        "speedtest-history": "🕘", "change-domain": "🌐",
        "fix-tls-certificate": "🔒", "renew-tls-certificate": "♻️",
        "cloudflare-dns": "☁️", "clear-cache": "🧹", "clear-logs": "🗂",
        "speed-limit": "🐢", "autokill-multi-login": "👥",
        "quic-block": "🎬", "slowdns": "📡", "update-script": "⬇️",
        "uninstall": "🗑",
    }

    def _system_title(self, tool_id, icon=None):
        # Registry English keys, translated now; the number, id and
        # callback data never change with the language (RTL included:
        # Telegram does the bidi work, callbacks stay short ASCII).
        number, _tid, label, hint, _kind = self.mg.system_tool(tool_id)
        icon = icon or self._SYSTEM_ICONS.get(tool_id, "🛠")
        return (f"{icon} <b>{number}. {esc(t(label))}</b>"
                + (f" <i>· {esc(t(hint))}</i>" if hint else ""))

    @staticmethod
    def _pre_lines(text, limit=2600):
        text = (text or "").strip()
        if len(text) > limit:
            text = text[:limit].rstrip() + "\n…" + t("truncated")
        if not text:
            return [f"<i>{esc(t('Nothing to show.'))}</i>"]
        lines = [esc(line) or " " for line in text.splitlines()]
        lines[0] = "<pre>" + lines[0]
        lines[-1] += "</pre>"
        return lines

    @staticmethod
    def _kv_line(label, value, code=False):
        value = esc(value)
        return (f"<b>{esc(label)}:</b> "
                + (f"<code>{value}</code>" if code else value))

    @staticmethod
    def _dot(level):
        return {"green": "🟢", "amber": "🟡", "red": "🔴"}.get(level, "⚪")

    def _system_nav(self, tool_id=None, group=None):
        """[Back][Main menu]: Back is the option's exact group, or the
        index from a group itself."""
        back = "system" if tool_id is None else (
            f"st|g|{group or self.mg.system_tool_group(tool_id)[0]}")
        return [btn(t("⬅️ Back"), back), btn(t("⚡ Main menu"), "menu")]

    def _system_rows(self, tool_id, *rows):
        return kb(*(list(rows) + [self._system_nav(tool_id)]))

    def system_tools_screen(self, notice=None):
        """The short index: four groups, the latest job, Main menu."""
        state = self.state()
        subtitle = t("the terminal menu's 19 options, in the same order")
        lines = [f"🛠 <b>{esc(t('System & Tools'))}</b>",
                 f"<i>{esc(state['domain'])}{esc(self.mg._version_suffix())} · "
                 f"{esc(subtitle)}</i>"]
        if notice:
            lines += ["", notice]
        rows = []
        job = self.mg.latest_system_job()
        if job:
            lines += ["", f"{'⏳' if job['state'] == 'running' else '🧾'} "
                          f"{esc(t(job['label']))}: "
                          f"<b>{esc(t(job['state']))}</b>"]
            rows.append([btn("🧾 " + t("Job status / result"),
                             f"st|job|{job['id']}")])
        icons = ("📈", "🌐", "🧰", "⚠️")
        for number, (_gid, label, first, last) in enumerate(
                self.mg.SYSTEM_TOOL_GROUPS, 1):
            rows.append([btn(
                f"{icons[number - 1]} {number}. {t(label)} · "
                f"{t('Options {p0}–{p1}', p0=first, p1=last)}",
                f"st|g|{number}")])
        rows.append([btn(t("⚡ Main menu"), "menu")])
        return fit(lines), kb(*rows)

    def system_group_screen(self, group, notice=None):
        """One group: original numbers and names, then aligned
        [Previous][Next] (wrapping, so no dead button) and
        [Back][Main menu]."""
        number, _gid, label, _first, _last = self.mg.system_group(group)
        lines = [f"🛠 <b>{esc(t(label))} · {number}/4</b>",
                 f"<i>{esc(t('System & Tools'))}</i>"]
        if notice:
            lines += ["", notice]
        rows = [[btn(f"{n}. {t(name)}" + (f" · {t(hint)}" if hint else ""),
                     f"st|{tid}")]
                for n, tid, name, hint, _kind
                in self.mg.system_group_tools(number)]
        rows.append([btn("⬅️ " + t("Previous"),
                         f"st|g|{(number - 2) % 4 + 1}"),
                     btn(t("Next") + " ➡️", f"st|g|{number % 4 + 1}")])
        rows.append(self._system_nav())
        return fit(lines), kb(*rows)

    # Styled reads: manage.py's structured data, never a raw dump as
    # the main presentation. Unit, port and protocol names stay stable;
    # every dynamic value is escaped.

    def _service_status_lines(self, state):
        data = self.mg.service_status_data(state)
        healthy = [s for s in data["services"] if s["state"] == "green"]
        attention = [s for s in data["services"]
                     if s["state"] in ("amber", "red")]
        unknown = [s for s in data["services"] if s["state"] is None]
        lines = [self._system_title("service-status"), "",
                 "<b>" + esc(t('{p0} healthy · {p1} need attention',
                                p0=len(healthy), p1=len(attention)))
                 + "</b>",
                 f"<i>{esc(t('Functional checks: units active and key ports listening.'))}</i>"]
        if attention:
            lines += ["", f"<b>{esc(t('Needs attention'))}</b>"]
            lines += [f"{self._dot(s['state'])} {esc(s['label'])}"
                      for s in attention]
        elif healthy:
            lines += ["", "🟢 " + esc(t('All services healthy.'))]
        if healthy:
            lines += ["", f"<b>{esc(t('Healthy'))}</b>",
                      " · ".join(f"🟢 {esc(s['label'])}" for s in healthy)]
        if unknown:
            lines += ["", f"<b>{esc(t('unknown'))}</b>",
                      " · ".join(f"⚪ {esc(s['label'])}" for s in unknown)]
        if data["optional"]:
            lines += ["", f"<b>{esc(t('Optional'))}</b>",
                      " · ".join(f"{self._dot(s['state'])} {esc(s['label'])}"
                                 for s in data["optional"])]
        return lines

    def _ports_lines(self):
        rows = self.mg.ports_status()
        up = [r for r in rows if r["level"] == "green"]
        attention = [r for r in rows if r["level"] in ("amber", "red")]
        lines = [self._system_title("ports"), "",
                 "<b>" + esc(t('{p0} up · {p1} need attention',
                                p0=len(up), p1=len(attention))) + "</b>"]
        for title, group in (
                (t('Public ports'), [r for r in rows if not r["loopback"]
                                     and r["proto"] != "udp"]),
                ("UDP", [r for r in rows if not r["loopback"]
                         and r["proto"] == "udp"]),
                (t('Loopback'), [r for r in rows if r["loopback"]])):
            if not group:
                continue
            lines += ["", f"<b>{esc(title)}</b>"]
            for r in group:
                lines.append(
                    f"{self._dot(r['level'])} <code>{esc(r['proto'])} "
                    f"{esc(r['ports'])}</code> {esc(t(r['what']))}"
                    + ("" if r["level"] == "green"
                       else f" <i>[{esc(r['mark'])}]</i>"))
        return lines

    def _system_info_lines(self, state):
        mg, data = self.mg, self.mg.system_info_data(state)
        lines = [self._system_title("system-information"), "",
                 f"<b>{esc(t('Server'))}</b>",
                 self._kv_line(t('Domain'), data["domain"], code=True),
                 self._kv_line(t('Installed version'),
                               f"{mg.DISPLAY_NAME} "
                               f"{data['version'] or t('unknown')}"),
                 self._kv_line("OS", data["os"]),
                 self._kv_line(t('Kernel'),
                               f"{data['kernel']}  {data['machine']}")]
        if data["ram_total"] is not None:
            lines.append(self._kv_line("RAM", t(
                '{p0} total · {p1} available · swap {p2}',
                p0=mg.format_bytes(data["ram_total"]),
                p1=mg.format_bytes(data["ram_available"]),
                p2=mg.format_bytes(data["swap"]))))
        a = data["accounts"]
        lines += [
            self._kv_line(t('Disk'), t(
                '{p0} used of {p1} · {p2} free',
                p0=mg.format_bytes(data["disk_used"]),
                p1=mg.format_bytes(data["disk_total"]),
                p2=mg.format_bytes(data["disk_free"]))),
            self._kv_line(t('Uptime'), data["uptime"]),
            self._kv_line(t('Load'),
                          ", ".join(f"{n:.2f}" for n in data["load"])),
            self._kv_line(t('Certificate'),
                          t('unknown') if data["cert_days"] is None
                          else t('{p0} day(s) left', p0=data["cert_days"])),
            "", f"<b>{esc(t('Accounts'))}</b>",
            esc(t('{p0} SSH · {p1} Xray · {p2} hysteria · {p3} disabled',
                  p0=a["ssh"], p1=a["xray"], p2=a["hysteria"],
                  p3=a["disabled"])),
            "", f"<b>{esc(t('Ports'))}</b>",
            self._kv_line("TCP", ", ".join(map(str, data["tcp_listening"]))
                          or t('none'), code=True),
            self._kv_line("UDP", ", ".join(map(str, data["udp_listening"]))
                          or t('none'), code=True)]
        if data["tcp_missing"]:
            lines.append("🟡 " + esc(t('TCP expected but NOT listening: '))
                         + "<code>"
                         + esc(", ".join(map(str, data["tcp_missing"])))
                         + "</code>")
        lines += [self._kv_line("Hysteria2", data["hysteria_unit"]),
                  self._kv_line("UDP 53", data["udp53_unit"]),
                  self._kv_line("DNSTT", data["dnstt_unit"]
                                + (f" · {data['dnstt_domain']}"
                                   if data["dnstt_domain"] else "")),
                  self._kv_line(t('Web panel'), data["web_url"], code=True)]
        return lines

    def _bandwidth_lines(self):
        mg, data = self.mg, self.mg.bandwidth_data()
        lines = [self._system_title("bandwidth"), ""]
        if data["totals"]:
            lines += [t("📊 Today ↓ {down} · ↑ {up}",
                        down=esc(mg.format_bytes(data["totals"][0])),
                        up=esc(mg.format_bytes(data["totals"][1]))),
                      t("📅 Month ↓ {down} · ↑ {up}",
                        down=esc(mg.format_bytes(data["totals"][2])),
                        up=esc(mg.format_bytes(data["totals"][3])))]
        else:
            lines.append("🟡 " + esc(
                t('vnstat has no data yet; it needs a little time on a fresh server')
                if data["vnstat"] else
                t('vnstat not available; interface counters since boot:')))
        if data["interfaces"]:
            lines += ["", f"<b>{esc(t('Interface'))}</b>"]
            lines += [self._kv_line(
                r["name"], f"↓ {mg.format_bytes(r['received'])}  "
                           f"↑ {mg.format_bytes(r['sent'])}")
                for r in data["interfaces"]]
        return lines

    def _speed_limit_lines(self, state):
        limit = state.get("speed_limit_mbps")
        lines = ["<b>" + esc(t('stored limit: {p0}', p0=limit or 'none')
                             + (" Mbit/s" if limit else "")) + "</b>"]
        if self.mg.default_interface():
            lines.append(self._kv_line(t('Interface'),
                                       self.mg.default_interface(),
                                       code=True))
        return lines

    def _autokill_lines(self):
        status = self.mg.autokill_status()
        if status is None:
            return ["🟡 " + esc(t(
                'no {p0} timer unit found ({p1}); the installer provides it, this command only switches it',
                p0="autokill/enforce",
                p1="vps-autoscript-enforce.timer"))]
        return [f"<b>{esc(t('Timer'))}</b>",
                f"{'🟢' if status['active'] else '⚪'} "
                f"<code>{esc(status['unit'])}</code>",
                self._kv_line(t('Status'),
                              f"{t('enabled') if status['enabled'] else t('DISABLED')}"
                              f" · {t('active') if status['active'] else t('inactive')}")]

    def _slowdns_lines(self, state):
        status = self.mg.slowdns_status(state)
        lines = [self._kv_line(
                     t('Setup script'),
                     t('present') if status["script_present"]
                     else t('absent')),
                 f"<code>{esc(status['script_path'])}</code>",
                 self._kv_line("UDP 53", t('listening')
                               if status["udp53_listening"]
                               else t('not listening'))]
        if status["units"]:
            lines += ["", f"<b>{esc(t('Units'))}</b>"]
            lines += [f"{'🟢' if value == 'active' else '⚪'} "
                      f"<code>{esc(unit)}</code> · {esc(value)}"
                      for unit, value in status["units"].items()]
        lines += ["", f"<i>{esc(t(status['note']))}</i>"]
        if status["refusal"]:
            lines += ["", "🟡 " + esc(status["refusal"])]
        return lines, status


    def _pending_system(self, tool_id, params=None):
        """A one-time in-memory confirmation token. Callback data is
        visible and replayable, so a typed domain never rides in it."""
        now = time.time()
        self._system_pending = {
            k: v for k, v in self._system_pending.items()
            if now - v[2] < 1800}
        token = secrets.token_hex(6)
        self._system_pending[token] = (tool_id, dict(params or {}), now)
        return token

    def _system_confirm(self, tool_id, params=None, extra=(), yes=None):
        mg = self.mg
        lines = [self._system_title(tool_id), "",
                 esc(t(mg.SYSTEM_TOOL_DETAILS[tool_id]))]
        lines += list(extra)
        lines += ["", f"<i>{esc(t('This runs as a detached job on the server, so a panel restart cannot stop it halfway. The result stays in System & Tools.'))}</i>"]
        token = self._pending_system(tool_id, params)
        return fit(lines), self._system_rows(
            tool_id, [btn(yes or "✅ " + t("Yes"),
                          f"st|confirm|{token}")])

    def system_job_screen(self, job_id, secret=False):
        self.refresh_language()
        record = (self.mg.secret_tool_status(job_id) if secret
                  else self.mg.system_job(job_id))
        icons = {"running": "⏳", "done": "✅", "failed": "🟡",
                 "interrupted": "🟡"}
        lines = [f"{icons.get(record['state'], '🧾')} "
                 f"<b>{esc(t(record['label']))}</b>", "",
                 self._kv_line(t('State:'), t(record["state"])),
                 self._kv_line(t('Elapsed'), f"{record['elapsed']}s")]
        if record.get("error"):
            lines += ["", "🟡 " + esc(record["error"])]
        if record.get("log_tail"):
            # A log is a log: labelled, truncated, in <pre> on purpose.
            lines += ["", f"<b>{esc(t('Result') if secret else t('Log tail'))}</b>"]
            lines += self._pre_lines(record["log_tail"][-2600:])
        kind = "secret" if secret else "job"
        return fit(lines), self._system_rows(
            record["tool"],
            [btn(t("🔄 Refresh"), f"st|{kind}|{job_id}")])

    def _start_system_job(self, tool_id, params=None):
        record = self.mg.start_system_job(tool_id, params,
                                          surface="telegram")
        if tool_id == "uninstall":
            return (fit([self._system_title(tool_id), "",
                         esc(t("Uninstalling now. This bot will stop and there will be no completion message. Root SSH and packages stay.")),
                         "",
                         f"{esc(t('Log on the server:'))} "
                         f"<code>{esc(self.mg.UNINSTALL_LOG_PATH)}</code>"]),
                    kb())
        return self.system_job_screen(record["id"])

    def _update_screen(self, previous=False):
        """A check, or the previous releases. Callback data is only the
        action and the version -- short ASCII in every language, RTL
        included; manage.py resolves and re-checks the rest."""
        mg = self.mg
        status = mg.update_status(self.state())
        marker = status["installed"]
        lines = [self._system_title("update-script"), "",
                 f"{esc(t('Installed version'))}: "
                 f"<b>{esc(marker['version'] if marker else t('unknown'))}</b>",
                 "", esc(mg.update_status_message(status))]
        rows = []
        if status["state"] != "error" and previous:
            if status["previous"]:
                lines += ["", "🟡 " + esc(mg.rollback_warning())]
                rows = [[btn(f"{mg.release_action_label('rollback', e['version'])} · {e['released']}",
                             f"st|update-script|rollback|{e['version']}")]
                        for e in reversed(status["previous"])]
            else:
                lines += ["", esc(t('No previous versions are available.'))]
        elif status["state"] != "error":
            rows = [[btn(f"{offer['label']} · {offer['released']}",
                         f"st|update-script|{offer['action']}|"
                         f"{offer['version']}")]
                    for offer in mg.update_actions(status)]
            rows.append([btn("↩️ " + t("Previous versions"),
                             "st|update-script|previous")])
        return fit(lines), self._system_rows("update-script", *rows)

    def system_tool_screen(self, tool_id, notice=None):
        mg, state = self.mg, self.state()
        if tool_id == "service-status":
            return fit(self._service_status_lines(state)), self._system_rows(
                tool_id, [btn(t("🔄 Refresh"), "st|service-status")])
        if tool_id == "ports":
            return self.ports_screen()
        if tool_id == "system-information":
            return fit(self._system_info_lines(state)), self._system_rows(
                tool_id, [btn(t("🔄 Refresh"), "st|system-information")])
        if tool_id == "bandwidth":
            return fit(self._bandwidth_lines()), self._system_rows(
                tool_id, [btn(t("🔄 Refresh"), "st|bandwidth")])
        if tool_id == "speedtest":
            return self.speedtest_screen()
        if tool_id == "speedtest-history":
            return self.speedtest_history_screen()
        if tool_id == "quic-block":
            return self.quic_screen(notice)
        if tool_id == "change-domain":
            lines = [self._system_title(tool_id), "",
                     f"{esc(t('Current domain:'))} <b>{esc(state['domain'])}</b>", "",
                     esc(t(mg.SYSTEM_TOOL_DETAILS[tool_id]))]
            return fit(lines), self._system_rows(
                tool_id, [btn("🌐 " + t("Enter the new domain"), "st|change-domain|form")])
        if tool_id in ("fix-tls-certificate", "renew-tls-certificate"):
            days = mg._cert_days()
            icon = ("⚪" if days is None else
                    "🟢" if days > 14 else "🟡" if days >= 0 else "🔴")
            return self._system_confirm(tool_id, extra=[
                "", self._kv_line(t('Domain'), state["domain"], code=True),
                f"{icon} " + self._kv_line(
                    t("Certificate"),
                    t("unknown") if days is None
                    else t("{p0} day(s) left", p0=days))])
        if tool_id == "cloudflare-dns":
            lines = [self._system_title(tool_id), "",
                     f"{esc(t('Record:'))} <b>{esc(state['domain'])}</b> "
                     f"A, {esc(t('DNS only'))}",
                     "", esc(t(mg.SYSTEM_TOOL_DETAILS[tool_id])), "",
                     "🟡 <i>" + esc(t("The token transits Telegram. Your message is deleted as soon as it arrives, but deletion does not un-send it from Telegram's servers, so a scoped, short-lived token is the honest choice.")) + "</i>"]
            return fit(lines), self._system_rows(
                tool_id, [btn("🔑 " + t("Enter the token"), "st|cloudflare-dns|form")])
        if tool_id in ("restart-services", "clear-cache", "clear-logs"):
            extra = (["", f"<i>{esc(t('The bot itself stays up.'))}</i>"]
                     if tool_id == "restart-services" else [])
            return self._system_confirm(tool_id, extra=extra)
        if tool_id == "speed-limit":
            lines = [self._system_title(tool_id)]
            if notice:
                lines += ["", notice]
            lines += [""] + self._speed_limit_lines(state)
            lines += ["", f"<i>{esc(t(mg.SYSTEM_TOOL_DETAILS[tool_id]))}</i>"]
            return fit(lines), self._system_rows(
                tool_id, [btn("🐢 " + t("Set a limit"), "st|speed-limit|form"),
                 btn("🚀 " + t("Clear"), "st|speed-limit|clear")])
        if tool_id == "autokill-multi-login":
            lines = [self._system_title(tool_id)]
            if notice:
                lines += ["", notice]
            lines += [""] + self._autokill_lines()
            lines += ["", f"<i>{esc(t(mg.AUTOKILL_NOTE))}</i>"]
            return fit(lines), self._system_rows(
                tool_id, [btn("🟢 " + t("Enable"), "st|autokill-multi-login|enable"),
                 btn("🔴 " + t("Disable"), "st|autokill-multi-login|disable")])
        if tool_id == "slowdns":
            styled, status = self._slowdns_lines(state)
            lines = [self._system_title(tool_id), ""] + styled
            rows = ([[btn("🛠 " + t("Setup"), "st|slowdns|setup")]]
                    if status["setup_possible"] else [])
            return fit(lines), self._system_rows(tool_id, *rows)
        if tool_id == "update-script":
            # Nothing is fetched here: the marker and two buttons.
            marker = mg.installed_version()
            lines = [self._system_title(tool_id), "",
                     f"{esc(t('Installed version'))}: "
                     f"<b>{esc(marker['version'] if marker else t('unknown'))}</b>",
                     "", esc(t(mg.SYSTEM_TOOL_DETAILS[tool_id]))]
            return fit(lines), self._system_rows(
                tool_id, [btn("⬇️ " + t("Check for updates"),
                     "st|update-script|check")],
                [btn("↩️ " + t("Previous versions"),
                     "st|update-script|previous")])
        if tool_id == "uninstall":
            lines = [self._system_title(tool_id), "",
                     "🟡 " + esc(t(mg.SYSTEM_TOOL_DETAILS[tool_id])), "",
                     f"<b>{esc(t('This bot will stop. There will be no completion message.'))}</b>",
                     f"{esc(t('Log afterwards:'))} "
                     f"<code>{esc(mg.UNINSTALL_LOG_PATH)}"
                     f"</code>"]
            return fit(lines), self._system_rows(
                tool_id, [btn("💾 " + t("Backup first"), "backup")],
                [btn("🗑 " + t("Uninstall") + "…", "st|uninstall|form")])
        raise ValueError(t("that button is out of date — tap /menu"))

    def _system_flow(self, tool_id, step, data=None, secret=False):
        return {"type": "system", "proto": None, "tool": tool_id,
                "step": step, "data": dict(data or {}), "secret": secret}

    def _system_flow_screen(self, flow, error=None):
        tool_id, step = flow["tool"], flow["step"]
        # RUN and DELETE stay the exact English words the backend
        # checks; the sentence around them is in the panel language.
        prompts = {
            "domain": f"🌐 {esc(t('New domain'))}?\n"
                      f"<i>{esc(t('Its A record must already point at this server.'))}</i>",
            "token": f"🔑 {esc(t('Cloudflare API token (Zone DNS edit)'))}?\n"
                     f"<i>{esc(t('Your message is deleted after you send it. The token is never stored or logged.'))}</i>",
            "mbps": f"🐢 {esc(t('Mbit/s, each way, whole interface?'))}\n"
                    f"<i>{esc(t('e.g. 50'))}</i>",
            "ns": f"📡 {esc(t('Delegated NS subdomain'))}?\n"
                  f"<i>{esc(t('DNS delegation is yours to create; this cannot create those records.'))}</i>",
            "password": f"🔑 {esc(t('iodine password'))}?\n"
                        f"<i>{esc(t('1–32 characters of A-Za-z0-9._- · your message is deleted after you send it.'))}</i>",
            "run": t("Type <b>RUN</b> to install that exact file, or "
                     "anything else to cancel."),
            "rollback": t("Type <b>ROLLBACK</b> to install that exact "
                          "file, or anything else to cancel."),
            "delete": t("Type <b>DELETE</b> to go ahead, or anything "
                        "else to cancel."),
            "port": f"🔌 {esc(t('Port number (1-65535)'))}?",
        }
        lines = [self._system_title(tool_id), ""]
        if flow["data"].get("heading"):
            lines += [flow["data"]["heading"], ""]
        if error:
            lines += [f"🟡 {esc(error)}", ""]
        lines.append(prompts[step])
        return fit(lines), self._system_rows(tool_id)

    def _advance_system_flow(self, flow, text):
        mg, tool_id, step = self.mg, flow["tool"], flow["step"]
        try:
            if step == "port":
                with mg.system_mutation_lock():
                    _r, out = self._capture(
                        mg.change_ports, flow["data"]["action"], text)
                return self.ports_screen(f"✅ {esc(out.strip())}"), True
            if step == "domain":
                old = mg.check_new_domain(self.state(), text)
                extra = ["", f"<b>{esc(old)}</b> → <b>{esc(text)}</b>"]
                url = getattr(mg, "_web_panel_url", None)
                if url:
                    extra.append(f"{esc(t('New web panel:'))} "
                                 f"<code>{esc(url({'domain': text}))}</code>"
                                 f" · {esc(t('web sessions will end'))}")
                return self._system_confirm(
                    tool_id, {"domain": text}, extra), True
            if step == "token":
                if not text:
                    raise ValueError(t("no Cloudflare token given"))
                record = mg.start_secret_tool(
                    tool_id,
                    lambda token=text: mg.cloudflare_dns(
                        mg.load_state(), token=token, quiet=True))
                return self.system_job_screen(record["id"], secret=True), True
            if step == "mbps":
                try:
                    rate = float(text)
                except ValueError:
                    raise ValueError(t("Mbit/s must be a number"))
                with mg.system_mutation_lock():
                    _r, out = self._capture(mg.limit_speed, self.state(),
                                            "set", rate)
                return self.system_tool_screen(
                    tool_id, f"✅ {esc(out.strip())}"), True
            if step == "ns":
                if not mg.DOMAIN_RE.match(text):
                    raise ValueError(t("that does not look like a domain: {domain}", domain=text))
                flow["data"]["ns"] = text
                flow["step"], flow["secret"] = "password", True
                return self._system_flow_screen(flow), False
            if step == "password":
                ns = flow["data"]["ns"]
                record = mg.start_secret_tool(
                    tool_id,
                    lambda password=text: mg.slowdns(
                        mg.load_state(), "setup", ns=ns, password=password))
                return self.system_job_screen(record["id"], secret=True), True
            if step in ("run", "rollback"):
                # Exact English words; the sentence around them is not.
                if text != ("ROLLBACK" if step == "rollback" else "RUN"):
                    return self.system_group_screen(
                        self.mg.system_tool_group(tool_id)[0],
                        "✖️ " + esc(t("Rollback cancelled; the download was not run.")
                                    if step == "rollback" else
                                    t("Update cancelled; the download was not run."))), True
                return self._start_system_job(
                    tool_id, {"sha256": flow["data"]["sha256"]}), True
            if step == "delete":
                if text != "DELETE":
                    return self.system_group_screen(
                        self.mg.system_tool_group(tool_id)[0],
                        "✖️ " + esc(t("Uninstall cancelled."))), True
                return self._start_system_job(tool_id), True
        except Exception as exc:
            # A job refusal or a bad secret is not a step to re-ask with
            # the secret still in hand; validation errors are.
            if step in ("token", "password", "run", "rollback", "delete"):
                raise
            return self._system_flow_screen(flow, str(exc)), False
        raise ValueError(t("that button is out of date — tap /menu"))

    def _system_back(self, data=None, flow=None):
        """The exact group callback an error should go back to, or None."""
        tools = {"ports": "ports", "quic": "quic-block",
                 "speedtest": "speedtest"}
        try:
            if flow and flow.get("type") == "system":
                return (f"st|g|"
                        f"{self.mg.system_tool_group(flow['tool'])[0]}")
            parts = str(data or "").split("|")
            if parts[0] in tools:
                tool = tools[parts[0]]
                return f"st|g|{self.mg.system_tool_group(tool)[0]}"
            if parts[0] == "system":
                return "system"
            if parts[0] != "st" or len(parts) < 2:
                return None
            if parts[1] == "g":
                return (f"st|g|{parts[2]}" if len(parts) > 2
                        and parts[2] in ("1", "2", "3", "4") else "system")
            if parts[1] in ("job", "secret", "confirm"):
                return "system"
            return f"st|g|{self.mg.system_tool_group(parts[1])[0]}"
        except Exception:
            return "system" if str(data or "").startswith("st|") else None

    def _system_callback(self, parts):
        """(screen, flow-or-None, clear-flow) for st|… callbacks."""
        mg = self.mg
        if len(parts) < 2:
            return self.system_tools_screen(), None, False
        what = parts[1]
        if what == "g":
            # An old or hand-typed group button lands on the index.
            if len(parts) > 2 and parts[2] in ("1", "2", "3", "4"):
                return self.system_group_screen(int(parts[2])), None, True
            return self.system_tools_screen(), None, True
        if what in ("job", "secret") and len(parts) > 2:
            return (self.system_job_screen(parts[2],
                                           secret=what == "secret"),
                    None, False)
        if what == "confirm" and len(parts) > 2:
            pending = self._system_pending.pop(parts[2], None)
            if not pending or time.time() - pending[2] > 1800:
                raise ValueError(t("that confirmation has expired — open System & Tools again"))
            return self._start_system_job(pending[0], pending[1]), None, True
        tool_id = what
        mg.system_tool(tool_id)       # whitelist, from the registry
        sub = parts[2] if len(parts) > 2 else None
        if sub is None:
            return self.system_tool_screen(tool_id), None, False
        if tool_id == "ports" and sub == "view":
            return self._ports_view_screen(), None, False
        if tool_id == "ports" and sub == "open-all":
            with mg.system_mutation_lock():
                _r, out = self._capture(mg.change_ports, "open-all")
            return self.ports_screen(f"✅ {esc(out.strip())}"), None, True
        if tool_id == "ports" and sub == "close-all":
            label = dict(mg.PORTS_OPTIONS)["close-all"]
            screen = (fit([self._system_title(tool_id), "",
                           f"<b>{esc(t(label))}</b>", "",
                           "🟡 " + esc(t(mg.PORTS_CLOSE_ALL_WARNING))]),
                      kb([btn("✅ " + t("Yes"), "st|ports|close-allyes")],
                         [btn(t("⬅️ Back"), "st|ports"),
                          btn(t("⚡ Main menu"), "menu")]))
            return screen, None, False
        if tool_id == "ports" and sub == "close-allyes":
            with mg.system_mutation_lock():
                _r, out = self._capture(mg.change_ports, "close-all")
            return self.ports_screen(f"✅ {esc(out.strip())}"), None, True
        if tool_id == "ports" and sub in ("open", "close"):
            label = dict(mg.PORTS_OPTIONS)[sub]
            flow = self._system_flow(
                tool_id, "port",
                {"action": sub, "heading": f"<b>{esc(t(label))}</b>"})
            return self._system_flow_screen(flow), flow, False
        if tool_id == "change-domain" and sub == "form":
            flow = self._system_flow(tool_id, "domain")
            return self._system_flow_screen(flow), flow, False
        if tool_id == "cloudflare-dns" and sub == "form":
            flow = self._system_flow(tool_id, "token", secret=True)
            return self._system_flow_screen(flow), flow, False
        if tool_id == "speed-limit" and sub == "form":
            flow = self._system_flow(tool_id, "mbps")
            return self._system_flow_screen(flow), flow, False
        if tool_id == "speed-limit" and sub == "clear":
            screen = (fit([self._system_title(tool_id), "",
                           esc(t("Clear the whole-interface speed limit?"))]),
                      self._system_rows(tool_id, [btn(
                          "✅ " + t("Yes"), "st|speed-limit|clearyes")]))
            return screen, None, False
        if tool_id == "speed-limit" and sub == "clearyes":
            with mg.system_mutation_lock():
                _r, out = self._capture(mg.limit_speed, self.state(),
                                        "clear")
            return (self.system_tool_screen(tool_id,
                                            f"✅ {esc(out.strip())}"),
                    None, True)
        if tool_id == "autokill-multi-login" and sub == "disable":
            screen = (fit([self._system_title(tool_id), "",
                           esc(t(mg.AUTOKILL_NOTE)), "",
                           f"<b>{esc(t('Disable the whole enforce timer?'))}</b>"]),
                      self._system_rows(tool_id, [btn(
                          "✅ " + t("Yes"),
                          "st|autokill-multi-login|disableyes")]))
            return screen, None, False
        if tool_id == "autokill-multi-login" and sub in ("enable",
                                                         "disableyes"):
            action = "enable" if sub == "enable" else "disable"
            with mg.system_mutation_lock():
                _r, out = self._capture(mg.autokill_settings, action)
            return (self.system_tool_screen(tool_id,
                                            f"✅ {esc(out.strip())}"),
                    None, True)
        if tool_id == "slowdns" and sub == "setup":
            status = mg.slowdns_status(self.state())
            if not status["setup_possible"]:
                # The same refusal the terminal gives, from the backend.
                return (fit([self._system_title(tool_id), "",
                             f"🟡 {esc(status['refusal'])}"]),
                        self._system_rows(tool_id)), None, False
            flow = self._system_flow(tool_id, "ns")
            return self._system_flow_screen(flow), flow, False
        if tool_id == "update-script" and sub in ("check", "previous"):
            return self._update_screen(previous=sub == "previous"), None, False
        if tool_id == "update-script" and sub in ("update", "repair",
                                                  "rollback") \
                and len(parts) > 3:
            # A version and an action only; the hash stays server-side
            # in the flow, never in callback data.
            info = mg.download_release(parts[3], sub, self.state())
            heading = (f"<b>{esc(mg.release_action_label(sub, info['version']))}</b>\n"
                       f"{esc(t('Downloaded'))} "
                       f"<code>{esc(info['url'])}</code>\n"
                       f"{esc(t('{p0} bytes · SHA-256', p0=info['bytes']))}\n"
                       f"<code>{esc(info['sha256'])}</code>\n"
                       + (esc(mg.rollback_warning()) + "\n"
                          if sub == "rollback" else "")
                       + f"<i>{esc(t('Nothing has run. Installing reruns the installer, keeps accounts, restarts most services, and this bot goes quiet at the end before returning on the new code.'))}</i>")
            flow = self._system_flow(
                tool_id, "rollback" if sub == "rollback" else "run",
                {"sha256": info["sha256"], "heading": heading})
            return self._system_flow_screen(flow), flow, False
        if tool_id == "uninstall" and sub == "form":
            flow = self._system_flow(tool_id, "delete")
            return self._system_flow_screen(flow), flow, False
        raise ValueError(t("that button is out of date — tap /menu"))

    # -- Ookla Speedtest ---------------------------------------------------
    # manage.run_speedtest(progress=None) -> dict (ManageError on
    # concurrent run, timeout or CLI failure), calling progress with
    # a live snapshot dict per event when given one; an older manage.py
    # without the keyword is called plain. speedtest_history() -> up to 20 result
    # dicts, newest first (last_speedtest() alone on an older core).
    # The run itself is started by the Telegram layer below, in a
    # thread, because only it knows which message to edit afterwards.

    def _speedtest_last(self):
        """(result-or-None, error-or-None). A missing API or an unreadable
        cache must never take the history screen down with it."""
        fn = getattr(self.mg, "last_speedtest", None)
        if fn is None:
            return None, None
        try:
            result = fn()
        except Exception as exc:
            return None, str(exc) or exc.__class__.__name__
        return (result if isinstance(result, dict) and result else None), None

    def _speedtest_history(self):
        """(results newest first, error-or-None), at most 20.

        manage.speedtest_history() when it exists; an older manage.py
        falls back to just the cached last result, if any."""
        fn = getattr(self.mg, "speedtest_history", None)
        if fn is None:
            last, error = self._speedtest_last()
            return ([last] if last else []), error
        try:
            rows = fn()
        except Exception as exc:
            return [], str(exc) or exc.__class__.__name__
        if not isinstance(rows, (list, tuple)):
            return [], None
        return [r for r in rows if isinstance(r, dict) and r][:20], None

    def claim_speedtest(self):
        with self._speedtest_guard:
            if self._speedtest_running:
                return False
            self._speedtest_running = True
            return True

    def release_speedtest(self):
        with self._speedtest_guard:
            self._speedtest_running = False

    def do_speedtest(self, progress=None):
        """The blocking run, for the worker thread only. Called direct,
        never through _quiet(): redirect_stdout is process-wide, so
        capturing a 30-second run would swallow the whole bot's output
        and race every other handler."""
        fn = getattr(self.mg, "run_speedtest", None)
        if fn is None:
            raise RuntimeError(t("manage.py on this server has no Ookla "
                                 "Speedtest yet — update the script first"))
        result = (fn(progress=progress)
                  if progress is not None and _st_accepts_progress(fn)
                  else fn())
        if not isinstance(result, dict) or not result:
            raise RuntimeError(t("Speedtest finished but returned no result"))
        return result

    def _speedtest_lines(self, result):
        down = _st_number(result.get("download_mbps"))
        up = _st_number(result.get("upload_mbps"))
        loss = _st_number(result.get("packet_loss"))
        lines = [
            t("⬇️ <b>{speed}</b> Mbps  download", speed=_st_mbps(down)),
            f"<code>{bar(math.log10(down) / 4 if down and down > 1 else 0, 16)}</code>",
            t("⬆️ <b>{speed}</b> Mbps  upload", speed=_st_mbps(up)),
            f"<code>{bar(math.log10(up) / 4 if up and up > 1 else 0, 16)}</code>",
            t("<i>log bars · 10 · 100 · 1,000 · 10,000 Mbps</i>"),
            "",
            t("🏓 Ping <b>{ping} ms</b> · jitter {jitter} ms",
              ping=_st_ms(result.get("ping_ms")),
              jitter=_st_ms(result.get("jitter_ms"))),
            (t("📉 Packet loss — <i>not reported</i>") if loss is None
             else t("📉 Packet loss <b>{loss}%</b>", loss=f"{loss:.2f}")),
            "",
        ]
        server = str(result.get("server_name") or "").strip()
        place = ", ".join(str(result.get(k) or "").strip()
                          for k in ("server_location", "server_country")
                          if str(result.get(k) or "").strip())
        if server or place:
            name = esc(server) if server else t("Speedtest server")
            lines.append(t("🖥 <b>{server}</b> · {place}", server=name,
                           place=esc(place)) if place
                         else t("🖥 <b>{server}</b>", server=name))
        if result.get("server_id") is not None:
            lines.append(t("    <i>server {server_id}</i>",
                           server_id=esc(result["server_id"])))
        if str(result.get("isp") or "").strip():
            lines.append(t("🌐 ISP {isp}",
                           isp=esc(str(result["isp"]).strip())))
        used = []
        for label, key in (("↓", "download_bytes"), ("↑", "upload_bytes")):
            size = _st_number(result.get(key))
            if size is not None:
                used.append(f"{label} {esc(self.mg.format_bytes(size))}")
        if used:
            lines.append(t("📦 Data used {used}", used=" · ".join(used)))
        lines.append(f"🕐 {esc(_st_time(result.get('timestamp')))}")
        url = _st_url(result.get("result_url"))
        if url:
            lines += ["", f'🔗 <a href="{html.escape(url, quote=True)}">'
                      f"{esc(url)}</a>"]
        return lines

    def speedtest_screen(self, result=None, fresh=False):
        """A clean Start screen, or the just-measured card after a run.

        Deliberately no last result here, ever: opening Speedtest is a
        blank test page until Start is tapped, and earlier tests live
        only behind History. Tapping Speedtest never burns bandwidth
        by itself."""
        self.refresh_language()
        available = getattr(self.mg, "run_speedtest", None) is not None
        lines = [self._system_title("speedtest", "🚀")]
        if fresh and result:
            lines += [t("<i>just measured</i>"), ""]
            lines += self._speedtest_lines(result)
        else:
            result = None
            lines += ["",
                      t("⬇️ <b>0</b> Mbps  download"),
                      t("⬆️ <b>0</b> Mbps  upload"),
                      t("🏓 Ping <b>— ms</b>"),
                      "",
                      t("<i>Ready. Start runs a fresh test on this server "
                        "— ping, download, then upload, about 30 seconds, "
                        "with live numbers. Earlier tests are in "
                        "History.</i>")]
        if not available:
            lines += ["", t("🟡 manage.py on this server has no Ookla "
                            "Speedtest yet — update the script first.")]
        lines += ["", f"<i>{esc(_speedtest_terms())}</i>"]
        rows = []
        url = _st_url((result or {}).get("result_url"))
        if url:
            rows.append([{"text": t("🔗 Ookla result"), "url": url}])
        if available:
            rows.append([btn(t("🔄 Run again") if result
                             else t("▶️ Start Speedtest"), "speedtest|run")])
        rows.append([btn("🕘 7. " + t("Speedtest history"), "speedtest|history|0")])
        return fit(lines), self._system_rows("speedtest", *rows)

    def speedtest_history_screen(self, page=0):
        """Earlier tests, newest first, ten a page (20 kept)."""
        self.refresh_language()
        rows, error = self._speedtest_history()
        per = 10
        pages = max(1, (len(rows) + per - 1) // per)
        page = max(0, min(int(page or 0), pages - 1))
        lines = [self._system_title("speedtest-history", "🕘"),
                 (t("<i>{count} test(s), newest first · page "
                    "{page}/{pages}</i>", count=len(rows), page=page + 1,
                    pages=pages) if pages > 1
                  else t("<i>{count} test(s), newest first</i>",
                         count=len(rows))), ""]
        if error:
            lines.append(t("🟡 The history could not be read: {error}",
                           error=esc(error)))
        elif not rows:
            lines.append(t("<i>No tests yet on this server.</i>"))
        for index, result in enumerate(rows[page * per:(page + 1) * per],
                                       page * per + 1):
            server = str(result.get("server_name") or "").strip()[:80]
            place = ", ".join(
                str(result.get(k) or "").strip()[:60]
                for k in ("server_location", "server_country")
                if str(result.get(k) or "").strip())
            lines.append(f"<b>{index}. "
                         f"{esc(_st_time(result.get('timestamp')))}</b>")
            lines.append(t("⬇️ <b>{down}</b> · ⬆️ <b>{up}</b> Mbps · "
                           "🏓 {ping} ms",
                           down=_st_mbps(result.get("download_mbps")),
                           up=_st_mbps(result.get("upload_mbps")),
                           ping=_st_ms(result.get("ping_ms"))))
            detail = "🖥 " + (esc(server) if server
                              else t("Speedtest server"))
            if place:
                detail += f" · {esc(place)}"
            url = _st_url(result.get("result_url"))
            if url:
                detail += (f' · 🔗 <a href="'
                           f'{html.escape(url, quote=True)}">Ookla</a>')
            lines += [detail, ""]
        nav = []
        if page > 0:
            nav.append(btn(t("⬅️ Newer"), f"speedtest|history|{page - 1}"))
        if page + 1 < pages:
            nav.append(btn(t("Older ➡️"), f"speedtest|history|{page + 1}"))
        buttons = [nav] if nav else []
        if getattr(self.mg, "run_speedtest", None) is not None:
            buttons.append([btn(t("▶️ Start Speedtest"), "speedtest|run")])
        buttons.append([btn(t("🚀 Speedtest"), "speedtest")])
        return fit(lines), self._system_rows("speedtest-history", *buttons)

    def speedtest_running_screen(self):
        # No buttons on purpose: this message is edited into the result,
        # so navigating it away would have the result overwrite a menu.
        # The bot itself stays responsive — the run is in a thread.
        self.refresh_language()
        return (t("🚀 <b>Running Ookla Speedtest…</b>\n\n"
                  "⏳ About 30 seconds — ping, download, then upload "
                  "(the first run also installs the CLI).\n"
                  "<i>This message becomes the result. The bot stays "
                  "responsive meanwhile; /menu opens a fresh panel.</i>"),
                kb())

    def speedtest_live_screen(self, snapshot):
        """The live card for one progress snapshot. Same shape every
        phase -- placeholders included -- so the message edits in place
        without jumping around. No buttons, for the running screen's
        reason: this message is edited into the final result."""
        self.refresh_language()
        snap = _st_snapshot(snapshot) or _st_snapshot({"phase": "starting"})
        icon = SPEEDTEST_PHASES[snap["phase"]]
        label = _st_phase_label(snap["phase"])
        fraction = (snap["overall"] if snap["overall"] is not None
                    else snap["progress"])
        scope = (t("overall") if snap["overall"] is not None
                 else label if fraction is not None else t("working"))
        percent = ("—" if fraction is None
                   else f"{fraction * 100:.0f}%")
        lines = [t("🚀 <b>Ookla Speedtest</b>  <i>live</i>"), "",
                 f"{icon} <b>{label}</b>",
                 f"{_st_emoji_bar(fraction)}  <b>{percent}</b> "
                 f"<i>{scope}</i>", ""]
        place = ", ".join(snap[k] for k in ("server_location",
                                            "server_country") if snap[k])
        if snap["server_name"] or place:
            name = (esc(snap["server_name"]) if snap["server_name"]
                    else t("Speedtest server"))
            lines.append(t("🖥 <b>{server}</b> · {place}", server=name,
                           place=esc(place)) if place
                         else t("🖥 <b>{server}</b>", server=name))
        else:
            lines.append(t("🖥 <i>Finding the nearest Ookla server…</i>"))
        if snap["isp"]:
            lines.append(t("🌐 ISP {isp}", isp=esc(snap["isp"])))
        lines += [
            t("🏓 Ping <b>{ping} ms</b> · jitter {jitter} ms",
              ping=_st_ms(snap["ping_ms"]), jitter=_st_ms(snap["jitter_ms"])),
            t("⬇️ <b>{speed}</b> Mbps  download",
              speed=_st_mbps(snap["download_mbps"])),
            t("⬆️ <b>{speed}</b> Mbps  upload",
              speed=_st_mbps(snap["upload_mbps"])),
            t("⏱ {seconds}s elapsed",
              seconds=f"{snap['elapsed_s']:.0f}"),
            "",
            t("<i>Live numbers, updated every couple of seconds — this "
              "message becomes the final result. The bot stays responsive "
              "meanwhile; /menu opens a fresh panel.</i>"),
        ]
        return fit(lines), kb()

    def speedtest_error_screen(self, message):
        self.refresh_language()
        if _st_concurrent(message):
            body = t("⏳ <b>A Speedtest is already running</b>\n\n"
                     "One at a time — terminal, web panel and here share "
                     "the same lock. Give it about 30 seconds, then look "
                     "again: the result lands in History.")
        else:
            body = t("🟡 <b>Speedtest did not finish</b>\n\n{error}\n\n"
                     "<i>No result was cached from this attempt; "
                     "the previous one, if any, is untouched.</i>",
                     error=esc(message))
        return (body, self._system_rows(
            "speedtest", [btn(t("🚀 Speedtest"), "speedtest")]))

    # -- online / expired --------------------------------------------------

    def online_lines(self, state, proto=None):
        mg = self.mg
        lines = []
        kind = PROTOCOLS[proto][1] if proto else None
        many_ips = False
        if kind in (None, "vmess", "vless", "trojan", "shadowsocks"):
            seen = mg.parse_access_log(mg.read_access_log_tail())
            for acct in state["xray"]:
                if not mg.is_active(acct) or (kind and
                                             acct["protocol"] != kind):
                    continue
                ips = mg.online_ips(acct, seen)
                if ips:
                    many_ips = many_ips or len(ips) > 1
                    lines.append(t(
                        "🟢 <b>{protocol}</b> <code>{name}</code> — "
                        "{ips} IP(s), {networks} network(s) with open "
                        "connections\n    <code>{addresses}</code>",
                        protocol=esc(TITLES[acct["protocol"]]),
                        name=esc(acct["name"]), ips=len(ips),
                        networks=len(mg.ip_limit_clusters(ips)),
                        addresses=esc(", ".join(sorted(ips)))))
        if kind in (None, "hysteria"):
            devices = mg._hysteria_devices(state)
            if devices is None and state.get("hysteria"):
                lines.append(t("🟡 <b>Hysteria2</b> — stats API not "
                               "answering"))
            for acct in state.get("hysteria", []):
                count = (devices or {}).get(acct["name"], 0)
                if count and mg.is_active(acct):
                    lines.append(t("🟢 <b>Hysteria2</b> <code>{name}</code>"
                                   " — {count} device(s)",
                                   name=esc(acct["name"]), count=count))
        if kind in (None, "ssh"):
            sessions = mg.ssh_sessions()
            if proto == "dnstt":
                # OpenSSH only: a Dropbear or OpenVPN session can
                # never be a DNSTT one. The screen says public
                # 22/2222 is included, route not separated.
                sessions = mg._openssh_sessions(sessions)
            for acct in state["ssh"]:
                mine = sessions.get(acct["name"], ())
                if mine:
                    routes = ("OpenSSH" if proto == "dnstt" else
                              ", ".join(sorted({c for _p, _s, c in mine})))
                    lines.append(t("🟢 <b>SSH</b> <code>{name}</code> — "
                                   "{count} session(s) ({routes})",
                                   name=esc(acct["name"]), count=len(mine),
                                   routes=esc(routes)))
            for c in (() if proto == "dnstt"
                      else mg.openvpn_clients_detailed()):
                lines.append(
                    f"🟢 <b>OpenVPN</b> <code>{esc(c['user'])}</code>"
                    f" — <code>{esc(c.get('real') or '—')}</code> "
                    f"({esc((c.get('proto') or '').upper())}, "
                    f"{esc(mg.format_bytes(int(c.get('bytes_received') or 0) + int(c.get('bytes_sent') or 0)))})")
            for row in (() if proto == "dnstt" else mg.socks_live()):
                lines.append(
                    f"🟢 <b>{esc(row.get('route','socks5').upper())}</b> <code>{esc(row['user'])}</code>"
                    f" — <code>{esc(row['ip'])}</code> "
                    f"({esc(mg.socks_row_label(row))})")
        if many_ips:
            # CGNAT_NOTE is manage.py's wording, already global-language.
            lines += ["", f"<i>{esc(mg.CGNAT_NOTE)}.</i>"]
        return lines

    def online_screen(self, proto=None):
        state = self.state()
        body = self.online_lines(state, proto)
        title = (f"👥 <b>{esc(TITLES[proto])}</b>" if proto
                 else t("👥 <b>Online now</b>"))
        lines = [title, ""] + (body or [t("<i>Nobody online.</i>")])
        if proto == "dnstt":
            lines += ["", f"<i>{esc(t(self.mg.DNSTT_SHARED_NOTE))}.</i>"]
        back = f"p|{proto}" if proto else "menu"
        return fit(lines), kb([btn(t("🔄 Refresh"),
                                   f"refresh|online|{proto}" if proto
                                   else "refresh|online")],
                              [btn(t("⬅️ Back"), back)])

    def expired_screen(self, proto=None):
        mg, state = self.mg, self.state()
        today = datetime.date.today()
        pools = ([(proto, self.accounts(state, proto))] if proto else
                 [("ssh", state["ssh"])]
                 + [(a["protocol"], [a]) for a in state["xray"]]
                 + [("hysteria", state.get("hysteria", []))])
        rows = []
        for label, pool in pools:
            for acct in pool:
                expiry = datetime.date.fromisoformat(acct["expiry"])
                days = (expiry - today).days
                if days < 0:
                    rows.append(t("🔴 <b>{protocol}</b> <code>{name}</code>"
                                  " — expired {expiry}",
                                  protocol=esc(TITLES[label]),
                                  name=esc(acct["name"]),
                                  expiry=esc(acct["expiry"])))
                elif days <= 3:
                    rows.append(t("🟡 <b>{protocol}</b> <code>{name}</code>"
                                  " — {days} day(s) left",
                                  protocol=esc(TITLES[label]),
                                  name=esc(acct["name"]), days=days))
        lines = [t("⏰ <b>Expired &amp; expiring</b>"), ""] + (
            rows or [t("<i>Nothing expired, nothing expiring within "
                       "3 days.</i>")])
        return fit(lines), kb([btn(t("⬅️ Back"),
                                   f"p|{proto}" if proto else "menu")])

    # -- protocol menus and lists ------------------------------------------

    def proto_menu(self, proto):
        state = self.state()
        label = PROTOCOLS[proto][0]
        count = len(self.accounts(state, proto))
        lines = [f"{label.split(' ')[0]} <b>{esc(TITLES[proto])}</b>",
                 f"<i>{esc(_proto_note(proto))}</i>", "",
                 (t("👥 {count} account(s) · shared SSH accounts",
                    count=count) if proto in ("dnstt", "openvpn")
                  else t("👥 {count} account(s)", count=count))]
        if proto == "dnstt":
            info = state.get("dnstt", {})
            lines.append("🟢 <code>" + esc(info["domain"]) + "</code>"
                         if info.get("enabled") and info.get("domain")
                         else t("⚪ Not enabled yet"))
        rows = []
        if proto == "dnstt":
            rows.append([btn(t("🛰 Setup DNSTT"), "dnstt|setup")]
                        if not state.get("dnstt", {}).get("enabled")
                        else [btn(t("🛰 Reconfigure"), "dnstt|setup"),
                              btn(t("🔄 Restart"), "dnstt|restart")])
        rows += [
            [btn(t("➕ Create"), f"create|{proto}"),
             btn(t("🎁 Trial"), f"trial|{proto}")],
            [btn(t("🗂 Accounts"), f"list|{proto}|0|show"),
             btn(t("👥 Check login"), f"online|{proto}")],
            [btn(t("♻️ Renew"), f"list|{proto}|0|renew"),
             btn(t("🗑 Delete"), f"list|{proto}|0|delete")],
            [btn(t("📊 Set quota / limit"), f"list|{proto}|0|limits"),
             btn(t("⏰ Expired"), f"expired|{proto}")],
        ]
        if proto == "dnstt":
            rows.append([btn(t("📡 Status & records"), "dnstt")])
            rows.append([btn(f"📏 {t('DNSTT MTU')} · "
                             f"{self.mg.dnstt_mtu(state)}", "dnstt|mtu")])
            if state.get("dnstt", {}).get("enabled"):
                rows.append([btn(t("⏻ Disable DNSTT"), "dnstt|disable")])
        if proto == "openvpn":
            rows.append([btn(t("⬇️ Client files"), "ovpnfiles")])
        if proto == "ssh":
            rows.append([btn(
                f"🔐 {self.mg._db_t('Dropbear version')} · "
                f"{self.mg.dropbear_choice()}", "dropbear")])
        rows.append([btn(t("⬅️ Main menu"), "menu")])
        return fit(lines), kb(*rows)

    def _quota_lines(self, acct):
        """GB-first styled quota: headline, coloured bar, remaining.
        Unlimited keeps its ∞ and exact usage — no invented cap."""
        mg = self.mg
        headline, fraction, detail = mg._quota_display(acct)
        lines = [t("📊 <b>Quota</b>  <b>{headline}</b>",
                   headline=esc(headline))]
        if fraction is None:
            lines.append(f"♾️ <i>{esc(detail)}</i>")
        else:
            filled = mg._quota_filled(fraction, 10)
            square = ("🟥" if fraction >= 0.9
                      else "🟨" if fraction >= 0.75 else "🟩")
            lines.append(square * filled + "⬜" * (10 - filled))
            lines.append(esc(detail))
        return lines

    def _account_line(self, acct):
        mg = self.mg
        # _status_text is manage.py's, already in the global language,
        # so "active" is decided from the account, never by comparing
        # against an English status string.
        status = mg._status_text(acct)
        active = mg.is_active(acct)
        icon = "🟢" if active else "🔴"
        if active:
            return t("{icon} <code>{name}</code> · expires {expiry} · "
                     "📊 {quota}", icon=icon, name=esc(acct["name"]),
                     expiry=esc(acct["expiry"]),
                     quota=esc(mg._quota_compact(acct)))
        return t("{icon} <code>{name}</code> · expires {expiry} · "
                 "📊 {quota} · {status}", icon=icon, name=esc(acct["name"]),
                 expiry=esc(acct["expiry"]),
                 quota=esc(mg._quota_compact(acct)), status=esc(status))

    def list_screen(self, proto, page=0, mode="show"):
        state = self.state()
        accounts = self.accounts(state, proto)
        pages = max(1, (len(accounts) + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(max(page, 0), pages - 1)
        chunk = accounts[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]
        verb = {"show": t("Tap an account for its card."),
                "delete": t("Tap an account to delete it."),
                "renew": t("Tap an account to renew it."),
                "limits": t("Tap an account to set quota / limit.")}[mode]
        lines = [t("🗂 <b>{protocol} accounts</b> · {count}",
                   protocol=esc(TITLES[proto]), count=len(accounts)),
                 f"<i>{verb}</i>", ""]
        lines += [self._account_line(a) for a in chunk] or \
            [t("<i>No accounts yet.</i>")]
        rows = []
        for acct in chunk:
            target = (f"del|{proto}|{acct['name']}" if mode == "delete"
                      else f"ren|{proto}|{acct['name']}" if mode == "renew"
                      else f"lim|{proto}|{acct['name']}" if mode == "limits"
                      else f"show|{proto}|{acct['name']}")
            rows.append([btn(f"👤 {acct['name']}", target)])
        nav = []
        if page:
            nav.append(btn(t("⬅️ Prev"), f"list|{proto}|{page - 1}|{mode}"))
        if pages > 1:
            nav.append(btn(f"{page + 1}/{pages}", "noop"))
        if page + 1 < pages:
            nav.append(btn(t("Next ➡️"), f"list|{proto}|{page + 1}|{mode}"))
        rows += [nav, [btn(t("➕ Create"), f"create|{proto}"),
                       btn(t("⬅️ Back"), f"p|{proto}")]]
        return fit(lines), kb(*rows)

    def all_screen(self, page=0):
        state = self.state()
        rows_all = ([("ssh", a) for a in state["ssh"]]
                    + [(a["protocol"], a) for a in state["xray"]]
                    + [("hysteria", a)
                       for a in state.get("hysteria", [])])
        pages = max(1, (len(rows_all) + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(max(page, 0), pages - 1)
        chunk = rows_all[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]
        lines = [t("🗂 <b>All accounts</b> · {count}", count=len(rows_all)),
                 t("<i>DNSTT/OpenVPN share SSH. Tap for the card.</i>"), ""]
        lines += [f"<b>{esc(TITLES[p])}</b> " + self._account_line(a)
                  for p, a in chunk] or [t("<i>No accounts yet.</i>")]
        rows = [[btn(f"{TITLES[p]} · {a['name']}", f"show|{p}|{a['name']}")]
                for p, a in chunk]
        nav = []
        if page:
            nav.append(btn(t("⬅️ Prev"), f"all|{page - 1}"))
        if pages > 1:
            nav.append(btn(f"{page + 1}/{pages}", "noop"))
        if page + 1 < pages:
            nav.append(btn(t("Next ➡️"), f"all|{page + 1}"))
        rows += [nav, [btn(t("⬅️ Main menu"), "menu")]]
        return fit(lines), kb(*rows)

    # -- cards ---------------------------------------------------------------

    def card(self, proto, acct, state=None, password=None, created=False,
             notices=None, updated=False):
        mg = self.mg
        state = state or self.state()
        domain = state["domain"]
        limit = acct.get("ip_limit") or t("unlimited")
        icon = PROTOCOLS[proto][0].split(" ")[0]
        title = (t("{icon} <b>{protocol} account created</b>", icon=icon,
                   protocol=esc(TITLES[proto])) if created
                 else t("{icon} <b>{protocol} account</b>", icon=icon,
                        protocol=esc(TITLES[proto])))
        lines = [title, "",
                 f"👤 <b>{esc(acct['name'])}</b>"]
        if notices:
            lines[1:1] = [""] + list(notices)
        links = []
        if proto in ("ssh", "openvpn", "dnstt"):
            lines.append(
                f"🔑 <b>{esc(t('Password'))}:</b> "
                + (f"<code>{esc(password)}</code>" if password
                   else f"<i>{esc(t('not stored'))}</i>"))
        if proto == "dnstt":
            info = state.get("dnstt", {})
            lines += [
                f"📡 <b>{esc(t('Nameserver'))}:</b>",
                f"<code>{esc(info.get('domain') or t('not set up'))}</code>",
                f"🔐 <b>{esc(t('Public key'))}:</b>",
                f"<code>{esc(mg._dnstt_pubkey() or t('not set up'))}</code>",
                f"🌍 <b>{esc(t('Resolver'))}:</b> "
                "carrier / public DNS",
            ]
            if not info.get("enabled"):
                lines.append(t("🟡 DNSTT is not enabled on this server "
                               "yet."))
        elif proto in ("ssh", "openvpn"):
            lines += [
                f"🌐 <code>{esc(domain)}</code>",
                f"🖥 <code>{esc(mg.server_ipv4() or '—')}</code>",
                "",
                f"<b>— {esc(t('Ports'))} —</b>",
                "<b>SSH:</b> <code>22 · 2222 · 2223</code>",
                "<b>Dropbear:</b> <code>109 · 143</code>",
                "<b>SSL:</b> <code>445 · 777</code>",
                "<b>WS TLS:</b> <code>443 · 8443 · 2096 · 2087</code>",
                "<b>WS plain:</b> <code>80 · 8080 · 8880</code>",
                "<b>OpenVPN:</b> <code>1194 TCP+UDP</code>",
                "↳ <code>443 TLS · 80 plain</code>",
                "<b>SOCKS5:</b> <code>1080 TCP+UDP</code>",
                "<b>SOCKS4:</b> <code>1081</code>",
                f"<b>{esc(t('HTTP proxy'))}:</b> <code>3128</code>",
                f"<b>{esc(t('UDP gateway'))}:</b> "
                "<code>7100 · 7200 · 7300</code>",
            ]
        elif proto == "hysteria":
            lines += [
                f"🔑 <b>{esc(t('Password'))}:</b> "
                f"<code>{esc(acct['secret'])}</code>",
                f"🧾 <b>{esc(t('Auth (apps)'))}:</b>",
                f"<code>{esc(acct['name'])}:{esc(acct['secret'])}</code>",
                f"🌐 <code>{esc(domain)}</code>",
                "",
                f"<b>— {esc(t('Ports'))} —</b>",
                "<b>UDP:</b> <code>53 · 443</code>",
                f"<b>{esc(t('Hopping'))}:</b> <code>20000-30000</code>",
                "✨ <b>SNI:</b> any · <b>Insecure:</b> ON",
            ]
            links = mg.links_for(state, acct)
        else:
            spec = mg.PROTOCOLS[proto]
            secret_label = ("UUID" if proto in ("vmess", "vless")
                            else t("Password"))
            lines += [
                f"🔑 <b>{esc(secret_label)}:</b> "
                f"<code>{esc(acct['secret'])}</code>",
                f"🌐 <code>{esc(domain)}</code>",
                f"🛣 <b>{esc(t('WS path'))}:</b> "
                f"<code>{esc(spec['path'])}</code>",
                "",
                f"<b>— {esc(t('Ports'))} —</b>",
                "<b>WS TLS:</b> <code>443 · 8443 · 2096 · 2087</code>",
                "<b>WS plain:</b> <code>80 · 8080 · 8880</code>",
            ]
            if spec.get("grpc_service"):
                lines.append("<b>gRPC:</b> "
                             "<code>443 TLS · 80 · 2053 TLS</code>")
                lines.append(f"↳ <code>{esc(spec['grpc_service'])}</code>")
            if proto == "shadowsocks":
                lines.append(f"<b>{esc(t('Direct'))}:</b> "
                             "<code>8388 TCP+UDP</code>")
                lines.append(f"<b>{esc(t('Method'))}:</b> "
                             f"<code>{esc(mg.SS_METHOD)}</code>")
            links = mg.links_for(state, acct)
        lines += [
            "",
            _limit_line(proto, esc(limit)),
            f"⏰ <b>{esc(t('Expires'))}:</b> "
            f"{esc(mg._expiry_text(acct))}",
        ]
        if proto in QUOTA_PROTOS:
            lines += self._quota_lines(acct)
        lines.append(f"📌 <b>{esc(t('Status'))}:</b> "
                     f"{esc(mg._status_text(acct))}")
        if updated:
            lines.append(t("🕐 Updated {time}",
                           time=f"{datetime.datetime.now():%H:%M:%S}"))
        # Link labels and links come from manage.py (already in the
        # global language there) or are protocol names; never
        # translated a second time, and links/secrets stay verbatim.
        for label, link in links:
            lines += ["", f"<b>{esc(label)}</b>", f"<code>{esc(link)}</code>"]
        name = acct["name"]
        rows = []
        if proto == "dnstt" and not state.get("dnstt", {}).get("enabled"):
            rows.append([btn(t("🛰 Setup DNSTT"), "dnstt|setup")])
        if proto in ("ssh", "openvpn"):
            rows.append([btn(t('🧩 Payloads'),
                             f"payloads|{proto}|{name}"),
                         btn(t('📄 .ovpn files'),
                             f"ovpnmenu|{proto}|{name}")])
        rows.append([btn(t("🔄 Refresh"), f"ref|{proto}|{name}"),
                     btn(t("📊 Quota / limit"), f"lim|{proto}|{name}")])
        rows.append([btn(t("👥 Check login"), f"login|{proto}|{name}")])
        if acct.get("disabled"):
            rows.append([btn(t("🔓 Unlock"), f"unl|{proto}|{name}"),
                         btn(t("♻️ Renew"), f"ren|{proto}|{name}")])
            rows.append([btn(t("🧹 Unlock + reset usage"),
                             f"unr|{proto}|{name}")])
        else:
            rows.append([btn(t("♻️ Renew"), f"ren|{proto}|{name}"),
                         btn(t("🔒 Lock"), f"lok|{proto}|{name}")])
        rows += [[btn(t("🗑 Delete"), f"del|{proto}|{name}"),
                  btn(t("🗂 Accounts"), f"list|{proto}|0|show")],
                 [btn(t("⬅️ Back"), f"p|{proto}")]]
        return fit(lines), kb(*rows)

    def login_screen(self, proto, name):
        mg, state = self.mg, self.state()
        acct = mg.find_account(state, PROTOCOLS[proto][1], name)
        info = mg.account_login(
            state, "dnstt" if proto == "dnstt" else PROTOCOLS[proto][1],
            acct)
        lines = [t("👥 <b>Check login · {protocol}</b>",
                   protocol=esc(TITLES[proto])), "",
                 f"👤 <code>{esc(name)}</code> · "
                 f"<b>{esc(mg._status_text(acct))}</b>", ""]
        if info["online"] is None:
            lines.append(t("🟡 <b>Unknown</b>"))
        elif not info["online"]:
            lines.append(t("⚪ <b>Offline</b> — no live login right now."))
        else:
            lines.append(t("🟢 <b>Online</b>"))
        if info["ips"]:
            lines.append(t("🌐 {ips} IP(s), {networks} network(s) with "
                           "open connections", ips=len(info["ips"]),
                           networks=len(info["networks"])))
            for net, addrs in info["networks"].items():
                lines.append(f"  <b>{esc(net)}</b>\n    "
                             f"<code>{esc(', '.join(addrs))}</code>")
        if info["sessions"]:
            # 🔐 is OpenSSH here; 💧 is Dropbear's icon, and DNSTT
            # is OpenSSH, not Dropbear. A DNSTT login with sessions
            # always carries the OpenSSH route.
            lines.append(
                t("🔐 {count} SSH session(s) ({routes})",
                  count=info["sessions"],
                  routes=esc(", ".join(info["routes"])))
                if proto == "dnstt" else
                t("💧 {count} SSH session(s) ({routes})",
                  count=info["sessions"],
                  routes=esc(", ".join(info["routes"])))
                if info["routes"]
                else t("💧 {count} SSH session(s)", count=info["sessions"]))
        for c in info["openvpn"]:
            lines.append(
                f"🛡 OpenVPN {esc(c.get('proto', '').upper())} "
                f"— <code>{esc(c.get('real', ''))}</code> "
                f"({esc(mg.format_bytes(int(c.get('bytes_received') or 0) + int(c.get('bytes_sent') or 0)))})")
        for row in info.get("socks", []):
            lines.append(
                f"🧦 {esc(row.get('route','socks5').upper())} — <code>{esc(row['ip'])}</code> "
                f"({esc(mg.socks_row_label(row))})")
        if info["devices"] is not None:
            lines.append(t("📱 {count} device(s)", count=info["devices"]))
        if info["last_activity"]:
            lines.append(t("🕐 Last activity {when}",
                           when=esc(info["last_activity"])))
        if info["note"]:
            lines += ["", f"<i>{esc(info['note'])}.</i>"]
        return fit(lines), kb(
            [btn(t("🔄 Refresh"), f"refresh|login|{proto}|{name}")],
            [btn(t("⬅️ Back to account"), f"show|{proto}|{name}")])

    def show_screen(self, proto, name, notices=None, state=None,
                    updated=False):
        state = state or self.state()
        acct = self.mg.find_account(state, PROTOCOLS[proto][1], name)
        return self.card(proto, acct, state, notices=notices,
                         updated=updated)

    def do_refresh(self, proto, name):
        # Sample first (SSH sockets / the locked enforce run, exactly
        # what the timers do, so nothing counts twice), then re-read.
        self.refresh_language()
        try:
            state = self.mg.refresh_usage(PROTOCOLS[proto][1])
        except Exception:
            state = self.state()   # a dead daemon still shows last state
        self.toast = t("Quota refreshed")
        return self.show_screen(proto, name, state=state, updated=True)

    def do_unlock(self, proto, name, reset_usage=False):
        state = self.state()
        _acct, text = self._capture(self.mg.unlock, state,
                                    PROTOCOLS[proto][1], name,
                                    reset_usage=reset_usage)
        note = (t("✅ Unlocked · usage reset") if reset_usage
                else t("✅ Unlocked"))
        return self.show_screen(proto, name,
                                notices=[note] + self._notices(text))

    def lock_confirm(self, proto, name):
        self.refresh_language()
        return (t("🔒 <b>Lock {protocol} account?</b>\n\n"
                  "<code>{name}</code>\n"
                  "<i>Live sessions drop now. Unlock brings it back.</i>",
                  protocol=esc(TITLES[proto]), name=esc(name)),
                kb([btn(t("🔒 Yes, lock"), f"lokyes|{proto}|{name}")],
                   [btn(t("⬅️ Cancel"), f"show|{proto}|{name}")]))

    def do_lock(self, proto, name):
        self._quiet(self.mg.lock, self.state(), PROTOCOLS[proto][1], name)
        return self.show_screen(proto, name, notices=[t("🔒 Locked")])

    def _dnstt_proposed(self, state):
        info = state.get("dnstt", {})
        return (info.get("domain") or f"t.{state['domain']}",
                info.get("tns") or f"tns.{state['domain']}")

    def dnstt_screen(self, notice=None):
        mg, state = self.mg, self.state()
        info = state.get("dnstt", {})
        enabled = bool(info.get("enabled"))
        domain, tns = self._dnstt_proposed(state)
        ip = mg._mux_ipv4() or mg.server_ipv4() or t("this server IPv4")
        lines = [t("📡 <b>DNSTT</b>")]
        if notice:
            lines += ["", notice]
        lines += [
            "",
            (t("🟢 Enabled") if enabled else t("⚪ Not enabled yet")),
            t("📡 Nameserver (for the app) <code>{nameserver}</code>",
              nameserver=esc(domain)),
            t("🔐 Public key <code>{key}</code>",
              key=esc(mg._dnstt_pubkey() or t("not set up yet"))),
            t("🔐 Upstream <code>OpenSSH 127.0.0.1:2223</code>"),
            f"📏 {t('DNSTT MTU')} <code>{mg.dnstt_mtu(state)}</code>",
            "",
            t("<b>DNS records to add</b>"),
            f"A <code>{esc(tns)}</code> → <code>{esc(ip)}</code>",
            f"NS <code>{esc(domain)}</code> → <code>{esc(tns)}</code>",
            t("<i>Grey-cloud / DNS-only if your provider has a proxy "
              "toggle. No AAAA for either name, and nothing else under "
              "{domain}. In the app use the nameserver above, not "
              "the tns. record.</i>", domain=esc(domain)),
        ]
        if enabled:
            lines.append(t("<i>It answers nothing until those records "
                           "exist and have propagated.</i>"))
            rows = [[btn(t("🛰 Reconfigure"), "dnstt|setup"),
                     btn(t("🔄 Restart"), "dnstt|restart")],
                    [btn(f"📏 {t('DNSTT MTU')} · {mg.dnstt_mtu(state)}",
                         "dnstt|mtu")],
                    [btn(t("⏻ Disable DNSTT"), "dnstt|disable")],
                    [btn(t("⬅️ DNSTT"), "p|dnstt")]]
        else:
            rows = [[btn(t("🛰 Setup DNSTT"), "dnstt|setup")],
                    [btn(f"📏 {t('DNSTT MTU')} · {mg.dnstt_mtu(state)}",
                         "dnstt|mtu")],
                    [btn(t("⬅️ DNSTT"), "p|dnstt")]]
        return fit(lines), kb(*rows)

    def dnstt_mtu_screen(self, notice=None):
        mg, state = self.mg, self.state()
        current = mg.dnstt_mtu(state)
        lines = [f"📏 <b>{esc(t('DNSTT MTU'))}</b>"]
        if notice:
            lines += ["", notice]
        lines += ["", t('DNSTT MTU: {p0}', p0=f"<code>{current}</code>"),
                  "", f"<i>{esc(t(mg.DNSTT_MTU_NOTE))}</i>"]
        rows = [[btn(("✅ " if mtu == current else "") + t(label),
                     f"dnstt|mtu|{mtu}")]
                for mtu, label in mg.DNSTT_MTU_OPTIONS]
        rows.append([btn(t("⬅️ DNSTT"), "p|dnstt")])
        return fit(lines), kb(*rows)

    def do_dnstt_mtu(self, value):
        _result, text = self._capture(self.mg.dnstt, self.state(),
                                      "mtu", mtu=value)
        return self.dnstt_mtu_screen("✅ " + esc(text.strip()))


    def dropbear_screen(self, notice=None, group=None):
        mg = self.mg
        status = mg.dropbear_status()
        groups = dict(mg.dropbear_groups())
        heading = {"older": "Older versions",
                   "newer": "Newer versions"}.get(group)
        lines = [f"🔐 <b>{esc(mg._db_t('Dropbear version'))}</b>", ""]
        if notice:
            lines += [notice, ""]
        lines += [
            mg._db_t("Current: {p0} (running {p1}; system package {p2})",
                     p0=f"<code>{esc(status['choice'])}</code>",
                     p1=f"<code>{esc(status['running'] or '?')}</code>",
                     p2=f"<code>{esc(status['system'] or '?')}</code>"),
            "", f"⚠️ {esc(mg._db_t(mg.DROPBEAR_OLD_WARNING))}"]
        if status.get("fallback_from"):
            lines += ["", "⚠️ " + esc(mg._db_t(
                "Dropbear fallback: {p0} failed, {p1} is running "
                "instead", p0=status["fallback_from"],
                p1=status["choice"]))]
        if heading:
            lines += ["", f"<b>{esc(mg._db_t(heading))}</b>"]
            rows = [[btn(("✅ " if status["choice"] == version else "")
                          + version
                          + (f" · {mg._db_t('default')}"
                             if version == mg.DROPBEAR_DEFAULT_CHOICE
                             else ""),
                          f"dropbear|{version}")]
                    for version in groups[heading]]
            rows.append([btn(f"⬅️ {mg._db_t('Back')}", "dropbear")])
        else:
            default = mg.DROPBEAR_DEFAULT_CHOICE
            rows = [
                [btn(("✅ " if status["choice"] == "latest" else "")
                     + mg._db_t("Latest (system)"),
                     "dropbear|latest")],
                [btn(("✅ " if status["choice"] == default else "")
                     + f"{default} · {mg._db_t('default')}",
                     f"dropbear|{default}")],
                [btn(f"{mg._db_t('Older versions')} ›",
                     "dropbear|older")],
                [btn(f"{mg._db_t('Newer versions')} ›",
                     "dropbear|newer")],
                [btn("⬅️ SSH", "p|ssh")],
            ]
        return fit(lines), kb(*rows)


    def do_dropbear(self, choice):
        record = self.mg.start_dropbear_job(choice, surface="telegram")
        return self.dropbear_screen(
            "⏳ " + esc(self.mg._db_t(
                "Switching Dropbear to {p0} in the background; "
                "tap Dropbear version again to check (job {p1})",
                p0=choice, p1=record["id"])))

    def dnstt_setup_screen(self, error=None):
        state = self.state()
        enabled = bool(state.get("dnstt", {}).get("enabled"))
        domain, tns = self._dnstt_proposed(state)
        lines = [(t("🛰 <b>Reconfigure DNSTT</b>") if enabled
                  else t("🛰 <b>Setup DNSTT</b>")), ""]
        if error:
            lines += [f"🟡 {esc(error)}", ""]
        lines += [
            t("Proposed names:"),
            t("📡 Delegated domain <code>{domain}</code>",
              domain=esc(domain)),
            t("🌐 Nameserver name <code>{nameserver}</code>",
              nameserver=esc(tns)),
            "",
            t("<i>Setup generates the key (an existing key is kept), "
              "starts DNSTT behind the UDP 53 multiplexer and shows the "
              "public key plus the exact A/NS records to add.</i>"),
        ]
        return fit(lines), kb(
            [btn(t("✅ Use defaults"), "dnstt|defaults")],
            [btn(t("⌨️ Type custom domains"), "dnstt|custom")],
            [btn(t("✖️ Cancel"), "p|dnstt")])

    def dnstt_setup_prompt(self):
        self.refresh_language()
        return (t("🛰 <b>DNSTT is not enabled yet</b>\n\n"
                  "Set it up first — that generates the key and shows "
                  "the nameserver and DNS records. Accounts are ordinary "
                  "SSH accounts, so nothing is lost by doing this now."),
                kb([btn(t("🛰 Setup DNSTT"), "dnstt|setup")],
                   [btn(t("⬅️ DNSTT"), "p|dnstt")]))

    def do_dnstt_setup(self, ns=None, tns=None):
        state = self.state()
        if ns is None:
            ns, tns = self._dnstt_proposed(state)
        # manage.py's own setup: same validation, key handling, units
        # and active check as the terminal menu. Errors come back as
        # plain ManageError text for the error screen.
        self._quiet(self.mg.dnstt, state, "setup", ns=ns, tns=tns)
        return self.dnstt_screen(t(
            "✅ <b>DNSTT is up.</b> Add the two records below, then use "
            "the nameserver and public key in your app."))

    def do_dnstt_restart(self):
        self._quiet(self.mg.dnstt, self.state(), "restart")
        return self.dnstt_screen(t("✅ DNSTT and the UDP 53 multiplexer "
                                   "restarted."))

    def dnstt_disable_confirm(self):
        self.refresh_language()
        return (t("⏻ <b>Disable DNSTT?</b>\n\n"
                  "The DNS tunnel stops and the multiplexer zone is "
                  "cleared. Hysteria2 on UDP 53 keeps working, and the "
                  "key is kept, so setup again reuses the same public key."),
                kb([btn(t("⏻ Yes, disable"), "dnstt|disableyes")],
                   [btn(t("⬅️ Cancel"), "p|dnstt")]))

    def do_dnstt_disable(self):
        self._quiet(self.mg.dnstt, self.state(), "disable")
        return self.dnstt_screen(t("✅ DNSTT disabled. Key kept."))

    def banner_screen(self, notice=None):
        self.refresh_language()
        enabled, text = self.mg.read_banner()
        lines = [t("📜 <b>Banner Message</b>"),
                 t("<i>Shown by SSH apps when a user connects.</i>")]
        if notice:
            lines += ["", notice]
        # The stored banner is HTML for tunnel apps; show the plain text
        # here (escaped, so its tags can never break Telegram's parser).
        # The banner text itself is the operator's, never translated.
        lines += ["", t("🟢 Enabled") if enabled else t("⚪ Disabled"),
                  t("<i>Colours show in SSH tunnel apps.</i>"),
                  "", f"<pre>{esc(self.mg.banner_plain(text).rstrip())}</pre>"]
        rows = [[btn(t("⌨️ Edit banner"), "banner|edit")],
                [btn(t("♻️ Reset to default"), "banner|reset")],
                [btn(t("⏻ Disable") if enabled else t("✅ Enable"),
                     "banner|disable" if enabled else "banner|enable")],
                [btn(t("⬅️ Main menu"), "menu")]]
        return fit(lines), kb(*rows)

    def banner_confirm(self, action):
        self.refresh_language()
        body = (t("📜 <b>Banner Message</b>\n\n"
                  "Really reset it to the default?")
                if action == "reset"
                else t("📜 <b>Banner Message</b>\n\n"
                       "Really disable it (text is kept)?"))
        return (body,
                kb([btn(t("✅ Yes"), f"banner|{action}yes")],
                   [btn(t("⬅️ Cancel"), "banner")]))

    def do_banner(self, action, text=None):
        self.refresh_language()
        self._quiet(self.mg.banner_action, action, text)
        notices = {"set": t("✅ <b>Banner updated.</b> New SSH connections "
                            "see it at once."),
                   "reset": t("✅ <b>Default banner restored.</b>"),
                   "enable": t("✅ <b>Banner enabled.</b>"),
                   "disable": t("✅ <b>Banner disabled.</b> Text kept.")}
        return self.banner_screen(notices[action])

    def auto_reboot_screen(self, notice=None):
        # manage.py's status whole: stored interval, the VPS default
        # timezone, and systemd's real next run with its countdown.
        # Interval labels, displays and the warning are manage.py's,
        # already in the global language there.
        self.refresh_language()
        status = self.mg.auto_reboot_status()
        lines = [t("🔁 <b>Auto Reboot</b>")]
        if notice:
            lines += ["", notice]
        lines += [
            "",
            (f"🟢 <b>{esc(status['interval_label'])}</b>"
             if status["enabled"] else t("⚪ <b>Off</b>")),
            t("🌍 Timezone <b>{timezone}</b> <i>(VPS default)</i>",
              timezone=esc(status["timezone"])),
            t("🕐 Server time {time}", time=esc(status["now_display"])),
            (t("⏭ Next reboot <b>{when}</b> (in {countdown})",
               when=esc(status["next_reboot_display"]),
               countdown=esc(status["countdown"]))
             if status["next_reboot_display"]
             else t("⏭ Next reboot —")),
            "",
            t("<i>Counted from when the timer starts, then from each "
              "boot — not a fixed clock time. A manual reboot resets "
              "it.</i>"),
        ]
        if status["warning"]:
            lines += ["", f"🟡 {esc(status['warning'])}"]
        buttons = [btn(("✅ " if option["value"] == status["interval"]
                        else "")
                       + (option["label"][6:] if option["label"].startswith("Every ") else option["label"]),
                       f"autoreboot|set|{option['value']}")
                   for option in status["options"]]
        rows = [buttons[:2], buttons[2:]]
        if status["enabled"]:
            rows.append([btn(t("⏻ Disable auto reboot"), "autoreboot|off")])
        rows += [[btn(t("🔄 Refresh"), "refresh|autoreboot")],
                 [btn(t("⬅️ Main menu"), "menu")]]
        return fit(lines), kb(*rows)

    def auto_reboot_confirm(self, interval):
        self.refresh_language()
        if interval is None:
            return (t("🔁 <b>Auto Reboot</b>\n\nDisable auto reboot?\n"
                      "<i>The VPS will stay up until you reboot it "
                      "yourself.</i>"),
                    kb([btn(t("⏻ Yes, disable"), "autoreboot|offyes")],
                       [btn(t("⬅️ Cancel"), "autoreboot")]))
        options = {option["value"]: option
                   for option in self.mg.auto_reboot_status()["options"]}
        if interval not in options:
            raise ValueError(t("that button is out of date — tap /menu"))
        label = options[interval]["label"]
        return (t("🔁 <b>Auto Reboot</b>\n\n"
                  "Reboot the VPS <b>{interval}</b>?\n\n"
                  "<i>The first reboot is one full interval from now, "
                  "then one interval after each boot. Connected users "
                  "are dropped at every reboot.</i>",
                  interval=esc(label)),
                kb([btn(t("✅ Yes, enable"), f"autoreboot|yes|{interval}")],
                   [btn(t("⬅️ Cancel"), "autoreboot")]))

    def do_auto_reboot(self, interval):
        self.refresh_language()
        status = self.mg.auto_reboot_set(interval)
        notice = (t("✅ <b>Auto reboot: {interval}.</b>",
                    interval=esc(status["interval_label"]))
                  if status["enabled"]
                  else t("✅ <b>Auto reboot disabled.</b>"))
        return self.auto_reboot_screen(notice)

    # -- OpenVPN .ovpn documents --------------------------------------
    # Files are sent as Telegram documents, never as download URLs:
    # the token URL stays off Telegram entirely.

    _OVPN_FILES = {"udp": "client-udp.ovpn", "tcp": "client-tcp.ovpn",
                   "443": "client-443.ovpn", "80": "client-80.ovpn"}

    def _ovpn_file_rows(self):
        return [[btn("📄 UDP .ovpn", "ovpnfile|udp"),
                 btn("📄 TCP .ovpn", "ovpnfile|tcp")],
                [btn("📄 443 .ovpn", "ovpnfile|443"),
                 btn("📄 80 .ovpn", "ovpnfile|80")]]

    def ovpn_document(self, kind):
        """(filename, bytes, caption) for one .ovpn profile."""
        filename = self._OVPN_FILES.get(str(kind))
        if not filename:
            raise ValueError(t("that button is out of date — tap /menu"))
        state = self.state()
        self._quiet(self.mg.ensure_openvpn_client_files, state)
        path = os.path.join(self.mg.ETC_DIR, "clients", filename)
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            raise ValueError(t("that .ovpn file is not available yet"))
        caption = (f"🛡 <b>{esc(filename)}</b>\n"
                   + t("⏳ <i>Auto-deletes in 2 minutes.</i>"))
        return filename, data, caption

    def payloads_screen(self, proto, name):
        """Payload picker: the card stays clean, each payload is
        sent as its own copyable message when tapped."""
        lines = [t("🧩 <b>Payloads</b>"), "",
                 t("<i>Tap one — it is sent as a copyable message.</i>")]
        rows = [[btn("✨ SSH-WS 443", "payload|ssh443"),
                 btn("✨ SSH-WS 80", "payload|ssh80")],
                [btn("🧩 " + t("SSH any-payload"), "payload|sshany")],
                [btn("🛡 OpenVPN 443", "payload|ovpn443"),
                 btn("🛡 OpenVPN 80", "payload|ovpn80")],
                [btn(t("⬅️ Back"), f"show|{proto}|{name}")]]
        return fit(lines), kb(*rows)

    def payload_message(self, kind):
        """One short message: label + payload alone in <code>."""
        domain = self.state()["domain"]
        mg = self.mg
        items = {
            "ssh443": ("✨ " + t("SSH-WS 443 payload (TLS ON)"),
                       mg.ssh_ws_payload(domain)),
            "ssh80": ("✨ " + t("SSH-WS 80 payload (TLS OFF / plain)"),
                      mg.ssh_ws_payload(domain)),
            "sshany": ("🧩 " + t("SSH any-payload (443 TLS / 80 plain)"),
                       mg.ssh_any_payload(domain)),
            "ovpn443": ("🛡 " + t("OpenVPN 443 payload (TLS ON)"),
                        mg.openvpn_payload(domain, 443)),
            "ovpn80": ("🛡 " + t("OpenVPN 80 payload (TLS OFF / plain)"),
                       mg.openvpn_payload(domain, 80)),
        }
        if kind not in items:
            raise ValueError(t("that button is out of date — tap /menu"))
        label, payload = items[kind]
        return (f"{label}\n<code>{esc(payload)}</code>\n"
                + t("⏳ <i>Auto-deletes in 2 minutes.</i>"))

    def ovpn_files_screen(self, proto=None, name=None):
        state = self.state()
        self._quiet(self.mg.ensure_openvpn_client_files, state)
        lines = [t("🛡 <b>OpenVPN client files</b>"), "",
                 t("📄 <i>Tap a .ovpn button below — the file is sent here.</i>")]
        rows = self._ovpn_file_rows()
        rows.append([btn(t("⬅️ Back"),
                         f"show|{proto}|{name}"
                         if proto and name else "p|openvpn")])
        return fit(lines), kb(*rows)

    def backup_screen(self):
        self.refresh_language()
        return (t("💾 <b>Backup</b>\n\nMake a dated backup on the server?\n"
                  "<i>Only the path comes back — the file holds secrets "
                  "and is never sent.</i>"),
                kb([btn(t("✅ Back up now"), "backup|go")],
                   [btn(t("⬅️ Main menu"), "menu")]))

    def do_backup(self):
        path = self._quiet(self.mg.auto_backup, self.state())
        return (t("✅ <b>Backup done</b>\n\n<code>{path}</code>",
                  path=esc(path)),
                kb([btn(t("⬅️ Main menu"), "menu")]))

    # -- language ----------------------------------------------------------

    def language_screen(self, notice=None):
        """All fourteen languages by native name, current one marked.

        One button a row: fourteen short rows plus Back sit well inside
        Telegram's button and message limits, so no paging is needed,
        and long native names are never squeezed two to a row. Native
        names themselves are never translated -- that is the point of
        them when the panel is in a language you cannot read."""
        state = self.refresh_language()
        current = _current_language(self.mg, state)
        lines = [t("🌐 <b>Language</b>")]
        if notice:
            lines += ["", notice]
        lines += ["", t("<i>One language for the whole panel — terminal, "
                        "Telegram and web. Tap to switch at once.</i>")]
        rows = []
        for code, native in _language_rows(self.mg):
            mark = "✅ " if code == current else ""
            rows.append([btn(f"{mark}{native}", f"lang|{code}")])
        rows.append([btn(t("⬅️ Main menu"), "menu")])
        return fit(lines), kb(*rows)

    def do_language(self, code):
        state = self.state()
        known = {row[0] for row in _language_rows(self.mg)}
        if code not in known:
            raise ValueError(t("that button is out of date — tap /menu"))
        # manage.set_language validates, saves the global language in
        # state.json and makes it current, so the screen below -- and
        # the next terminal or web screen -- is already in it.
        self.mg.set_language(state, code)
        native = dict(_language_rows(self.mg)).get(code, code)
        heading = t("✅ <b>Language: {language}.</b>", language=esc(native))
        if getattr(self.mg, "banner_custom_kept", lambda: False)():
            heading += "\n" + t("Your custom SSH banner was kept. Banner reset gives the translated default.")
        return self.language_screen(heading)

    # -- mutations -----------------------------------------------------------

    def create_account(self, proto, data):
        mg, state = self.mg, self.state()
        kind = PROTOCOLS[proto][1]
        if kind == "ssh":
            acct = self._quiet(
                mg.add_ssh, state, data["name"], data["days"],
                data.get("password"), data.get("limit", 0),
                presentation="dnstt" if proto == "dnstt" else "ssh",
                quota_gb=data.get("quota", 0))
        elif kind == "hysteria":
            acct = self._quiet(mg.add_hysteria, state, data["name"],
                               data["days"], data.get("quota", 0),
                               data.get("limit", 0),
                               password=data.get("password"))
        else:
            acct = self._quiet(mg.add_xray, state, kind, data["name"],
                               data["days"], data.get("quota", 0),
                               data.get("limit", 0),
                               password=data.get("password"))
        return self.card(proto, acct, state, data.get("password"),
                         created=True)

    def trial_account(self, proto, days=1, quota=0):
        state = self.state()
        if proto == "dnstt" and not state.get("dnstt", {}).get("enabled"):
            return self.dnstt_setup_prompt()
        existing = {a["name"] for a in self.accounts(state, proto)}
        for _ in range(50):
            name = "trial-" + secrets.token_hex(3)
            if name not in existing:
                break
        password = None
        if proto in PASSWORD_PROTOS:
            alphabet = string.ascii_letters + string.digits
            password = "".join(secrets.choice(alphabet) for _ in range(16))
        return self.create_account(proto, {"name": name, "days": days,
                                           "password": password,
                                           "quota": quota, "limit": 0})

    def delete_confirm(self, proto, name):
        self.refresh_language()
        if PROTOCOLS[proto][1] == "ssh":
            body = t("🗑 <b>Delete {protocol} account?</b>\n\n"
                     "<code>{name}</code>\n"
                     "<i>This is an SSH account — SSH, DNSTT and OpenVPN "
                     "all lose it.</i>\n"
                     "This cannot be undone.",
                     protocol=esc(TITLES[proto]), name=esc(name))
        else:
            body = t("🗑 <b>Delete {protocol} account?</b>\n\n"
                     "<code>{name}</code>\n"
                     "This cannot be undone.",
                     protocol=esc(TITLES[proto]), name=esc(name))
        return (body,
                kb([btn(t("🗑 Yes, delete"), f"delyes|{proto}|{name}")],
                   [btn(t("⬅️ Cancel"), f"p|{proto}")]))

    def do_delete(self, proto, name):
        self._quiet(self.mg.delete, self.state(), PROTOCOLS[proto][1], name)
        return (t("✅ Deleted <b>{protocol}</b> <code>{name}</code>",
                  protocol=esc(TITLES[proto]), name=esc(name)),
                kb([btn(t("🗂 Accounts"), f"list|{proto}|0|show")],
                   [btn(t("⬅️ Back"), f"p|{proto}")]))

    def do_renew(self, proto, name, days):
        state = self.state()
        acct, text = self._capture(self.mg.renew, state,
                                   PROTOCOLS[proto][1], name, days)
        return self.card(proto, acct, state, notices=self._notices(text))

    # -- conversational flows ------------------------------------------------

    def create_steps(self, proto):
        steps = [("name", t("👤 Username?\n<i>Lowercase letters, digits, "
                            "- or _ (2–31 chars)</i>"))]
        if proto in PASSWORD_PROTOS:
            steps.append(("password",
                          t("🔑 Password of your choice?\n"
                            "<i>Your message is deleted after you send "
                            "it.</i>")))
        steps.append(("days", t("📅 How many days?\n<i>e.g. 30</i>")))
        if proto in QUOTA_PROTOS:
            steps.append(("quota", _quota_prompt()))
        steps.append(("limit", _limit_prompt(proto)))
        return steps

    def start_flow(self, flow):
        return flow, self.flow_screen(flow)

    def flow_screen(self, flow, error=None):
        self.refresh_language()
        if flow["type"] == "system":
            return self._system_flow_screen(flow, error)
        if flow["type"] == "dropbear":
            choice = flow["data"]["choice"]
            lines = [f"🔐 <b>{esc(self.mg._db_t('Dropbear version'))}"
                     "</b>", ""]
            if error:
                lines += [f"🟡 {esc(error)}", ""]
            if choice != "latest":
                lines += ["⚠️ " + esc(self.mg._db_t(
                    self.mg.DROPBEAR_OLD_WARNING)), ""]
            lines.append(esc(self.mg._db_t(
                "Type RUN to switch Dropbear to {p0}", p0=choice)))
            return fit(lines), kb([btn("✖️ Cancel", "cancel")])
        if flow["type"] == "banner_edit":
            lines = [t("📜 <b>Edit banner</b>"), ""]
            if error:
                lines += [f"🟡 {esc(error)}", ""]
            lines.append(t("Send the whole new banner as one message.\n"
                           "<i>Tunnel apps render HTML: end each line with "
                           "&lt;br&gt;, colour with &lt;font color=\"#00E5FF\"&gt;, "
                           "bold with &lt;b&gt;. 4096 bytes max.</i>"))
            return fit(lines), kb([btn(t("✖️ Cancel"), "cancel")])
        proto = flow["proto"]
        if flow["type"] in ("limits", "trial"):
            if flow["type"] == "trial":
                prompt = _quota_prompt()
                title = t("🎁 <b>{protocol} trial</b>",
                          protocol=esc(TITLES[proto]))
            else:
                prompt = (_quota_prompt() if flow["step"] == 0
                          else _limit_prompt(proto))
                title = t("📊 <b>Set quota / limit</b> · "
                          "<code>{name}</code> · step {step}/2",
                          name=esc(flow["name"]), step=flow["step"] + 1)
            lines = [title, ""]
            if error:
                lines += [f"🟡 {esc(error)}", ""]
            lines.append(prompt)
            return fit(lines), kb([btn(t("✖️ Cancel"), "cancel")])
        if flow["type"] == "dnstt_setup":
            domain, tns = self._dnstt_proposed(self.state())
            prompt = (
                t("📡 Delegated domain?\n"
                  "<i>The zone clients query, e.g. <code>{domain}</code></i>",
                  domain=esc(domain))
                if flow["step"] == 0 else
                t("🌐 Nameserver name?\n"
                  "<i>The A record name, outside that zone, e.g. "
                  "<code>{nameserver}</code></i>", nameserver=esc(tns)))
            lines = [t("🛰 <b>Setup DNSTT</b> · step {step}/2",
                       step=flow["step"] + 1), ""]
            if error:
                lines += [f"🟡 {esc(error)}", ""]
            lines.append(prompt)
            return fit(lines), kb([btn(t("✖️ Cancel"), "cancel")])
        if flow["type"] == "renew":
            prompt = t("♻️ Renew <code>{name}</code>\n\n"
                       "📅 Extra days?\n<i>e.g. 30</i>",
                       name=esc(flow["name"]))
            steps_total = 1
        else:
            steps = self.create_steps(proto)
            steps_total = len(steps)
            prompt = steps[flow["step"]][1]
        icon = PROTOCOLS[proto][0].split(" ")[0]
        title = (t("{icon} <b>{protocol}</b> · step {step}/{total}",
                   icon=icon, protocol=esc(TITLES[proto]),
                   step=flow["step"] + 1, total=steps_total)
                 if flow["type"] == "create"
                 else f"{icon} <b>{esc(TITLES[proto])}</b>")
        lines = [title, ""]
        if error:
            lines += [f"🟡 {esc(error)}", ""]
        lines.append(prompt)
        return fit(lines), kb([btn(t("✖️ Cancel"), "cancel")])

    def advance_flow(self, flow, text):
        """(screen, finished). Validation errors re-ask the same step."""
        self.refresh_language()
        raw = text or ""
        text = raw.strip()
        if flow["type"] == "system":
            return self._advance_system_flow(flow, text)
        if flow["type"] == "dropbear":
            if text != "RUN":
                return self.flow_screen(
                    flow, self.mg._db_t("Not switched")), False
            return self.do_dropbear(flow["data"]["choice"]), True
        if flow["type"] == "banner_edit":
            try:
                return self.do_banner("set", raw.strip() + "\n"), True
            except Exception as exc:
                return self.flow_screen(flow, str(exc)), False
        proto = flow["proto"]
        if flow["type"] == "trial":
            try:
                quota = _number(text, "quota GB", integer=False)
            except Exception as exc:
                return self.flow_screen(flow, str(exc)), False
            return self.trial_account(proto, flow["days"], quota), True
        if flow["type"] == "limits":
            try:
                if flow["step"] == 0:
                    flow["data"]["quota"] = _number(
                        text, "quota GB", integer=False)
                    flow["step"] = 1
                    return self.flow_screen(flow), False
                limit = _number(text, "limit")
            except Exception as exc:
                return self.flow_screen(flow, str(exc)), False
            state = self.state()
            _acct, text = self._capture(
                self.mg.set_limits, state, PROTOCOLS[proto][1],
                flow["name"], quota_gb=flow["data"]["quota"],
                ip_limit=limit)
            return self.show_screen(proto, flow["name"],
                                    notices=self._notices(text)), True
        if flow["type"] == "dnstt_setup":
            value = text.strip().lower().rstrip(".")
            if not self.mg.DOMAIN_RE.match(value):
                return self.flow_screen(
                    flow, t("that does not look like a domain: {domain}",
                            domain=value)), False
            if flow["step"] == 0:
                flow["data"]["ns"] = value
                flow["step"] = 1
                return self.flow_screen(flow), False
            try:
                ns, tns = self.mg._dnstt_names(
                    self.state(), flow["data"]["ns"], value)
            except Exception as exc:
                flow["step"] = 0
                flow["data"] = {}
                return self.flow_screen(flow, str(exc)), False
            return self.do_dnstt_setup(ns, tns), True
        try:
            if flow["type"] == "renew":
                days = _number(text, "days", positive=True)
                return self.do_renew(proto, flow["name"], days), True
            steps = self.create_steps(proto)
            key = steps[flow["step"]][0]
            if key == "name":
                self.mg.check_name(text)
                if any(a["name"] == text
                       for a in self.accounts(self.state(), proto)):
                    raise ValueError(t("{name} already exists", name=text))
                value = text
            elif key == "password":
                if not text or " " in text:
                    raise ValueError(t("password must not be empty or "
                                       "contain spaces"))
                value = self.mg.check_password(
                    text, system_account=PROTOCOLS[proto][1] == "ssh")
            elif key == "days":
                value = _number(text, "days", positive=True)
            elif key == "quota":
                value = _number(text, "quota GB", integer=False)
            else:
                value = _number(text, "limit")
        except Exception as exc:
            return self.flow_screen(flow, str(exc)), False
        flow["data"][key] = value
        flow["step"] += 1
        if flow["step"] < len(steps):
            return self.flow_screen(flow), False
        return self.create_account(proto, flow["data"]), True

    # -- typed commands --------------------------------------------------------

    def handle_command(self, command, args):
        self.refresh_language()
        if command in ("start", "menu"):
            return self.dashboard()
        if command == "help":
            return _help_text(), kb([btn(t("⚡ Open panel"), "menu")])
        if command == "status":
            return self.status_screen()
        if command in ("online", "checklogin"):
            return self.online_screen(_proto(args[0]) if args else None)
        if command == "list":
            return self.all_screen()
        if command == "expired":
            return self.expired_screen(_proto(args[0]) if args else None)
        if command == "ports":
            return self.ports_screen()
        if command == "system":
            return self.system_tools_screen()
        if command == "speedtest":
            return self.speedtest_screen()
        if command == "backup":
            return self.backup_screen()
        if command == "dnstt":
            return self.dnstt_screen()
        if command == "banner":
            return self.banner_screen()
        if command == "autoreboot":
            return self.auto_reboot_screen()
        if command == "language":
            return self.language_screen()
        if command == "trial":
            if len(args) not in (1, 2, 3):
                raise ValueError(t("usage: /trial <kind> [days] [quota GB]"))
            return self.trial_account(
                _proto(args[0]),
                _number(args[1], "days", positive=True) if len(args) >= 2
                else 1,
                _number(args[2], "quota GB", integer=False)
                if len(args) == 3 else 0)
        if command == "delete":
            if len(args) != 2:
                raise ValueError(t("usage: /delete <kind> <name>"))
            return self.delete_confirm(_proto(args[0]), args[1])
        if command == "addssh":
            if len(args) not in (2, 3, 4):
                raise ValueError(
                    t("usage: /addssh <name> <days> [sessions] "
                      "[quota GB]"))
            password = "".join(secrets.choice(
                string.ascii_letters + string.digits) for _ in range(16))
            return self.create_account("ssh", {
                "name": args[0], "password": password,
                "days": _number(args[1], "days", positive=True),
                "limit": _number(args[2], "limit") if len(args) >= 3 else 0,
                "quota": _number(args[3], "quota GB", integer=False)
                if len(args) == 4 else 0})
        if command in ("addxray", "addhysteria"):
            proto = _proto(args[0]) if command == "addxray" and args \
                else "hysteria"
            rest = args[1:] if command == "addxray" else args
            if len(rest) not in (2, 3, 4) or proto in ("ssh", "dnstt",
                                                        "openvpn"):
                raise ValueError(t("usage: /addxray <kind> <name> <days> "
                                   "[quota GB] [limit] · /addhysteria "
                                   "<name> <days> [quota GB] [devices]"))
            password = None
            if proto in PASSWORD_PROTOS:
                password = "".join(secrets.choice(
                    string.ascii_letters + string.digits)
                    for _ in range(16))
            return self.create_account(proto, {
                "name": rest[0], "password": password,
                "days": _number(rest[1], "days", positive=True),
                "quota": _number(rest[2], "quota GB", integer=False)
                if len(rest) >= 3 else 0,
                "limit": _number(rest[3], "limit") if len(rest) == 4 else 0})
        raise ValueError(t("unknown command /{command} — try /menu",
                           command=command))

    def handle_callback(self, data):
        """(screen, flow-or-None, clear-flow)."""
        self.refresh_language()
        parts = (data or "").split("|")
        action = parts[0]
        if action == "noop":
            return None, None, False
        if action == "cancel":
            return self.dashboard(), None, True
        if action == "menu":
            return self.dashboard(), None, True
        if action == "refresh":
            # Refresh buttons re-render the same screen; the transport
            # edits the tapped message in place. The timestamp makes
            # the tap visible even when nothing else changed.
            target = parts[1] if len(parts) > 1 else ""
            if target == "menu":
                screen, clear = self.dashboard(), True
            elif target == "status":
                screen, clear = self.status_screen(), False
            elif target == "online":
                screen = self.online_screen(
                    parts[2] if len(parts) > 2 else None)
                clear = False
            elif target == "login":
                screen = self.login_screen(_proto(parts[2]), parts[3])
                clear = False
            elif target == "autoreboot":
                screen, clear = self.auto_reboot_screen(), False
            else:
                raise ValueError(t("that button is out of date — tap /menu"))
            self.toast = t("Refreshed")
            text, keyboard = screen
            return (text + "\n\n" + t(
                        "🕐 Updated {time}",
                        time=f"{datetime.datetime.now():%H:%M:%S}"),
                    keyboard), None, clear
        if action == "status":
            return self.status_screen(), None, False
        if action == "system":
            return self.system_tools_screen(), None, True
        if action == "st":
            return self._system_callback(parts)
        if action == "quic":
            if len(parts) > 1 and parts[1] in ("enable", "disable"):
                return self.do_quic(parts[1]), None, True
            return self.quic_screen(), None, False
        if action == "ports":
            return self.ports_screen(), None, False
        if action == "speedtest":
            # "speedtest|run" never lands here from Telegram: the
            # transport intercepts it, because running needs a thread
            # and a message to edit. History is paged; anything
            # else shows the clean Start screen.
            if len(parts) > 1 and parts[1] == "history":
                try:
                    page = int(parts[2]) if len(parts) > 2 else 0
                except ValueError:
                    page = 0
                return self.speedtest_history_screen(page), None, False
            return self.speedtest_screen(), None, False
        if action == "dnstt":
            sub = parts[1] if len(parts) > 1 else None
            if sub == "setup":
                return self.dnstt_setup_screen(), None, True
            if sub == "defaults":
                return self.do_dnstt_setup(), None, True
            if sub == "custom":
                flow = {"type": "dnstt_setup", "proto": "dnstt",
                        "step": 0, "data": {}}
                return self.flow_screen(flow), flow, False
            if sub == "mtu":
                if len(parts) > 2:
                    return self.do_dnstt_mtu(parts[2]), None, True
                return self.dnstt_mtu_screen(), None, False
            if sub == "restart":
                return self.do_dnstt_restart(), None, True
            if sub == "disable":
                return self.dnstt_disable_confirm(), None, False
            if sub == "disableyes":
                return self.do_dnstt_disable(), None, True
            return self.dnstt_screen(), None, False
        if action == "dropbear":
            sub = parts[1] if len(parts) > 1 else None
            if sub is None:
                return self.dropbear_screen(), None, False
            if sub in ("older", "newer"):
                return self.dropbear_screen(group=sub), None, False
            if sub != "latest" and sub not in self.mg.DROPBEAR_VERSIONS:
                raise ValueError("that button is out of date — tap /menu")
            if sub == self.mg.dropbear_choice():
                return self.dropbear_screen(
                    "✅ " + esc(self.mg._db_t("Already on {p0}",
                                              p0=sub))), None, False
            flow = {"type": "dropbear", "proto": "ssh", "step": 0,
                    "data": {"choice": sub}}
            return self.flow_screen(flow), flow, False
        if action == "banner":
            sub = parts[1] if len(parts) > 1 else None
            if sub == "edit":
                flow = {"type": "banner_edit", "proto": None, "step": 0,
                        "data": {}}
                return self.flow_screen(flow), flow, False
            if sub in ("reset", "disable"):
                return self.banner_confirm(sub), None, False
            if sub in ("resetyes", "disableyes", "enable"):
                return self.do_banner(sub.replace("yes", "")), None, True
            return self.banner_screen(), None, False
        if action == "autoreboot":
            sub = parts[1] if len(parts) > 1 else None
            if sub == "set" and len(parts) > 2:
                return self.auto_reboot_confirm(parts[2]), None, False
            if sub == "yes" and len(parts) > 2:
                return self.do_auto_reboot(parts[2]), None, True
            if sub == "off":
                return self.auto_reboot_confirm(None), None, False
            if sub == "offyes":
                return self.do_auto_reboot(None), None, True
            return self.auto_reboot_screen(), None, False
        if action == "payloads":
            return self.payloads_screen(_proto(parts[1]), parts[2]), \
                None, False
        if action == "ovpnmenu":
            return self.ovpn_files_screen(_proto(parts[1]), parts[2]), \
                None, False
        if action == "ovpnfiles":
            return self.ovpn_files_screen(), None, False
        if action == "backup":
            return (self.do_backup() if len(parts) > 1
                    else self.backup_screen()), None, False
        if action == "online":
            return self.online_screen(parts[1] if len(parts) > 1
                                      else None), None, False
        if action == "expired":
            return self.expired_screen(parts[1] if len(parts) > 1
                                       else None), None, False
        if action == "all":
            return self.all_screen(int(parts[1])), None, False
        if action == "language":
            return self.language_screen(), None, True
        if action == "lang":
            return self.do_language(parts[1] if len(parts) > 1 else ""), \
                None, True
        proto = _proto(parts[1])
        if action == "p":
            return self.proto_menu(proto), None, True
        if action == "list":
            return self.list_screen(proto, int(parts[2]), parts[3]), \
                None, False
        if action == "show":
            return self.show_screen(proto, parts[2]), None, False
        if action == "login":
            return self.login_screen(proto, parts[2]), None, False
        if action in ("create", "trial") and proto == "dnstt" and \
                not self.state().get("dnstt", {}).get("enabled"):
            return self.dnstt_setup_prompt(), None, True
        if action == "create":
            flow = {"type": "create", "proto": proto, "step": 0,
                    "data": {}}
            return self.flow_screen(flow), flow, False
        if action == "trial":
            if len(parts) > 2:
                flow = {"type": "trial", "proto": proto, "step": 0,
                        "days": int(parts[2]), "data": {}}
                return self.flow_screen(flow), flow, False
            screen = (t("🎁 <b>{protocol} trial</b>\n\n"
                        "<i>Automatic name and password.</i>\n\n"
                        "How long?", protocol=esc(TITLES[proto])),
                      kb([btn(t("1 day"), f"trial|{proto}|1"),
                          btn(t("3 days"), f"trial|{proto}|3"),
                          btn(t("7 days"), f"trial|{proto}|7")],
                         [btn(t("⬅️ Back"), f"p|{proto}")]))
            return screen, None, False
        if action == "del":
            return self.delete_confirm(proto, parts[2]), None, False
        if action == "delyes":
            return self.do_delete(proto, parts[2]), None, False
        if action == "lim":
            flow = {"type": "limits", "proto": proto, "name": parts[2],
                    "step": 0, "data": {}}
            return self.flow_screen(flow), flow, False
        if action == "ref":
            return self.do_refresh(proto, parts[2]), None, False
        if action == "unl":
            return self.do_unlock(proto, parts[2]), None, False
        if action == "unr":
            return self.do_unlock(proto, parts[2], True), None, False
        if action == "lok":
            return self.lock_confirm(proto, parts[2]), None, False
        if action == "lokyes":
            return self.do_lock(proto, parts[2]), None, False
        if action == "ren":
            flow = {"type": "renew", "proto": proto, "name": parts[2],
                    "step": 0, "data": {}}
            return self.flow_screen(flow), flow, False
        raise ValueError(t("that button is out of date — tap /menu"))


# --------------------------------------------------------------------------
# Telegram Bot API
# --------------------------------------------------------------------------

class Telegram:
    def __init__(self, token, panel=None, opener=urllib.request.urlopen):
        self._token = token
        self._opener = opener
        self.panel = panel
        self.flows = {}
        self._delete_lock = threading.Lock()
        self._delete_timers = {}
        self._auto_refresh_lock = threading.Lock()
        self._auto_refresh_gen = {}

    # -- payload/.ovpn auto-delete -------------------------------------------
    # Sent payload messages and .ovpn documents delete after 2 minutes. The
    # pending list is persisted beside the panel state so a bot
    # restart inside the window still deletes (overdue on startup,
    # remaining time re-armed), instead of orphaning the file.

    OVPN_DELETE_AFTER = 120

    def _pending_deletes_path(self):
        etc = getattr(getattr(self.panel, "mg", None), "ETC_DIR", None) \
            or os.environ.get("VPS_AUTOSCRIPT_ETC_DIR",
                              "/etc/vps-autoscript")
        return os.path.join(etc, "telegram-pending-deletes.json")

    def _load_pending_deletes(self):
        try:
            with open(self._pending_deletes_path(),
                      encoding="utf-8") as fh:
                rows = json.load(fh)
        except (OSError, ValueError):
            return []
        return [r for r in rows if isinstance(r, dict)
                and r.get("chat_id") is not None
                and r.get("message_id") is not None] \
            if isinstance(rows, list) else []

    def _save_pending_deletes(self, rows):
        path = self._pending_deletes_path()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(rows, fh)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except OSError:
            pass  # timer still fires; persistence is best-effort

    def _arm_delete_timer(self, chat_id, message_id, delay):
        timer = threading.Timer(max(0, delay), self._delete_message,
                                args=(chat_id, message_id))
        timer.daemon = True
        with self._delete_lock:
            old = self._delete_timers.pop((chat_id, message_id), None)
            if old is not None:
                old.cancel()
            self._delete_timers[(chat_id, message_id)] = timer
        timer.start()
        return timer

    def schedule_delete(self, chat_id, message_id, delay=None):
        if delay is None:
            delay = self.OVPN_DELETE_AFTER
        with self._delete_lock:
            rows = [r for r in self._load_pending_deletes()
                    if not (r["chat_id"] == chat_id
                            and r["message_id"] == message_id)]
            rows.append({"chat_id": chat_id, "message_id": message_id,
                         "delete_at": time.time() + delay})
            self._save_pending_deletes(rows)
        return self._arm_delete_timer(chat_id, message_id, delay)

    def _delete_message(self, chat_id, message_id):
        with contextlib.suppress(Exception):
            self.call("deleteMessage", {"chat_id": chat_id,
                                        "message_id": message_id})
        with self._delete_lock:
            self._delete_timers.pop((chat_id, message_id), None)
            rows = [r for r in self._load_pending_deletes()
                    if not (r["chat_id"] == chat_id
                            and r["message_id"] == message_id)]
            self._save_pending_deletes(rows)

    def resume_pending_deletes(self):
        now = time.time()
        for row in self._load_pending_deletes():
            delay = float(row.get("delete_at") or 0) - now
            self._arm_delete_timer(row["chat_id"],
                                   row["message_id"], delay)

    def _scrub(self, text):
        return str(text).replace(self._token, "<token>")

    def call(self, method, payload=None, timeout=30):
        request = urllib.request.Request(
            f"{API_ROOT}/bot{self._token}/{method}",
            data=json.dumps(payload or {}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST")
        try:
            with self._opener(request, timeout=timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            # Telegram answers 400 with a JSON description ("message
            # is not modified", ...); urlopen raises before we can
            # read it, which used to hide the reason and make edit()
            # spam a new message on an unchanged Refresh. Auth
            # codes stay HTTPError so poll() can stop on a bad token.
            if exc.code in (401, 403, 404):
                raise
            raw = exc.read()
        body = json.loads(raw.decode("utf-8", "replace"))
        if not body.get("ok"):
            raise RuntimeError(self._scrub(
                f"Telegram {method} failed: {body.get('description', body)}"))
        return body.get("result")

    def _payload(self, chat_id, screen):
        text, keyboard = screen
        payload = {"chat_id": chat_id, "text": text[:4096],
                   "parse_mode": "HTML", "disable_web_page_preview": True}
        if keyboard:
            payload["reply_markup"] = keyboard
        return payload

    def send(self, chat_id, screen):
        return self.call("sendMessage", self._payload(chat_id, screen))

    def send_document(self, chat_id, filename, data, caption=None):
        """sendDocument with the file bytes attached (multipart).

        The caption carries only the profile name -- never a
        server path or download token."""
        boundary = "----techclin" + secrets.token_hex(16)
        chunks = []
        def field(name, value):
            chunks.append(
                f"--{boundary}\r\nContent-Disposition: form-data; "
                f'name="{name}"\r\n\r\n{value}\r\n'.encode())
        field("chat_id", chat_id)
        if caption:
            field("caption", caption[:1024])
            field("parse_mode", "HTML")
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; "
            f'name="document"; filename="{filename}"\r\n'
            "Content-Type: application/x-openvpn-profile\r\n\r\n"
            .encode())
        chunks.append(data)
        chunks.append(f"\r\n--{boundary}--\r\n".encode())
        request = urllib.request.Request(
            f"{API_ROOT}/bot{self._token}/sendDocument",
            data=b"".join(chunks),
            headers={"Content-Type":
                     f"multipart/form-data; boundary={boundary}"},
            method="POST")
        try:
            with self._opener(request, timeout=60) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 404):
                raise
            raw = exc.read()
        body = json.loads(raw.decode("utf-8", "replace"))
        if not body.get("ok"):
            raise RuntimeError(self._scrub(
                f"Telegram sendDocument failed: "
                f"{body.get('description', body)}"))
        return body.get("result")

    def edit(self, chat_id, message_id, screen):
        payload = self._payload(chat_id, screen)
        payload["message_id"] = message_id
        try:
            return self.call("editMessageText", payload)
        except Exception as exc:
            reason = str(exc).lower()
            if "message is not modified" in reason:
                return None        # unchanged: never spam a new one
            if any(x in reason for x in (
                    "message to edit not found",
                    "message can't be edited",
                    "message_id_invalid")):
                return self.send(chat_id, screen)   # deleted / too old
            raise

    def error_screen(self, exc, back=None):
        if self.panel is not None:
            self.panel.refresh_language()
        rows = ([btn(t("⬅️ Back"), back), btn(t("⚡ Main menu"), "menu")]
                if back else [btn(t("⚡ Main menu"), "menu")])
        return (t("🟡 <b>That did not work</b>\n\n{error}",
                  error=esc(self._scrub(exc))),
                kb(rows))

    def set_commands(self):
        """Typed-command descriptions in the current global language.
        Command names never change; descriptions are capped well inside
        Telegram's limit."""
        if self.panel is not None:
            self.panel.refresh_language()
        return self.call("setMyCommands", {"commands": [
            {"command": name, "description": text[:256]}
            for name, text in _commands()]})

    def _show(self, chat_id, message_id, screen):
        if message_id:
            return self.edit(chat_id, message_id, screen)
        return self.send(chat_id, screen)

    def _start_speedtest(self, chat_id, message_id):
        """Running screen first, then the test in a daemon thread.

        Polling is single-threaded, so a synchronous 30-second run would
        freeze every button and delay the callback answer past what
        Telegram likes. The thread touches no flows and no toast —
        only the panel's Speedtest guard, throttled live edits of this
        one message, and the final edit at the end."""
        if not self.panel.claim_speedtest():
            self._show(chat_id, message_id, self.panel.speedtest_error_screen(
                "a speedtest is already running"))
            return None
        try:
            sent = self._show(chat_id, message_id,
                              self.panel.speedtest_running_screen())
        except Exception:
            self.panel.release_speedtest()   # never wedge the guard
            raise
        if not message_id and isinstance(sent, dict):
            message_id = sent.get("message_id")
        thread = threading.Thread(
            target=self._speedtest_worker, args=(chat_id, message_id),
            name="ookla-speedtest", daemon=True)
        thread.start()
        return thread

    def _speedtest_progress_callback(self, chat_id, message_id,
                                     interval=None, clock=time.monotonic):
        """The progress= callback handed to manage.run_speedtest().

        Telegram rate-limits edits, so at most one edit per interval
        (2s), counted from the running screen just shown; identical
        text is skipped, the "result" snapshot is left to the final
        card that follows it immediately, and every failure -- a 429,
        a deleted message, "not modified", a malformed snapshot -- is
        swallowed with a longer backoff. A callback that raised, or a
        live edit that fell back to sendMessage the way edit() does,
        would respectively abort the test or spam the chat; neither
        may happen for decoration."""
        if interval is None:
            interval = SPEEDTEST_EDIT_INTERVAL
        state = {"next": clock() + interval, "text": None}

        def progress(snapshot):
            try:
                snap = _st_snapshot(snapshot)
                if (snap is None or snap["phase"] == "result"
                        or not message_id):
                    return
                now = clock()
                if now < state["next"]:
                    return
                screen = self.panel.speedtest_live_screen(snap)
                if screen[0] == state["text"]:
                    return
                state["next"] = now + interval
                state["text"] = screen[0]
                payload = self._payload(chat_id, screen)
                payload["message_id"] = message_id
                try:
                    # Short timeout: this runs on manage.py's reading
                    # thread, and a hung edit must not stall the test.
                    self.call("editMessageText", payload, timeout=5)
                except Exception:
                    state["next"] = now + max(interval, 5.0)
            except Exception:
                pass

        return progress

    def _speedtest_worker(self, chat_id, message_id):
        try:
            progress = (self._speedtest_progress_callback(chat_id,
                                                           message_id)
                        if message_id else None)
            screen = self.panel.speedtest_screen(
                self.panel.do_speedtest(progress=progress), fresh=True)
        except Exception as exc:
            # ManageError (concurrent / timeout / CLI) and anything else
            # alike: the operator gets the real sentence, token scrubbed.
            screen = self.panel.speedtest_error_screen(
                self._scrub(str(exc) or exc.__class__.__name__))
        finally:
            self.panel.release_speedtest()
        try:
            self._show(chat_id, message_id, screen)
        except Exception as exc:
            print(f"speedtest reply failed: {self._scrub(exc)}",
                  file=sys.stderr, flush=True)

    # -- 5-second auto-refresh for Check login / Online ---------------
    # Clinton asked for it on the Check login screen (2026-12-25):
    # while that screen (or Online) is showing, re-render and edit
    # the same message every 5 seconds so connections appearing,
    # going idle or closing show without tapping Refresh. Any other
    # tap or message in the chat cancels it; it also stops itself
    # after 5 minutes so a forgotten screen does not edit forever.

    AUTO_REFRESH_SECONDS = 5
    AUTO_REFRESH_MAX = 60

    @staticmethod
    def _auto_refresh_target(data):
        parts = str(data or "").split("|")
        if parts[0] == "login" and len(parts) >= 3:
            return ("login", parts[1], parts[2])
        if parts[:2] == ["refresh", "login"] and len(parts) >= 4:
            return ("login", parts[2], parts[3])
        if parts[0] == "online":
            return ("online", parts[1] if len(parts) > 1 else None,
                    None)
        if parts[:2] == ["refresh", "online"]:
            return ("online", parts[2] if len(parts) > 2 else None,
                    None)
        return None

    def _cancel_auto_refresh(self, chat_id):
        with self._auto_refresh_lock:
            self._auto_refresh_gen[chat_id] = \
                self._auto_refresh_gen.get(chat_id, 0) + 1

    def _start_auto_refresh(self, chat_id, message_id, target):
        if not message_id or target is None:
            return None
        with self._auto_refresh_lock:
            gen = self._auto_refresh_gen.get(chat_id, 0) + 1
            self._auto_refresh_gen[chat_id] = gen
        thread = threading.Thread(
            target=self._auto_refresh_worker,
            args=(chat_id, message_id, target, gen),
            name="auto-refresh", daemon=True)
        thread.start()
        return thread

    def _auto_refresh_worker(self, chat_id, message_id, target, gen):
        kind, proto, name = target
        for _ in range(self.AUTO_REFRESH_MAX):
            for _tick in range(self.AUTO_REFRESH_SECONDS * 2):
                time.sleep(0.5)
                with self._auto_refresh_lock:
                    if self._auto_refresh_gen.get(chat_id) != gen:
                        return
            try:
                if kind == "login":
                    screen = self.panel.login_screen(
                        _proto(proto), name)
                else:
                    screen = self.panel.online_screen(proto)
                text, keyboard = screen
                screen = (text + "\n\n🕐 Updated "
                          f"{datetime.datetime.now():%H:%M:%S}",
                          keyboard)
                payload = self._payload(chat_id, screen)
                payload["message_id"] = message_id
                # Direct edit, never edit(): its send-a-new-message
                # fallback would spam the chat every 5 seconds if
                # the screen message was deleted.
                self.call("editMessageText", payload, timeout=5)
            except Exception:
                return

    def handle_update(self, update, admins):
        callback = update.get("callback_query")
        if callback:
            sender = (callback.get("from") or {}).get("id")
            if not is_admin(sender, admins):
                return
            message = callback.get("message") or {}
            chat_id = (message.get("chat") or {}).get("id")
            if chat_id is None:
                self.call("answerCallbackQuery",
                          {"callback_query_id": callback.get("id")})
                return
            self.panel.toast = None
            if self._auto_refresh_target(
                    callback.get("data")) is None:
                self._cancel_auto_refresh(chat_id)
            if str(callback.get("data") or "").startswith("payload|"):
                kind = str(callback["data"]).split("|", 1)[1]
                try:
                    sent = self.send(
                        chat_id,
                        (self.panel.payload_message(kind), None))
                    if isinstance(sent, dict) \
                            and sent.get("message_id") is not None:
                        self.schedule_delete(chat_id,
                                             sent["message_id"])
                except Exception as exc:
                    self.send(chat_id, self.error_screen(exc))
                with contextlib.suppress(Exception):
                    self.call("answerCallbackQuery",
                              {"callback_query_id": callback.get("id")})
                return
            if str(callback.get("data") or "").startswith("ovpnfile|"):
                kind = str(callback["data"]).split("|", 1)[1]
                try:
                    filename, data, caption = \
                        self.panel.ovpn_document(kind)
                    sent = self.send_document(chat_id, filename, data,
                                              caption)
                    if isinstance(sent, dict) \
                            and sent.get("message_id") is not None:
                        self.schedule_delete(chat_id,
                                             sent["message_id"])
                    answer_text = None
                except Exception as exc:
                    self.send(chat_id, self.error_screen(exc))
                    answer_text = None
                with contextlib.suppress(Exception):
                    self.call("answerCallbackQuery",
                              {"callback_query_id": callback.get("id")})
                return
            if callback.get("data") == "speedtest|run":
                self.panel.refresh_language()
                with contextlib.suppress(Exception):
                    self.call("answerCallbackQuery",
                              {"callback_query_id": callback.get("id"),
                               "text": t("Running Ookla Speedtest…")})
                self.flows.pop((chat_id, sender), None)
                self._start_speedtest(chat_id, message.get("message_id"))
                return
            try:
                screen, flow, clear = self.panel.handle_callback(
                    callback.get("data"))
                if str(callback.get("data") or "").startswith("lang|"):
                    # The screen already redrew in the new language;
                    # bring the typed-command descriptions with it.
                    with contextlib.suppress(Exception):
                        self.set_commands()
            except Exception as exc:
                screen, flow, clear = (
                    self.error_screen(
                        exc, self.panel._system_back(callback.get("data"))),
                    None, True)
            # Answered after the work so Refresh can toast; an unchanged
            # card is swallowed in edit(), so the toast is the feedback.
            answer = {"callback_query_id": callback.get("id")}
            if self.panel.toast:
                answer["text"] = self.panel.toast
            with contextlib.suppress(Exception):
                self.call("answerCallbackQuery", answer)
            key = (chat_id, sender)
            if clear:
                self.flows.pop(key, None)
            if flow:
                self.flows[key] = flow
            if screen:
                if message.get("message_id"):
                    self.edit(chat_id, message["message_id"], screen)
                else:
                    self.send(chat_id, screen)
            target = self._auto_refresh_target(callback.get("data"))
            if target is not None and screen:
                self._start_auto_refresh(
                    chat_id, message.get("message_id"), target)
            else:
                self._cancel_auto_refresh(chat_id)
            return
        message = update.get("message") or {}
        if (message.get("chat") or {}).get("id") is not None:
            self._cancel_auto_refresh(message["chat"]["id"])
        sender = (message.get("from") or {}).get("id")
        chat_id = (message.get("chat") or {}).get("id")
        if chat_id is None or not is_admin(sender, admins):
            return
        text = message.get("text") or ""
        command, args = parse_command(text)
        key = (chat_id, sender)
        if command is None and key in self.flows:
            flow = self.flows[key]
            steps = (self.panel.create_steps(flow["proto"])
                     if flow["type"] == "create" else [])
            is_password = bool(flow.get("secret")) or (
                bool(steps) and flow["step"] < len(steps) \
                and steps[flow["step"]][0] == "password")
            if is_password and message.get("message_id"):
                with contextlib.suppress(Exception):
                    self.call("deleteMessage",
                              {"chat_id": chat_id,
                               "message_id": message["message_id"]})
            try:
                screen, finished = self.panel.advance_flow(flow, text)
            except Exception as exc:
                screen, finished = (
                    self.error_screen(
                        exc, self.panel._system_back(flow=flow)), True)
            if finished:
                self.flows.pop(key, None)
            self.send(chat_id, screen)
            return
        if command is None:
            return
        self.flows.pop(key, None)
        try:
            screen = self.panel.handle_command(command, args)
        except Exception as exc:
            screen = self.error_screen(
                exc, self.panel._system_back(command))
        self.send(chat_id, screen)

    def poll(self, admins):
        offset, delay = None, 1
        while True:
            try:
                payload = {"timeout": POLL_TIMEOUT,
                           "allowed_updates": ["message", "callback_query"]}
                if offset is not None:
                    payload["offset"] = offset
                updates = self.call("getUpdates", payload,
                                    timeout=POLL_TIMEOUT + 15) or []
                delay = 1
            except urllib.error.HTTPError as exc:
                if exc.code in (401, 403, 404):
                    raise SystemExit(
                        f"Telegram rejected the bot token (HTTP {exc.code}); "
                        f"run menu setup-telegram again")
                print(f"Telegram HTTP {exc.code}, retrying in {delay}s",
                      file=sys.stderr, flush=True)
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            except (urllib.error.URLError, OSError, ValueError,
                    RuntimeError) as exc:
                print(f"poll failed ({self._scrub(exc)}), retrying in "
                      f"{delay}s", file=sys.stderr, flush=True)
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            for update in updates:
                offset = update.get("update_id", offset or 0) + 1
                try:
                    self.handle_update(update, admins)
                except Exception as exc:
                    print(f"reply failed: {self._scrub(exc)}",
                          file=sys.stderr, flush=True)


def main():
    token, admins = load_config()
    bot = Telegram(token, panel=Panel())
    try:
        me = bot.call("getMe")
        bot.set_commands()
        print(f"unified-vps-panel Telegram panel @{(me or {}).get('username', '?')} "
              f"listening for {len(admins)} admin(s)", flush=True)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404):
            raise SystemExit(f"Telegram rejected the bot token "
                             f"(HTTP {exc.code}); run menu setup-telegram")
        print(f"getMe failed (HTTP {exc.code}); polling anyway",
              file=sys.stderr, flush=True)
    except (urllib.error.URLError, OSError, ValueError, RuntimeError) as exc:
        print(f"getMe failed ({bot._scrub(exc)}); polling anyway",
              file=sys.stderr, flush=True)
    bot.resume_pending_deletes()
    bot.poll(admins)


if __name__ == "__main__":
    main()
