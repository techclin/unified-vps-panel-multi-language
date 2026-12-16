"""System & Tools alignment tests, all 14 languages: fake state, mocked
subprocess/systemd.

Nothing here restarts, updates, uninstalls, touches TLS or talks to a
network. The one real child process is `python3 -c print(...)`, to prove
a detached job's log captures child output as well as manage.py's own.
"""
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="system-tools-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_MANAGE": str(ROOT / "manage.py"),
    "VPS_AUTOSCRIPT_PANEL_AUTH": os.path.join(TMP, "web-panel.json"),
    "VPS_AUTOSCRIPT_UNINSTALL_LOG": os.path.join(TMP, "uninstall.log"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})
pathlib.Path(TMP, "state.json").write_text(json.dumps(
    {"version": 2, "domain": "example.com", "ssh": [], "xray": [],
     "hysteria": [], "dnstt": {}}))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_under_test", "manage.py")
telegram = load("telegram_under_test", "telegram_bot.py")

EXPECTED = [
    ("service-status", "Service status", ""),
    ("restart-services", "Restart services", ""),
    ("ports", "Ports", ""),
    ("system-information", "System information", ""),
    ("bandwidth", "Bandwidth", "vnstat"),
    ("speedtest", "Speedtest (Ookla)", "official"),
    ("speedtest-history", "Speedtest history", "last 20"),
    ("change-domain", "Change domain", ""),
    ("fix-tls-certificate", "Fix TLS certificate", ""),
    ("renew-tls-certificate", "Renew TLS certificate", ""),
    ("cloudflare-dns", "Cloudflare DNS", "your token"),
    ("clear-cache", "Clear cache", ""),
    ("clear-logs", "Clear logs", ""),
    ("speed-limit", "Speed limit", "tc"),
    ("autokill-multi-login", "Autokill multi-login", ""),
    ("quic-block", "QUIC block", "Xray streaming"),
    ("slowdns", "SlowDNS", "status/setup"),
    ("update-script", "Update script", "from GitHub"),
    ("uninstall", "Uninstall", "danger"),
]


def fake_backends(mg):
    """Patch every read a panel screen needs; returns the patchers."""
    def printer(text):
        return lambda *a, **k: print(text)
    slow = {"script_present": True, "script_path": "/x/slowdns-setup.sh",
            "udp53_listening": True, "units": {}, "setup_possible": False,
            "refusal": "UDP 53 is the Hysteria/DNSTT multiplexer",
            "note": mg.SLOWDNS_NOTE}
    info = {"domain": "example.com", "version": "1.0.0",
            "os": "Ubuntu 22.04", "kernel": "6.8", "machine": "x86_64",
            "ram_total": 2**30, "ram_available": 2**29, "swap": 0,
            "disk_used": 2**30, "disk_total": 2**34, "disk_free": 2**33,
            "uptime": "2d 3h", "load": (0.1, 0.2, 0.3), "cert_days": 42,
            "accounts": {"ssh": 2, "xray": 3, "hysteria": 1,
                         "disabled": 0},
            "tcp_listening": [22, 443], "tcp_missing": [],
            "udp_listening": [53, 443], "hysteria_unit": "active",
            "hysteria_udp443": True, "udp53_unit": "active",
            "dnstt_unit": "inactive", "dnstt_domain": "",
            "hopping": "20000-50000", "web_url": "https://example.com:2083",
            "web_configured": True, "web_unit": "active",
            "web_port": 2083, "web_listening": True}
    patches = [
        mock.patch.object(mg, "_service_states", return_value={"Xray": "green"}),
        mock.patch.object(mg, "service_status_data", return_value={
            "services": [{"label": "Xray", "state": "green"},
                         {"label": "SSH", "state": "red"},
                         {"label": "Nginx", "state": "amber"}],
            "optional": [{"label": "DNSTT", "state": None},
                         {"label": "SlowDNS", "state": "green"}]}),
        mock.patch.object(mg, "ports_status", return_value=[
            {"proto": "tcp", "ports": "22", "what": "OpenSSH",
             "mark": "up", "level": "green", "loopback": False},
            {"proto": "udp", "ports": "443", "what": "Hysteria2",
             "mark": "off", "level": "red", "loopback": False},
            {"proto": "tcp", "ports": "10085", "what": "Xray API",
             "mark": "up", "level": "green", "loopback": True}]),
        mock.patch.object(mg, "system_info_data", return_value=info),
        mock.patch.object(mg, "bandwidth_data", return_value={
            "totals": (2**20, 2**19, 2**30, 2**29), "vnstat": True,
            "interfaces": [{"name": "eth0", "received": 2**20,
                            "sent": 2**19}]}),
        mock.patch.object(mg, "autokill_status", return_value={
            "unit": "vps-autoscript-enforce.timer", "enabled": True,
            "active": True}),
        mock.patch.object(mg, "default_interface", return_value="eth0"),
        mock.patch.object(mg, "service_status", printer("xray active")),
        mock.patch.object(mg, "ports_report",
                          printer("tcp 443 HAProxy  [up]")),
        mock.patch.object(mg, "system_info", printer("domain: example.com")),
        mock.patch.object(mg, "bandwidth", printer("vnstat table")),
        mock.patch.object(mg, "_vnstat_totals", return_value=None),
        mock.patch.object(mg, "_cert_days", return_value=42),
        mock.patch.object(mg, "speedtest_history", return_value=[]),
        mock.patch.object(mg, "last_speedtest", return_value=None),
        mock.patch.object(mg, "slowdns_status", return_value=slow),
        mock.patch.object(mg, "slowdns", printer("SlowDNS status")),
    ]
    for patcher in patches:
        patcher.start()
    return patches


class Base(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(manage.SYSTEM_JOBS_DIR, ignore_errors=True)
        self.addCleanup(lambda: shutil.rmtree(
            manage.SYSTEM_JOBS_DIR, ignore_errors=True))

    def job_record(self, tool="clear-cache", **kw):
        record = {"id": "a" * 16, "tool": tool,
                  "label": manage.system_tool(tool)[2], "params": {},
                  "surface": "web", "state": "running",
                  "created": time.time(), "finished": None, "error": "",
                  "boot_id": manage._boot_id(), "delay": 0}
        record.update(kw)
        manage._write_system_job(record)
        return record


class RegistryAndValidators(Base):
    def test_registry_is_the_terminal_19(self):
        self.assertEqual([(t, l, h) for t, l, h, _k in manage.SYSTEM_TOOLS],
                         EXPECTED)

    def test_terminal_menu_uses_registry(self):
        source = (ROOT / "manage.py").read_text()
        self.assertIn("for tid, label, hint, _kind in SYSTEM_TOOLS", source)

    def test_autokill_typo_never_disables(self):
        with mock.patch.object(manage, "system_run") as run:
            for bad in ("enabel", "on", "yes", "", "disable "):
                with self.assertRaises(manage.ManageError):
                    manage.autokill_settings(bad)
            run.assert_not_called()

    def test_speed_limit_rejects_non_finite_and_negative(self):
        state = manage.load_state()
        for bad in (float("inf"), float("-inf"), float("nan"), -1, 0,
                    "inf", "nan", None, "fast"):
            with self.assertRaises(manage.ManageError):
                manage.limit_speed(state, "set", bad)

    def test_bandwidth_empty_vnstat_says_so(self):
        import contextlib, io
        out = io.StringIO()
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage.shutil, "which",
                                  return_value="/usr/bin/vnstat"), \
                mock.patch.object(manage.subprocess, "run",
                                  return_value=subprocess.CompletedProcess(
                                      [], 0, "", "")), \
                contextlib.redirect_stdout(out):
            manage.bandwidth()
        self.assertIn("vnstat has no data yet", out.getvalue())

    def test_cloudflare_token_parameter_never_in_result(self):
        calls = []
        def api(token, method, path, payload=None, opener=None):
            calls.append((token, method, path))
            if path.startswith("/zones?name="):
                return [{"id": "z", "name": "example.com"}]
            if method == "GET":
                return [{"id": "1"}, {"id": "2"}]
            return {}
        with mock.patch.object(manage, "_cloudflare", api), \
                mock.patch.object(manage, "server_ipv4",
                                  return_value="8.8.8.8"):
            result = manage.cloudflare_dns(manage.load_state(),
                                           token="SECRET-TOKEN")
        self.assertEqual(result["action"], "updated")
        self.assertEqual(result["other_records"], 1)
        self.assertNotIn("SECRET-TOKEN", json.dumps(result))
        self.assertTrue(all(c[0] == "SECRET-TOKEN" for c in calls))

    def test_slowdns_refusal_and_legacy_password_by_env(self):
        state = manage.load_state()
        with mock.patch.object(manage, "unit_exists", return_value=True):
            with self.assertRaises(manage.ManageError) as ctx:
                manage.slowdns(state, "setup", ns="t.example.com",
                               password="pw")
            self.assertIn("multiplexer", str(ctx.exception))
        seen = {}
        def fake_run(cmd, **kw):
            seen.update(cmd=cmd, kw=kw)
            return subprocess.CompletedProcess(cmd, 0, "up", "")
        with mock.patch.object(manage, "unit_exists", return_value=False), \
                mock.patch.object(manage.os, "access", return_value=True), \
                mock.patch.object(manage, "system_run", fake_run):
            out = manage.slowdns(state, "setup", ns="t.example.com",
                                 password="SECRET-PW")
        self.assertEqual(out, "up")
        self.assertNotIn("SECRET-PW", seen["cmd"])
        self.assertEqual(seen["kw"]["env"]["SLOWDNS_PASSWORD"], "SECRET-PW")


class JobRunner(Base):
    def test_start_is_detached_params_by_file_and_exclusive(self):
        with mock.patch.object(manage.subprocess, "run",
                               return_value=subprocess.CompletedProcess(
                                   [], 0, "", "")) as run, \
                mock.patch.object(manage, "check_new_domain",
                                  return_value="example.com"):
            record = manage.start_system_job(
                "change-domain", {"domain": "new.example.com"},
                surface="telegram")
            with self.assertRaises(manage.ManageError):
                manage.start_system_job("clear-cache")
        cmd = run.call_args[0][0]
        self.assertEqual(cmd[0], "systemd-run")
        self.assertIn("--collect", cmd)
        self.assertIn("--no-block", cmd)  # else systemd-run waits for the job
        self.assertIn("--service-type=oneshot", cmd)
        self.assertEqual(cmd[-3:], ["system-job", "run", record["id"]])
        self.assertNotIn("new.example.com", cmd)
        saved = manage.system_job(record["id"])
        self.assertEqual(saved["params"], {"domain": "new.example.com"})
        self.assertEqual(oct(os.stat(
            manage._system_job_paths(record["id"])[0]).st_mode)[-3:], "600")

    def test_secrets_and_unknown_tools_cannot_be_jobs(self):
        for tool, params in (("cloudflare-dns", {"token": "x"}),
                             ("clear-cache", {"token": "x"}),
                             ("speedtest", {}), ("nope", {})):
            with self.assertRaises(manage.ManageError):
                manage.start_system_job(tool, params)

    def test_worker_captures_child_output_and_reports_done(self):
        self.job_record()
        def fake():
            print("own output")
            subprocess.run([sys.executable, "-c", "print('child output')"])
        with mock.patch.object(manage, "clear_cache", fake):
            self.assertEqual(manage.run_system_job("a" * 16), 0)
        record = manage.system_job("a" * 16)
        self.assertEqual(record["state"], "done")
        self.assertIn("own output", record["log_tail"])
        self.assertIn("child output", record["log_tail"])

    def test_worker_failure_and_interrupted(self):
        self.job_record()
        with mock.patch.object(manage, "clear_cache",
                               side_effect=manage.ManageError("nope")):
            self.assertEqual(manage.run_system_job("a" * 16), 1)
        self.assertEqual(manage.system_job("a" * 16)["error"], "nope")
        self.job_record(id="b" * 16, boot_id="another-boot")
        self.assertEqual(manage.system_job("b" * 16)["state"],
                         "interrupted")

    def test_restart_skips_legacy_stunnel(self):
        # Live 2026-12-13: restarting disabled stunnel4 beside our own
        # unit timed out after 5 min and its orphan held 445/777.
        present = {"ssh", "stunnel4", "vps-autoscript-stunnel"}
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage, "unit_exists",
                                  side_effect=lambda u: u in present), \
                mock.patch.object(manage, "_unit_active",
                                  return_value=False, create=True), \
                mock.patch.object(manage, "system_run") as run:
            manage.restart_services()
        cmd = run.call_args[0][0]
        self.assertIn("vps-autoscript-stunnel", cmd)
        self.assertNotIn("stunnel4", cmd)

    def test_sync_mutation_refused_while_job_runs(self):
        self.job_record()
        with self.assertRaises(manage.ManageError):
            with manage.system_mutation_lock():
                pass

    def test_update_two_step_same_file_and_bot_restart(self):
        # A fake released list and a fake installer: the exact-commit
        # download is hash-checked, then that same file is what runs.
        script = ("#!/bin/bash\n"
                  'SCRIPT_EDITION="unified-vps-panel-multi-language"\n'
                  'SCRIPT_VERSION="1.1.0"\n'
                  + "# padding\n" * 200).encode()
        digest = hashlib.sha256(script).hexdigest()
        commit = "b" * 40
        manifest = {"edition": manage.EDITION, "versions": [
            {"version": "1.0.0", "commit": "a" * 40,
             "installer_sha256": "c" * 64, "released": "2026-01-01",
             "state_version": 2},
            {"version": "1.1.0", "commit": commit,
             "installer_sha256": digest, "released": "2026-02-01",
             "state_version": 2}]}
        pathlib.Path(manage.VERSION_FILE).write_text(json.dumps(
            {"edition": manage.EDITION, "version": "1.0.0",
             "installer_sha256": "c" * 64,
             "installed_at": "2026-01-01T00:00:00Z"}))
        self.addCleanup(lambda: pathlib.Path(
            manage.VERSION_FILE).unlink(missing_ok=True))
        response = mock.MagicMock()
        response.read.return_value = script
        response.__enter__ = lambda s: s
        response.__exit__ = lambda *a: False
        with mock.patch.object(manage.urllib.request, "urlopen",
                               return_value=response) as urlopen:
            info = manage.download_release(
                "1.1.0", "update", manage.load_state(),
                manifest=manifest)
        self.assertEqual(urlopen.call_args[0][0],
                         f"{manage.REPO_RAW_BASE}/{commit}/install.sh")
        self.assertIn(manage.SYSTEM_JOBS_DIR, info["path"])
        with mock.patch.object(manage, "backup",
                               return_value="/root/backup.json"), \
                mock.patch.object(manage, "system_run") as run, \
                mock.patch.object(manage, "_unit_active", return_value=True):
            manage.run_update(manage.load_state(), info["sha256"])
        self.assertEqual(run.call_args_list[0][0][0][:2],
                         ["bash", info["path"]])
        self.assertEqual(
            run.call_args_list[0][1]["env"]["VPS_AUTOSCRIPT_RAW"],
            f"{manage.REPO_RAW_BASE}/{commit}")
        self.assertIn("vps-autoscript-telegram",
                      run.call_args_list[1][0][0])
        pathlib.Path(info["path"]).write_bytes(b"tampered")
        with self.assertRaises(manage.ManageError):
            manage.run_update(manage.load_state(), info["sha256"])

    def test_secret_tool_in_memory_only(self):
        record = manage.start_secret_tool(
            "cloudflare-dns", lambda: {"message": "done, no secret"})
        for _ in range(100):
            status = manage.secret_tool_status(record["id"])
            if status["state"] != "running":
                break
            time.sleep(0.01)
        self.assertEqual(status["log_tail"], "done, no secret")
        files = [p for p in pathlib.Path(manage.SYSTEM_JOBS_DIR).rglob("*")
                 if p.is_file()]
        self.assertEqual([p.name for p in files], [".lock"])


def buttons(screen):
    return [b for row in screen[1].get("inline_keyboard", []) for b in row]


class TelegramPanel(Base):
    def setUp(self):
        super().setUp()
        self.patches = fake_backends(manage)
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.panel = telegram.Panel(mg=manage)

    def test_hub_lists_19_in_order_callbacks_fit(self):
        # Short index, then the exact 19 across four groups.
        screen = self.panel.system_tools_screen()
        self.assertEqual([b["callback_data"] for b in buttons(screen)],
                         ["st|g|1", "st|g|2", "st|g|3", "st|g|4", "menu"])
        seen = []
        for number, (_gid, _label, first, last) in enumerate(
                manage.SYSTEM_TOOL_GROUPS, 1):
            group = self.panel.system_group_screen(number)
            self.assertIn(f"{number}/4", group[0])
            rows = group[1]["inline_keyboard"]
            tool_buttons = [r[0] for r in rows[:last - first + 1]]
            seen += [b["callback_data"][3:] for b in tool_buttons]
            for n, button in zip(range(first, last + 1), tool_buttons):
                _t, label, hint = EXPECTED[n - 1]
                self.assertTrue(button["text"].startswith(f"{n}. {label}"))
                if hint:
                    self.assertIn(hint, button["text"])
            self.assertEqual([b["callback_data"] for b in rows[-2]],
                             [f"st|g|{(number - 2) % 4 + 1}",
                              f"st|g|{number % 4 + 1}"])
            self.assertEqual([b["callback_data"] for b in rows[-1]],
                             ["system", "menu"])
            for b in buttons(group):
                self.assertLessEqual(
                    len(b.get("callback_data", "").encode()), 64)
                b["callback_data"].encode("ascii")
        self.assertEqual(seen, [t for t, _l, _h in EXPECTED])

    def test_every_tool_screen_opens_on_shared_backend(self):
        for tid, _label, _hint in EXPECTED:
            screen = self.panel.system_tool_screen(tid)
            self.assertTrue(screen[0], tid)
            for b in buttons(screen):
                self.assertLessEqual(
                    len(b.get("callback_data", "").encode()), 64, tid)

    def test_confirm_cancel_and_one_time_token(self):
        screen = self.panel.system_tool_screen("restart-services")
        self.assertEqual([b.get("callback_data")
                          for b in screen[1]["inline_keyboard"][-1]],
                         ["st|g|1", "menu"])
        token = [b["callback_data"] for b in buttons(screen)
                 if b.get("callback_data", "").startswith("st|confirm|")][0]
        record = {"id": "c" * 16, "tool": "restart-services",
                  "label": "Restart services", "state": "running",
                  "elapsed": 0, "error": "", "log_tail": ""}
        with mock.patch.object(manage, "start_system_job",
                               return_value=record) as start, \
                mock.patch.object(manage, "system_job", return_value=record):
            self.panel.handle_callback(token)
            start.assert_called_once_with("restart-services", {},
                                          surface="telegram")
            with self.assertRaises(ValueError):
                self.panel.handle_callback(token)

    def test_change_domain_and_speed_limit_validation(self):
        flow = self.panel._system_flow("change-domain", "domain")
        screen, finished = self.panel._advance_system_flow(flow, "not a domain")
        self.assertFalse(finished)
        flow = self.panel._system_flow("speed-limit", "mbps")
        _screen, finished = self.panel._advance_system_flow(flow, "inf")
        self.assertFalse(finished)

    def test_typed_run_and_delete(self):
        flow = self.panel._system_flow("update-script", "run",
                                       {"sha256": "d" * 64})
        screen, finished = self.panel._advance_system_flow(flow, "run")
        self.assertIn("cancelled", screen[0])
        flow = self.panel._system_flow("uninstall", "delete")
        screen, _f = self.panel._advance_system_flow(flow, "delete")
        self.assertIn("cancelled", screen[0])
        with mock.patch.object(manage, "start_system_job",
                               return_value={"id": "e" * 16}) as start:
            flow = self.panel._system_flow("uninstall", "delete")
            screen, _f = self.panel._advance_system_flow(flow, "DELETE")
        start.assert_called_once()
        self.assertIn("no completion message", screen[0])

    def test_admin_only_and_secret_message_deleted_first(self):
        bot = telegram.Telegram("fake", panel=self.panel)
        calls = []
        bot.call = lambda method, payload=None, timeout=30: \
            calls.append(method) or {}
        bot.handle_update({"message": {"from": {"id": 9},
                                       "chat": {"id": 1},
                                       "text": "/menu"}}, {7})
        self.assertEqual(calls, [])
        flow = self.panel._system_flow("cloudflare-dns", "token",
                                       secret=True)
        bot.flows[(1, 7)] = flow
        with mock.patch.object(
                manage, "cloudflare_dns",
                return_value={"message": "updated"}) as cf:
            bot.handle_update({"message": {"from": {"id": 7},
                                           "chat": {"id": 1},
                                           "message_id": 5,
                                           "text": "SECRET-TOKEN"}}, {7})
            for _ in range(100):
                if cf.called:
                    break
                time.sleep(0.01)
        self.assertEqual(calls[0], "deleteMessage")
        self.assertEqual(cf.call_args[1]["token"], "SECRET-TOKEN")
        for path in pathlib.Path(manage.SYSTEM_JOBS_DIR).rglob("*"):
            if path.is_file():
                self.assertNotIn("SECRET-TOKEN", path.read_text(
                    errors="replace"))


web = load("web_under_test", "web_panel.py")


class WebPanel(Base):
    def setUp(self):
        super().setUp()
        self.patches = fake_backends(web.manage)
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.session = {"username": "admin", "csrf": "csrf-token",
                        "flash": []}
        self.state = web.manage.load_state()

    def handler(self):
        handler = object.__new__(web.PanelHandler)
        handler.result = []
        handler.redirect = lambda url, extra=(): \
            handler.result.append(("redirect", url))
        handler.send_html = lambda text, status=200, extra=(): \
            handler.result.append(("html", status, text))
        return handler

    def test_hub_lists_19_in_order(self):
        html = web.system_page(self.session, self.state)
        for _gid, label, _f, _l in web.manage.SYSTEM_TOOL_GROUPS:
            self.assertIn(label.replace("&", "&amp;"), html)
        self.assertNotIn("/system/tools/", html)
        seen = []
        for number in range(1, 5):
            page = web.system_group_page(self.session, self.state, number)
            self.assertIn(f"{number}/4", page)
            found = re.findall(r"<h2>(\d+)\. ([^<]+)</h2>", page)
            seen += found
            self.assertIn(web._system_group_url((number - 2) % 4 + 1), page)
            self.assertIn(web._system_group_url(number % 4 + 1), page)
            self.assertIn('href="/system"', page)
            self.assertIn('href="/"', page)
        self.assertEqual(seen, [(str(i), label) for i, (_t, label, _h)
                                in enumerate(EXPECTED, 1)])

    def test_every_tool_page_and_quic_moved(self):
        for tid, _label, _hint in EXPECTED:
            html = (web.speedtest_page(self.session, self.state)
                    if tid == "speedtest" else
                    web.system_tool_page(self.session, self.state, tid))
            self.assertIn("System &amp; Tools", html, tid)
        settings = web.settings_page(self.session, self.state)
        self.assertIn("/system/tools/quic-block", settings)
        self.assertNotIn("/settings/quic", settings)

    def test_csrf_and_auth(self):
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        handler.path = "/system/tools/clear-cache"
        handler.current_session = lambda: ("t", dict(self.session))
        handler.read_form = lambda: {"csrf": "wrong", "action": "start"}
        handler.do_POST()
        self.assertEqual(handler.result[0][1], 403)
        handler = self.handler()
        handler.path = "/system/tools/clear-cache"
        anon = dict(self.session, username=None)
        handler.current_session = lambda: ("t", anon)
        handler.read_form = lambda: {"csrf": "csrf-token",
                                     "action": "start"}
        handler.do_POST()
        self.assertEqual(handler.result[0], ("redirect", "/login"))

    def test_actions_route_to_shared_backend(self):
        handler = self.handler()
        with mock.patch.object(web.manage, "start_system_job",
                               return_value={"id": "f" * 16}) as start:
            handler._system_action(self.session, "fix-tls-certificate",
                                   {"action": "start"})
        start.assert_called_once_with("fix-tls-certificate", surface="web")
        self.assertEqual(handler.result[0][1], "/system/jobs/" + "f" * 16)
        with self.assertRaises(ValueError):
            handler._system_action(self.session, "update-script",
                                   {"action": "run", "confirm": "run",
                                    "sha256": "d" * 64})
        # Real backend validator, under the real mutating lock.
        with self.assertRaises(web.manage.ManageError):
            handler._system_action(self.session, "speed-limit",
                                   {"action": "set", "mbps": "inf"})

    def test_cloudflare_secret_and_uninstall_reauth(self):
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        with mock.patch.object(web.manage, "cloudflare_dns",
                               return_value={"message": "updated"}) as cf:
            handler._system_action(self.session, "cloudflare-dns",
                                   {"action": "start",
                                    "token": "SECRET-TOKEN"})
            for _ in range(100):
                if cf.called:
                    break
                time.sleep(0.01)
        self.assertEqual(cf.call_args[1]["token"], "SECRET-TOKEN")
        for path in pathlib.Path(web.manage.SYSTEM_JOBS_DIR).rglob("*"):
            if path.is_file():
                self.assertNotIn("SECRET-TOKEN",
                                 path.read_text(errors="replace"))
        with mock.patch.object(web.manage, "start_system_job") as start:
            with self.assertRaises(ValueError):
                handler._system_action(
                    self.session, "uninstall",
                    {"action": "start", "confirm": "DELETE",
                     "current_password": "wrong-password"})
            with self.assertRaises(ValueError):
                handler._system_action(
                    self.session, "uninstall",
                    {"action": "start", "confirm": "delete",
                     "current_password": "a-long-password"})
            start.assert_not_called()
            handler._system_action(
                self.session, "uninstall",
                {"action": "start", "confirm": "DELETE",
                 "current_password": "a-long-password"})
            start.assert_called_once_with("uninstall", surface="web")
        self.assertIn("no completion page", handler.result[-1][2])


    def test_get_routes_and_job_status_json(self):
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        handler.current_session = lambda: ("t", dict(self.session))
        handler.send_json = lambda data, status=200: \
            handler.result.append(("json", data))
        handler.path = "/system/tools/ports"
        handler.do_GET()
        self.assertIn("3. Ports", handler.result[-1][2])
        record = {"id": "a" * 16, "tool": "clear-cache",
                  "label": "Clear cache", "state": "done", "elapsed": 3,
                  "error": "", "log_tail": "ok", "params": {}}
        with mock.patch.object(web.manage, "system_job",
                               return_value=record):
            handler.path = "/system/jobs/" + "a" * 16 + "/status"
            handler.do_GET()
        self.assertEqual(handler.result[-1][1]["state"], "done")
        self.assertNotIn("params", handler.result[-1][1])


def switch_language(code):
    """The one global setting, then sync the web module's own manage
    instance the way its next request would (load_state)."""
    with mock.patch.object(manage, "_banner_language_switch"):
        manage.set_language(manage.load_state(), code)
    web.manage.load_state()


class GroupedPanels(Base):
    """Four groups, exact Back and styled results on every panel."""

    def setUp(self):
        super().setUp()
        switch_language("en")
        self.patches = fake_backends(manage) + fake_backends(web.manage)
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.addCleanup(switch_language, "en")
        self.panel = telegram.Panel(mg=manage)
        self.session = {"username": "admin", "csrf": "csrf-token",
                        "flash": []}
        self.state = manage.load_state()

    def test_groups_cover_19_once(self):
        self.assertEqual(
            [(g, f, l) for g, _n, f, l in manage.SYSTEM_TOOL_GROUPS],
            [("status-performance", 1, 7), ("domain-tls", 8, 11),
             ("maintenance-controls", 12, 17), ("script-danger", 18, 19)])
        seen = [tid for n in range(1, 5)
                for _n, tid, *_r in manage.system_group_tools(n)]
        self.assertEqual(seen, [t for t, _l, _h in EXPECTED])
        with self.assertRaises(manage.ManageError):
            manage.system_group("nope")

    def test_telegram_index_job_back_every_option_and_old_callbacks(self):
        self.assertNotIn("Job status",
                         str(self.panel.system_tools_screen()))
        self.job_record()
        index = self.panel.system_tools_screen()
        self.assertIn("st|job|" + "a" * 16,
                      [b["callback_data"] for b in buttons(index)])
        for tid, _l, _h in EXPECTED:
            screen = self.panel.system_tool_screen(tid)
            last = screen[1]["inline_keyboard"][-1]
            self.assertEqual(
                [b["callback_data"] for b in last],
                [f"st|g|{manage.system_tool_group(tid)[0]}", "menu"], tid)
        # Old long-hub buttons and a hand-typed group still land safely.
        self.assertIn("3. Ports",
                      self.panel.handle_callback("st|ports")[0][0])
        self.assertIn("Status &amp; performance".replace("&amp;", "&"),
                      str(self.panel.handle_callback("st|g|9")[0]))
        self.assertEqual(self.panel._system_back("st|slowdns|setup"),
                         "st|g|3")
        bot = telegram.Telegram("fake", panel=self.panel)
        error = bot.error_screen(ValueError("<bad>"), "st|g|3")
        self.assertIn("&lt;bad&gt;", error[0])
        self.assertEqual([b["callback_data"] for b in buttons(error)],
                         ["st|g|3", "menu"])

    def test_styled_fixtures_no_raw_pre_and_escaping(self):
        reads = ("service-status", "ports", "system-information",
                 "bandwidth", "speed-limit", "autokill-multi-login",
                 "slowdns")
        for tid in reads:
            self.assertNotIn("<pre>", self.panel.system_tool_screen(tid)[0],
                             tid)
            self.assertNotIn(
                "<pre>", web.system_tool_page(
                    dict(self.session), web.manage.load_state(), tid), tid)
        text = self.panel.system_tool_screen("service-status")[0]
        self.assertLess(text.index("Needs attention"), text.index("Healthy"))
        self.assertIn("1 healthy · 2 need attention", text)
        self.assertIn("⚪ DNSTT", text)       # optional, not a failure
        # Option 3 is the Ports menu now; the styled table is its
        # View current ports screen.
        self.assertIn("All ports open",
                      self.panel.system_tool_screen("ports")[0])
        ports = self.panel.handle_callback("st|ports|view")[0][0]
        for word in ("Public ports", "UDP", "Loopback", "<code>tcp 22"):
            self.assertIn(word, ports)
        info = self.panel.system_tool_screen("system-information")[0]
        self.assertIn("example.com", info)
        self.assertIn("1.0.0", info)
        self.assertNotIn("CPU", info)
        self.assertLess(self.panel.system_tool_screen("bandwidth")[0]
                        .index("Today"),
                        self.panel.system_tool_screen("bandwidth")[0]
                        .index("Interface"))
        with mock.patch.object(manage, "service_status_data",
                               return_value={"services": [
                                   {"label": "<b>X</b>", "state": "green"}],
                                   "optional": []}):
            text = self.panel.system_tool_screen("service-status")[0]
            self.assertIn("All services healthy.", text)
            self.assertIn("&lt;b&gt;X&lt;/b&gt;", text)
        with mock.patch.object(manage, "bandwidth_data", return_value={
                "totals": None, "vnstat": True, "interfaces": []}):
            self.assertIn("vnstat has no data",
                          self.panel.system_tool_screen("bandwidth")[0])
        record = {"id": "a" * 16, "tool": "clear-cache",
                  "label": "Clear cache", "state": "failed", "elapsed": 3,
                  "error": "<oops>", "log_tail": "x" * 4000}
        with mock.patch.object(manage, "system_job", return_value=record):
            job = self.panel.system_job_screen("a" * 16)
        self.assertIn("Log tail", job[0])
        self.assertIn("&lt;oops&gt;", job[0])
        self.assertLess(len(job[0]), 4096)
        self.assertEqual([b["callback_data"]
                          for b in job[1]["inline_keyboard"][-1]],
                         ["st|g|3", "menu"])

    def _handler(self):
        handler = object.__new__(web.PanelHandler)
        handler.result = []
        handler.redirect = lambda url, extra=(): \
            handler.result.append(("redirect", url))
        handler.send_html = lambda text, status=200, extra=(): \
            handler.result.append(("html", status, text))
        handler.current_session = lambda: ("t", dict(self.session))
        return handler

    def test_web_routes_direct_auth_and_exact_back(self):
        web.set_credentials("admin", "a-long-password")
        handler = self._handler()
        for number in range(1, 5):
            handler.path = web._system_group_url(number)
            handler.do_GET()
            self.assertIn(f"{number}/4", handler.result[-1][2])
        handler.path = "/system/groups/nope"
        handler.do_GET()
        self.assertEqual(handler.result[-1][1], 404)
        handler.path = "/system/tools/slowdns"      # direct URL
        handler.do_GET()
        self.assertIn("17. SlowDNS", handler.result[-1][2])
        handler.current_session = lambda: (
            "t", dict(self.session, username=None))
        handler.path = web._system_group_url(1)
        handler.do_GET()
        self.assertEqual(handler.result[-1], ("redirect", "/login"))
        for tid, _l, _h in EXPECTED:
            page = (web.speedtest_page(dict(self.session),
                                       web.manage.load_state())
                    if tid == "speedtest" else
                    web.system_tool_page(dict(self.session),
                                         web.manage.load_state(), tid))
            self.assertIn(
                f'href="{web._system_group_url(manage.system_tool_group(tid)[0])}"',
                page, tid)
            self.assertIn("sysnav", page, tid)
        confirm = web.system_tool_page(dict(self.session),
                                       web.manage.load_state(),
                                       "clear-cache")
        self.assertIn('href="/system/groups/maintenance-controls"', confirm)

    def _terminal(self, answers):
        import contextlib, io
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=answers), \
                contextlib.redirect_stdout(out):
            manage._system_menu(self.state)
        return out.getvalue()

    def test_terminal_navigation_eof_ctrl_c_and_exact_group(self):
        text = self._terminal(["1", "N", "P", "B", "M"])
        self.assertIn("1/4", text)
        self.assertIn("2/4", text)
        text = self._terminal(["1", "p", "n", "b", "m"])   # wraps
        self.assertIn("4/4", text)
        self._terminal([EOFError()])                        # EOF: clean
        self._terminal(["1", KeyboardInterrupt(), "m"])     # Ctrl-C: index
        text = self._terminal(["1", "8", "b", "m"])
        self.assertIn("is not on this menu", text)
        with mock.patch.object(manage, "_terminal_service_status",
                               lambda state: print("STYLED")):
            text = self._terminal(["1", "1", "", "b", "m"])
        self.assertIn("STYLED", text)
        self.assertGreaterEqual(text.count("1/4"), 2)       # exact group
        self.job_record()
        self.assertIn("[J]", "\n".join(manage._system_index_lines(
            self.state, job=manage.latest_system_job())))

    def test_terminal_narrow_cjk_rtl_and_styled(self):
        import contextlib, io
        for code in ("en", "ar", "ur", "hi", "zh-CN", "ja", "ru"):
            switch_language(code)
            for width in (40, 60, 80):
                lines = (manage._system_index_lines(self.state, width)
                         + [line for n in range(1, 5)
                            for line in manage._system_group_lines(
                                self.state, n, width)])
                for line in lines:
                    self.assertLessEqual(manage._vlen(line), width,
                                         (code, width, line))
        switch_language("en")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            manage._terminal_service_status(self.state)
            manage._terminal_ports()
            manage._terminal_system_info(self.state)
            manage._terminal_bandwidth()
        text = out.getvalue()
        for word in ("Needs attention", "Public ports", "example.com",
                     "1.0.0", "Today"):
            self.assertIn(word, text)

    def test_representative_languages_styled(self):
        for code in ("es", "ar", "zh-CN"):
            switch_language(code)
            text = self.panel.system_tool_screen("service-status")[0]
            self.assertIn(manage.t("Needs attention"), text, code)
            self.assertIn("🟢 Xray", text, code)
            page = web.system_group_page(dict(self.session),
                                         web.manage.load_state(), 4)
            self.assertIn('dir="rtl"' if code == "ar" else 'dir="ltr"',
                          page, code)


class LanguageAlignment(Base):
    """All 19 in every language: translated words, stable machinery."""

    def setUp(self):
        super().setUp()
        self.patches = fake_backends(manage) + fake_backends(web.manage)
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.addCleanup(switch_language, "en")
        self.panel = telegram.Panel(mg=manage)
        self.session = {"username": "admin", "csrf": "csrf-token",
                        "flash": []}

    def test_catalogue_covers_every_new_string(self):
        import ast
        i18n = manage.i18n
        literals = set()
        for name in ("manage.py", "telegram_bot.py", "web_panel.py"):
            tree = ast.parse((ROOT / name).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name)
                        and node.func.id in ("t", "_") and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)):
                    literals.add(node.args[0].value)
        # Registry, details and notes are translated by key, not literal.
        for _tid, label, hint, _kind in manage.SYSTEM_TOOLS:
            literals.add(label)
            if hint:
                literals.add(hint)
        literals.update(manage.SYSTEM_TOOL_DETAILS.values())
        literals.update(label for _g, label, _f, _l
                        in manage.SYSTEM_TOOL_GROUPS)
        literals.update(row[2] for row in manage.PORT_TABLE)
        literals.update((manage.AUTOKILL_NOTE, manage.SLOWDNS_NOTE,
                         manage.QUIC_NOTE, "running", "done", "failed",
                         "interrupted", manage.PORTS_NOTE,
                         manage.PORTS_CLOSE_ALL_WARNING,
                         "Specific opened", "Specific closed"))
        literals.update(label for _i, label in manage.PORTS_OPTIONS)
        self.assertEqual(literals - set(i18n.MESSAGES), set())
        self.assertEqual(len(i18n.LANGUAGE_CODES), 14)
        for code in i18n.LANGUAGE_CODES[1:]:
            rows = i18n.TRANSLATIONS[code]
            self.assertEqual(len(rows), len(i18n.MESSAGES), code)
            for source in literals:
                translated = rows[i18n.MESSAGES.index(source)]
                self.assertTrue(translated.strip(), (code, source))
                self.assertEqual(i18n.placeholders(translated),
                                 i18n.placeholders(source),
                                 (code, source))
                for word in ("RUN", "DELETE"):
                    if word in source:
                        self.assertIn(word, translated, (code, source))

    def test_hubs_in_english_spanish_arabic_chinese(self):
        for code in ("en", "es", "ar", "zh-CN"):
            switch_language(code)
            t = manage.t
            screen = self.panel.system_tools_screen()
            self.assertEqual([b["callback_data"] for b in buttons(screen)],
                             ["st|g|1", "st|g|2", "st|g|3", "st|g|4",
                              "menu"], code)
            for _gid, label, _f, _l in manage.SYSTEM_TOOL_GROUPS:
                self.assertIn(t(label), str(screen), code)
            seen, web_seen = [], []
            for number, (_g, _l, first, last) in enumerate(
                    manage.SYSTEM_TOOL_GROUPS, 1):
                group = self.panel.system_group_screen(number)
                rows = group[1]["inline_keyboard"]
                seen += [r[0]["callback_data"][3:]
                         for r in rows[:last - first + 1]]
                for n, row in zip(range(first, last + 1), rows):
                    _t, label, hint = EXPECTED[n - 1]
                    self.assertTrue(row[0]["text"].startswith(
                        f"{n}. {t(label)}"), (code, row[0]["text"]))
                    if hint:
                        self.assertIn(t(hint), row[0]["text"], code)
                page = web.system_group_page(
                    dict(self.session), web.manage.load_state(), number)
                web_seen += re.findall(r"<h2>(\d+)\. ([^<]+)</h2>", page)
                self.assertIn('dir="rtl"' if code == "ar" else 'dir="ltr"',
                              page, code)
            self.assertEqual(seen, [x[0] for x in EXPECTED], code)
            self.assertEqual(
                web_seen,
                [(str(i), t(label).replace("&", "&amp;"))
                 for i, (_x, label, _h) in enumerate(EXPECTED, 1)], code)
            for tid, _label, _hint in EXPECTED:
                page = (web.speedtest_page(dict(self.session),
                                           web.manage.load_state())
                        if tid == "speedtest" else
                        web.system_tool_page(dict(self.session),
                                             web.manage.load_state(), tid))
                self.assertIn('dir="rtl"' if code == "ar" else 'dir="ltr"',
                              page, (code, tid))

    def test_all_fourteen_callbacks_routes_and_typed_words(self):
        for code in manage.i18n.LANGUAGE_CODES:
            switch_language(code)
            screen = self.panel.system_tools_screen()
            screens = [screen] + [self.panel.system_group_screen(n)
                                  for n in range(1, 5)]
            for button in [b for scr in screens for b in buttons(scr)]:
                data = button.get("callback_data", "")
                self.assertLessEqual(len(data.encode()), 64, code)
                data.encode("ascii")   # ids never localise
            for tid, _label, _hint in EXPECTED:
                self.assertTrue(self.panel.system_tool_screen(tid)[0],
                                (code, tid))
            # The sentence is local; the checked word is exact English.
            run = self.panel._system_flow_screen(
                self.panel._system_flow("update-script", "run"))[0]
            delete = self.panel._system_flow_screen(
                self.panel._system_flow("uninstall", "delete"))[0]
            self.assertIn("<b>RUN</b>", run, code)
            self.assertIn("<b>DELETE</b>", delete, code)
            if code != "en":
                self.assertNotEqual(
                    manage.t(manage.SYSTEM_TOOL_DETAILS["uninstall"]),
                    manage.SYSTEM_TOOL_DETAILS["uninstall"], code)

    def test_spanish_validation_confirm_and_job_log(self):
        switch_language("es")
        flow = self.panel._system_flow("speed-limit", "mbps")
        _screen, finished = self.panel._advance_system_flow(flow, "inf")
        self.assertFalse(finished)
        with mock.patch.object(manage, "system_run") as run:
            with self.assertRaises(manage.ManageError):
                manage.autokill_settings("enabel")
            run.assert_not_called()
        flow = self.panel._system_flow("uninstall", "delete")
        screen, _f = self.panel._advance_system_flow(flow, "delete")
        self.assertIn(manage.t("Uninstall cancelled."), screen[0])
        # Own job lines in the saved language, child output as-is.
        self.job_record()
        def fake():
            subprocess.run([sys.executable, "-c",
                            "print('child output')"])
        with mock.patch.object(manage, "clear_cache", fake):
            self.assertEqual(manage.run_system_job("a" * 16), 0)
        log = manage.system_job("a" * 16)["log_tail"]
        self.assertIn(manage.t("Clear cache"), log)
        self.assertIn("child output", log)
        self.assertNotIn("Clear cache — done", log)

    def test_language_switching_and_menu_untouched(self):
        screen = self.panel.language_screen()
        codes = [b["callback_data"][5:] for b in buttons(screen)
                 if b.get("callback_data", "").startswith("lang|")]
        self.assertEqual(codes, list(manage.i18n.LANGUAGE_CODES))
        with mock.patch.object(manage, "_banner_language_switch"):
            self.panel.do_language("es")
        web.manage.load_state()
        self.assertEqual(web.manage.i18n.get_language(), "es")
        html = web.settings_page(dict(self.session),
                                 web.manage.load_state())
        self.assertIn("/settings/language", html)
        self.assertIn("/system/tools/quic-block", html)
        self.assertNotIn("/settings/quic", html)
        switch_language("ar")
        self.assertEqual(manage.i18n.get_language(), "ar")
        switch_language("en")
        self.assertEqual(manage.i18n.get_language(), "en")


if __name__ == "__main__":
    unittest.main()
