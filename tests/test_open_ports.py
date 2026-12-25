"""v1.0.3 Ports menu: all open by default, one saved incoming policy.

UFW is a recorder here, never a real command: nothing in this file
runs UFW, iptables, an installer or a service. It keeps live UFW's
skip-existing rule semantics, though, so a flipped port cannot pass
here and do nothing on a box. Live proof still needs a real box and
external TCP and UDP checks, drop included.
"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="ports-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_MANAGE": str(ROOT / "manage.py"),
    "VPS_AUTOSCRIPT_PANEL_AUTH": os.path.join(TMP, "web-panel.json"),
    "VPS_AUTOSCRIPT_UFW_DEFAULT": os.path.join(TMP, "ufw-default"),
    "VPS_AUTOSCRIPT_NAT_SCRIPT": os.path.join(TMP, "nat.sh"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")
MANAGE = (ROOT / "manage.py").read_text(encoding="utf-8")
LABELS = ["View current ports",
          "Open all ports not used by the script",
          "Close all ports not used by the script",
          "Open a specific port",
          "Close a specific port"]
NEW_STRINGS = LABELS + [
    "All ports open", "Script ports only", "Specific opened",
    "Specific closed", "Outgoing open",
    "Incoming TCP + UDP together. Outgoing always stays open, or "
    "tunnels and updates would break.",
    "Other apps will become unreachable. Script ports stay open.",
    "Port number (1-65535)",
    "port must be a whole number from 1 to 65535",
    "port {p0} is used by the script and cannot be changed here",
    "ports 20000-30000 are Hysteria2 port hopping (UDP is redirected "
    "to 443) and cannot be changed here",
    "the ports setting in {p0} is invalid; fix that file by hand, "
    "nothing was changed",
    "Type YES to go ahead",
    "usage: menu ports [status|open-all|close-all --yes|open N|"
    "close N|apply|verify]",
    "not run: use menu ports close-all --yes",
    "Port {p0} opened (TCP + UDP).",
    "Port {p0} closed (TCP + UDP).",
    "UFW command failed: {p0}",
    "UFW ports setting verified",
    "UFW does not match the saved ports setting",
]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_ports_under_test", "manage.py")
telegram = load("telegram_ports_under_test", "telegram_bot.py")
web = load("web_ports_under_test", "web_panel.py")


class FakeUfw:
    """A recorder with real UFW's rule identity, live-proven
    2026-12-16 on Ubuntu 22.04: allow and deny for the same
    direction, port and protocol are the same existing rule, so
    rules are keyed by the port/protocol spec alone, a prepend is
    skipped where that spec stands whatever its action, and a
    delete removes only the action it names."""

    def __init__(self, active=True, incoming="allow"):
        self.calls = []
        self.active = active
        self.incoming = incoming
        self.rules = {}          # "18080/tcp" -> "allow" | "deny"

    def __call__(self, *args, check=True):
        self.calls.append(args)
        out = ""
        if args and args[0] == "status":
            out = (f"Status: {'active' if self.active else 'inactive'}\n"
                   f"Default: {self.incoming} (incoming), "
                   "allow (outgoing), allow (routed)\n")
        elif len(args) == 4 and args[0] == "prepend" and args[2] == "in":
            if args[3] in self.rules:
                out = "Skipping inserting existing rule\n"
            else:
                self.rules[args[3]] = args[1]
        elif (len(args) == 5 and args[:2] == ("--force", "delete")
                and args[3] == "in"):
            if self.rules.get(args[4]) == args[2]:
                del self.rules[args[4]]
        elif len(args) == 3 and args[0] == "default" \
                and args[2] == "incoming":
            self.incoming = args[1]
        elif args == ("--force", "enable"):
            self.active = True
        return subprocess.CompletedProcess(["ufw", *args], 0, out, "")


class Base(unittest.TestCase):
    def setUp(self):
        manage.i18n.set_language("en")
        web.manage.i18n.set_language("en")
        for name in ("ports.json", "nat.sh"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(TMP, name))
        pathlib.Path(TMP, "ufw-default").write_text(
            "IPV6=no\nDEFAULT_FORWARD_POLICY=\"DROP\"\nOTHER=kept\n")
        pathlib.Path(TMP, "state.json").write_text(json.dumps(
            {"version": 2, "domain": "example.com", "ssh": [], "xray": [],
             "hysteria": [], "dnstt": {}}))
        self.ufw = FakeUfw()
        self.system_run = mock.Mock(
            return_value=subprocess.CompletedProcess([], 0, "", ""))
        patches = []
        for mg in (manage, web.manage):
            patches += [mock.patch.object(mg, "_ufw", self.ufw),
                        mock.patch.object(mg, "system_run",
                                          self.system_run)]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def save(self, mode, specific=None):
        pathlib.Path(TMP, "ports.json").write_text(json.dumps(
            {"mode": mode, "specific": specific or {}}))

    def saved(self):
        return json.loads(pathlib.Path(TMP, "ports.json").read_text())

    def quiet(self, fn, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = fn(*args)
        return result, out.getvalue()


class Backend(Base):
    def test_missing_is_open_and_status_lines(self):
        self.assertEqual(manage.ports_settings(),
                         {"mode": "open", "specific": {}})
        self.assertEqual(manage.ports_setting_lines(), [
            "All ports open", "Specific opened: none",
            "Specific closed: none", "Outgoing open", manage.PORTS_NOTE])
        self.save("closed", {"3001": "closed", "3000": "open"})
        lines = manage.ports_setting_lines()
        self.assertEqual(lines[:4], ["Script ports only",
                                     "Specific opened: 3000",
                                     "Specific closed: 3001",
                                     "Outgoing open"])

    def test_invalid_state_is_a_clear_error_never_a_reset(self):
        bad = ["", "not json", "[]", '{"mode": "open"}',
               '{"mode": "ajar", "specific": {}}',
               '{"mode": "open", "specific": {}, "extra": 1}',
               '{"mode": "open", "specific": []}',
               '{"mode": "open", "specific": {"3000": "ajar"}}',
               '{"mode": "open", "specific": {"22": "closed"}}',
               '{"mode": "open", "specific": {"25000": "open"}}',
               '{"mode": "open", "specific": {"x": "open"}}',
               '{"mode": "open", "specific": {"3000": "open", '
               '"03000": "closed"}}']
        for text in bad:
            pathlib.Path(TMP, "ports.json").write_text(text)
            with self.assertRaises(manage.ManageError, msg=text):
                manage.ports_settings()
            self.assertEqual(pathlib.Path(TMP, "ports.json").read_text(),
                             text)

    def test_specific_port_validation_protected_and_hopping(self):
        for good in (1, 3000, 19999, 30001, 65535, "3000", " 3000 "):
            self.assertEqual(manage.validate_specific_port(good),
                             int(str(good).strip()))
        for bad in (0, 65536, -1, "-1", "3.0", "abc", "", 3.0, True,
                    None, "3000/tcp", "3000-3001"):
            with self.assertRaises(manage.ManageError, msg=repr(bad)):
                manage.validate_specific_port(bad)
        # The TCP/UDP union, 22, 53 and 2083 included: a choice is a
        # pair, so 53/tcp is not a loophole around the multiplexer.
        for port in set(manage.PUBLIC_TCP_PORTS) | set(
                manage.PUBLIC_UDP_PORTS):
            with self.assertRaises(manage.ManageError, msg=port):
                manage.validate_specific_port(port)
        for port in (20000, 25000, 30000):
            with self.assertRaises(manage.ManageError, msg=port):
                manage.validate_specific_port(port)

    def test_close_all_allows_script_first_then_deny(self):
        self.save("open", {"3000": "closed", "3001": "open"})
        _r, out = self.quiet(manage.change_ports, "close-all")
        self.assertIn("Script ports only", out)
        self.assertEqual(self.saved(), {"mode": "closed", "specific": {}})
        calls = self.ufw.calls
        deny = calls.index(("default", "deny", "incoming"))
        script = [("prepend", "allow", "in", f"{p}/tcp")
                  for p in manage.PUBLIC_TCP_PORTS]
        script += [("prepend", "allow", "in", f"{p}/udp")
                   for p in manage.PUBLIC_UDP_PORTS]
        script.append(("prepend", "allow", "in", "20000:30000/udp"))
        for rule in script:
            self.assertLess(calls.index(rule), deny, rule)
        self.assertIn(("prepend", "allow", "in", "2083/tcp"), calls)
        self.assertLess(deny, calls.index(("default", "allow",
                                           "outgoing")))
        # The old specific deny goes only after the default deny, so
        # 3000 is never briefly opened on the way through.
        self.assertGreater(
            calls.index(("--force", "delete", "deny", "in", "3000/tcp")),
            deny)
        self.assertNotIn(("reset",), calls)
        self.assertFalse([c for c in calls if "outgoing" in c
                          and "allow" not in c])
        defaults = pathlib.Path(TMP, "ufw-default").read_text()
        self.assertIn("IPV6=yes", defaults)
        self.assertIn('DEFAULT_FORWARD_POLICY="ACCEPT"', defaults)
        self.assertIn("OTHER=kept", defaults)

    def test_open_all_default_allow_first_then_delete_managed(self):
        self.save("closed", {"3000": "open"})
        self.quiet(manage.change_ports, "open-all")
        self.assertEqual(self.saved(), {"mode": "open", "specific": {}})
        calls = self.ufw.calls
        allow = calls.index(("default", "allow", "incoming"))
        deletes = [c for c in calls if "delete" in c]
        self.assertTrue(deletes)
        for call in deletes:
            self.assertGreater(calls.index(call), allow, call)
        # Exact managed rules only: script allows, the hopping range
        # and the cleared specific pair. No reset, nothing else.
        expected = {("--force", "delete", a, "in", f"{p}/{proto}")
                    for a, p, proto in manage._script_port_rules()}
        expected |= {("--force", "delete", "allow", "in", "3000/tcp"),
                     ("--force", "delete", "allow", "in", "3000/udp")}
        self.assertEqual(set(deletes), expected)
        self.assertNotIn(("default", "deny", "incoming"), calls)

    def test_specific_pairs_either_mode_and_persistence(self):
        self.quiet(manage.change_ports, "close", "3000")
        self.assertEqual(self.saved(),
                         {"mode": "open", "specific": {"3000": "closed"}})
        for proto in ("tcp", "udp"):
            self.assertIn(("prepend", "deny", "in", f"3000/{proto}"),
                          self.ufw.calls)
        self.ufw.calls.clear()
        self.quiet(manage.change_ports, "open", 3000)
        self.assertEqual(self.saved()["specific"], {"3000": "open"})
        calls = self.ufw.calls
        # Contrary first, both protocols: live UFW skips a prepend
        # whose port/protocol already stands, opposite action or not.
        for proto in ("tcp", "udp"):
            self.assertLess(
                calls.index(("--force", "delete", "deny", "in",
                             f"3000/{proto}")),
                calls.index(("prepend", "allow", "in", f"3000/{proto}")),
                proto)
        self.save("closed", {})
        self.ufw.calls.clear()
        _r, out = self.quiet(manage.change_ports, "open", 3002)
        self.assertIn("Port 3002 opened (TCP + UDP).", out)
        self.assertEqual(self.saved(),
                         {"mode": "closed", "specific": {"3002": "open"}})
        self.assertIn(("default", "deny", "incoming"), self.ufw.calls)
        self.assertNotIn(("default", "allow", "incoming"), self.ufw.calls)

    def test_skip_existing_flip_specific_open_mode_and_apply(self):
        # The fake itself keeps the live behaviour (2026-12-16: a
        # deny prepended over an allow was skipped, and deleting the
        # stale allow afterwards left no rule at all), so the flips
        # below fail if the ordering ever goes back to add-first.
        probe = FakeUfw()
        probe("prepend", "allow", "in", "18099/tcp")
        probe("prepend", "deny", "in", "18099/tcp")
        probe("--force", "delete", "deny", "in", "18099/tcp")
        self.assertEqual(probe.rules, {"18099/tcp": "allow"})
        self.save("open")
        self.ufw.rules["9999/tcp"] = "deny"      # an operator's own
        self.quiet(manage.change_ports, "open", 18080)
        self.assertEqual([self.ufw.rules[f"18080/{p}"]
                          for p in ("tcp", "udp")], ["allow", "allow"])
        _r, out = self.quiet(manage.change_ports, "close", 18080)
        self.assertIn("Port 18080 closed (TCP + UDP).", out)
        self.assertEqual([self.ufw.rules[f"18080/{p}"]
                          for p in ("tcp", "udp")], ["deny", "deny"])
        self.assertEqual(self.ufw.incoming, "allow")
        self.assertEqual(self.ufw.rules["9999/tcp"], "deny")
        # A pair the new setting drops is still deleted, last.
        self.quiet(manage.change_ports, "open-all")
        self.assertFalse([s for s in self.ufw.rules
                          if s.startswith("18080/")])
        self.assertEqual(self.ufw.rules["9999/tcp"], "deny")
        # The installer's apply, old and new the same setting, with
        # an operator's opposite pair standing in UFW.
        self.save("open", {"18080": "closed"})
        self.ufw.rules.update({"18080/tcp": "allow",
                               "18080/udp": "allow"})
        manage.apply_ports_settings()
        self.assertEqual([self.ufw.rules[f"18080/{p}"]
                          for p in ("tcp", "udp")], ["deny", "deny"])

    def test_skip_existing_flip_specific_closed_mode(self):
        self.save("closed")
        self.ufw.incoming = "deny"
        self.quiet(manage.change_ports, "close", 18080)
        self.assertEqual([self.ufw.rules[f"18080/{p}"]
                          for p in ("tcp", "udp")], ["deny", "deny"])
        _r, out = self.quiet(manage.change_ports, "open", 18080)
        self.assertIn("Port 18080 opened (TCP + UDP).", out)
        self.assertEqual([self.ufw.rules[f"18080/{p}"]
                          for p in ("tcp", "udp")], ["allow", "allow"])
        self.assertEqual(self.ufw.incoming, "deny")
        # Apply with the saved choice already open and an operator's
        # deny pair standing: still ends allowed, not blocked.
        self.ufw.rules.update({"18080/tcp": "deny",
                               "18080/udp": "deny"})
        manage.apply_ports_settings()
        self.assertEqual([self.ufw.rules[f"18080/{p}"]
                          for p in ("tcp", "udp")], ["allow", "allow"])
        self.quiet(manage.change_ports, "close-all")
        self.assertFalse([s for s in self.ufw.rules
                          if s.startswith("18080/")])

    def test_skip_existing_operator_deny_script_ports_closed(self):
        # "Script ports stay open" under script-only, even where an
        # operator's exact deny stands for SSH, Hysteria2 or the
        # hopping range: the deny goes before the allows are added,
        # or UFW would skip every allow it opposes.
        self.save("open")
        self.ufw.rules.update({"22/tcp": "deny", "443/udp": "deny",
                               "20000:30000/udp": "deny",
                               "9999/tcp": "deny"})
        self.quiet(manage.change_ports, "close-all")
        for _action, port, proto in manage._script_port_rules():
            self.assertEqual(self.ufw.rules[f"{port}/{proto}"], "allow",
                             f"{port}/{proto}")
        self.assertEqual(self.ufw.incoming, "deny")
        self.assertEqual(self.ufw.rules["9999/tcp"], "deny")
        calls = self.ufw.calls
        self.assertLess(
            calls.index(("--force", "delete", "deny", "in", "22/tcp")),
            calls.index(("prepend", "allow", "in", "22/tcp")))
        self.assertLess(calls.index(("prepend", "allow", "in", "22/tcp")),
                        calls.index(("default", "deny", "incoming")))

    def test_apply_preserves_closed_and_writes_fresh_open(self):
        self.save("closed", {"3000": "open"})
        manage.apply_ports_settings()
        self.assertEqual(self.saved(),
                         {"mode": "closed", "specific": {"3000": "open"}})
        self.assertNotIn(("default", "allow", "incoming"), self.ufw.calls)
        os.unlink(os.path.join(TMP, "ports.json"))
        self.ufw.calls.clear()
        manage.apply_ports_settings()
        self.assertEqual(self.saved(), {"mode": "open", "specific": {}})
        self.assertIn(("default", "allow", "incoming"), self.ufw.calls)

    def test_inactive_enable_nat_and_input_chains_restored(self):
        self.ufw.active = False
        nat = pathlib.Path(TMP, "nat.sh")
        nat.write_text("#!/bin/sh\n")
        nat.chmod(0o755)
        manage.apply_ports_settings()
        self.assertIn(("--force", "enable"), self.ufw.calls)
        ran = [c.args[0] for c in self.system_run.call_args_list]
        self.assertIn([str(nat)], ran)
        self.assertIn(["systemctl", "try-restart", "fail2ban"], ran)
        self.assertIn(["systemctl", "try-restart",
                       "vps-autoscript-session-watch"], ran)
        # Active UFW is never re-enabled under the panels.
        self.ufw.active = True
        self.ufw.calls.clear()
        manage.apply_ports_settings()
        self.assertNotIn(("--force", "enable"), self.ufw.calls)

    def test_verify_saved_policy(self):
        pathlib.Path(TMP, "ufw-default").write_text(
            'IPV6=yes\nDEFAULT_FORWARD_POLICY="ACCEPT"\n')
        self.assertTrue(manage.ports_verify())          # missing = open
        self.save("closed")
        self.assertFalse(manage.ports_verify())         # UFW says allow
        self.ufw.incoming = "deny"
        self.assertTrue(manage.ports_verify())
        self.ufw.active = False
        self.assertFalse(manage.ports_verify())
        self.ufw.active = True
        pathlib.Path(TMP, "ufw-default").write_text("IPV6=no\n")
        self.assertFalse(manage.ports_verify())

    def test_cli(self):
        with self.assertRaises(manage.ManageError):
            manage.ports_command("close-all")
        self.assertEqual(self.ufw.calls, [])            # --yes or nothing
        for args in (("open",), ("status", "3000"), ("apply", "3000")):
            with self.assertRaises(manage.ManageError, msg=args):
                manage.ports_command(*args)
        self.quiet(manage.ports_command, "close-all", None, True)
        self.assertEqual(self.saved()["mode"], "closed")
        parsed = manage.build_parser().parse_args(
            ["ports", "close-all", "--yes"])
        self.assertEqual((parsed.action, parsed.yes), ("close-all", True))
        self.assertEqual(manage.build_parser().parse_args(
            ["ports"]).action, "status")
        # Special-cased before account state, for the installer.
        main = MANAGE[MANAGE.index("\ndef main("):]
        self.assertLess(main.index('args.command == "ports"'),
                        main.index("state = load_state()"))


class Parity(Base):
    def setUp(self):
        super().setUp()
        self.save("closed", {"3000": "open", "3001": "closed"})
        rows = [{"proto": "tcp", "ports": "22", "what": "OpenSSH",
                 "mark": "up", "level": "green", "loopback": False},
                {"proto": "udp", "ports": "443", "what": "Hysteria2",
                 "mark": "up", "level": "green", "loopback": False}]
        for mg in (manage, web.manage):
            patcher = mock.patch.object(mg, "ports_status",
                                        return_value=rows)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.panel = telegram.Panel(mg=manage)
        self.session = {"username": "admin", "csrf": "csrf-token",
                        "flash": []}
        self.state = manage.load_state()

    def test_registry_and_19_unchanged(self):
        self.assertEqual([label for _i, label in manage.PORTS_OPTIONS],
                         LABELS)
        self.assertEqual(len(manage.SYSTEM_TOOLS), 19)
        self.assertEqual(manage.SYSTEM_TOOLS[2][:2], ("ports", "Ports"))

    def test_terminal_menu_and_typed_confirmation(self):
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=["0"]), \
                contextlib.redirect_stdout(out):
            manage._ports_menu(self.state)
        text = re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())
        positions = [text.index(label) for label in LABELS]
        self.assertEqual(positions, sorted(positions))
        for word in ("Script ports only", "Specific opened: 3000",
                     "Specific closed: 3001", "Outgoing open", "Back"):
            self.assertIn(word, text)
        # Anything but YES cancels; YES closes.
        self.save("open")
        with mock.patch("builtins.input",
                        side_effect=["3", "yes", "", "0"]), \
                contextlib.redirect_stdout(io.StringIO()):
            manage._ports_menu(self.state)
        self.assertEqual(self.saved()["mode"], "open")
        with mock.patch("builtins.input",
                        side_effect=["3", "YES", "", "0"]), \
                contextlib.redirect_stdout(io.StringIO()):
            manage._ports_menu(self.state)
        self.assertEqual(self.saved()["mode"], "closed")

    def test_telegram_menu_confirm_view_and_specific_flow(self):
        screen = self.panel.ports_screen()
        buttons = [b for row in screen[1]["inline_keyboard"] for b in row]
        self.assertEqual([b["text"] for b in buttons[:5]],
                         [f"{n}. {label}"
                          for n, label in enumerate(LABELS, 1)])
        self.assertEqual([b["callback_data"] for b in buttons],
                         ["st|ports|view", "st|ports|open-all",
                          "st|ports|close-all", "st|ports|open",
                          "st|ports|close", "st|g|1", "menu"])
        for word in ("Script ports only", "Specific opened: 3000",
                     "Outgoing open"):
            self.assertIn(word, screen[0])
        view = self.panel.handle_callback("st|ports|view")[0]
        self.assertIn("<code>tcp 22</code>", view[0])
        self.save("open")
        confirm = self.panel.handle_callback("st|ports|close-all")[0]
        self.assertIn(manage.PORTS_CLOSE_ALL_WARNING, confirm[0])
        self.assertEqual(self.saved()["mode"], "open")   # not yet
        self.panel.handle_callback("st|ports|close-allyes")
        self.assertEqual(self.saved()["mode"], "closed")
        _screen, flow, _clear = self.panel.handle_callback("st|ports|open")
        screen, finished = self.panel._advance_system_flow(flow, "22")
        self.assertFalse(finished)                       # re-asked
        screen, finished = self.panel._advance_system_flow(flow, "3002")
        self.assertTrue(finished)
        self.assertEqual(self.saved()["specific"], {"3002": "open"})

    def test_web_page_confirm_and_specific(self):
        page = web.system_tool_page(dict(self.session),
                                    web.manage.load_state(), "ports")
        positions = [page.index(f"{n}. {label}")
                     for n, label in enumerate(LABELS, 1)]
        self.assertEqual(positions, sorted(positions))
        self.assertIn('href="#current-ports"', page)
        self.assertIn('id="current-ports"', page)
        self.assertIn("<code>tcp 22</code>", page)
        for word in ("Script ports only", "Specific opened: 3000",
                     "Outgoing open", manage.PORTS_CLOSE_ALL_WARNING):
            self.assertIn(word, page)
        handler = object.__new__(web.PanelHandler)
        handler.result = []
        handler.redirect = lambda url, extra=(): \
            handler.result.append(("redirect", url))
        handler.send_html = lambda text, status=200, extra=(): \
            handler.result.append(("html", status, text))
        self.save("open")
        handler._system_action(dict(self.session), "ports",
                               {"action": "close-all"})
        self.assertEqual(handler.result[-1][0], "html")  # confirm first
        self.assertIn(manage.PORTS_CLOSE_ALL_WARNING, handler.result[-1][2])
        self.assertEqual(self.saved()["mode"], "open")
        handler._system_action(dict(self.session), "ports",
                               {"action": "close-all", "confirm": "yes"})
        self.assertEqual(self.saved()["mode"], "closed")
        handler._system_action(dict(self.session), "ports",
                               {"action": "open", "port": "3002"})
        self.assertEqual(self.saved()["specific"], {"3002": "open"})
        with self.assertRaises(web.manage.ManageError):
            handler._system_action(dict(self.session), "ports",
                                   {"action": "close", "port": "2083"})


class InstallerAndGuards(unittest.TestCase):
    def test_components_before_firewall_saved_choice_applied(self):
        self.assertLess(INSTALL.index('fetch_component manage.py'),
                        INSTALL.index('"$LIB_DIR/manage.py" ports apply'))
        self.assertLess(INSTALL.index('"$LIB_DIR/manage.py" ports apply'),
                        INSTALL.index('manage.py" init'))
        self.assertIn('check_cmd "$(msg ufw_ports_setting)" '
                      'ports_verify_retry', INSTALL)
        self.assertIn('"$LIB_DIR/manage.py" ports verify', INSTALL)
        # One backend: no firewall policy left in bash to drift, and
        # nothing that could briefly open a closed box.
        self.assertNotRegex(INSTALL, r"(?m)^\s*ufw\s")
        self.assertNotIn("ufw default", INSTALL)
        self.assertNotIn("ufw --force enable", INSTALL)
        self.assertNotIn('_ufw("reset"', MANAGE)
        self.assertIn("Configuring UFW ports (TCP + UDP; all open by "
                      "default)", INSTALL)
        self.assertIn("UFW ports setting applied (TCP + UDP)", INSTALL)
        self.assertEqual(list(manage.PUBLIC_TCP_PORTS),
                         [22, 80, 109, 143, 443, 445, 777, 1080, 1081, 1194,
                          2053, 2083, 2087, 2096, 2222, 2223, 3128, 8080, 8388,
                          8443, 8880])
        self.assertEqual(list(manage.PUBLIC_UDP_PORTS),
                         [53, 443, 1194, 8388])

    def test_no_script_rule_blocks_ordinary_outgoing(self):
        self.assertNotIn('"OUTPUT"', MANAGE)
        self.assertNotRegex(INSTALL, r"iptables[^\n]*\bOUTPUT\b")
        self.assertIn('state["block_quic"] = bool(state.get("block_quic", False))',
                      MANAGE)
        self.assertIn('"geoip:private"', MANAGE)

    def test_hopping_is_local_destination_only(self):
        self.assertIn("iptables -t nat -C PREROUTING -p udp -m addrtype "
                      "--dst-type LOCAL --dport 20000:30000", INSTALL)
        self.assertIn("while iptables -t nat -D PREROUTING -p udp "
                      "--dport 20000:30000", INSTALL)
        self.assertIn('"--dst-type", "LOCAL"', MANAGE)

    def test_nat_script_checks_are_silent(self):
        # iptables-nft -C prints the matching rule to stdout, so a
        # check silencing only stderr printed ten iptables lines on
        # every ports change. Same checks, same fallbacks, no noise.
        start = INSTALL.index('cat > "$LIB_DIR/nat.sh"')
        nat = INSTALL[start:INSTALL.index("\nEOF\n", start)]
        checks = [line for line in nat.splitlines()
                  if line.lstrip().startswith("iptables")
                  and " -C " in line]
        self.assertEqual(len(checks), 6)
        for line in checks:
            self.assertTrue(line.rstrip().endswith(">/dev/null 2>&1 \\"),
                            line)

    def test_explicit_drops_still_present(self):
        self.assertIn("systemctl enable --now fail2ban", INSTALL)
        self.assertIn("ignoreip = 127.0.0.1/8 ::1", INSTALL)
        self.assertIn('chain = "VPS-SOCKS-LIMIT"', MANAGE)
        self.assertIn('"-j", "DROP")', MANAGE)

    def test_danted_log_is_logrotate_readable(self):
        # Live 2026-12-16: daily logrotate failed, Permission denied
        # on root-owned 640 danted.log under su $XRAY_USER.
        self.assertIn('chown "$XRAY_USER":root '
                      '/var/log/vps-autoscript/danted.log', INSTALL)

    def test_internal_services_are_loopback_bound(self):
        for text in ("listen 127.0.0.1:10080 default_server;",
                     "listen 127.0.0.1:10008",
                     "Environment=WS_LISTEN_HOST=127.0.0.1",
                     "Environment=PAYLOAD_LISTEN_HOST=127.0.0.1",
                     'server.bind(("127.0.0.1", port))',
                     "management 127.0.0.1 $mgmt",
                     "dnstt-server -udp 127.0.0.1:10053",
                     "10012 10014 10015 10016 10020 10021 10080 10085"):
            self.assertIn(text, INSTALL)
        for text in ('"tag": "api", "listen": "127.0.0.1", "port": 10085',
                     '"127.0.0.1:10014"'):
            self.assertIn(text, MANAGE)

    def test_intended_public_services_unchanged(self):
        for text in ("bind :80", "bind :443 ssl", "accept = 445",
                     "accept = 777", "internal: 0.0.0.0 port = 1080",
                     "port 1194"):
            self.assertIn(text, INSTALL)
        self.assertIn('"listen: :443"', MANAGE)
        self.assertIn('"shadowsocks-direct", None, 8388', MANAGE)


class ReleaseAndI18n(unittest.TestCase):
    def test_version_changelog_readme_and_manifest(self):
        self.assertEqual(
            re.findall(r'(?m)^SCRIPT_VERSION="([^"]+)"$', INSTALL),
            ["1.0.10"])
        manifest = json.loads((ROOT / "versions.json").read_text())
        self.assertIn([v["version"] for v in manifest["versions"]],
                      (["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9"],
                       ["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4",
                        "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9", "1.0.10"]))
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, r"(?m)^## v?1\.0\.3$")
        self.assertIn("All ports are open by default, TCP and UDP",
                      changelog)
        self.assertIn("Ports menu", changelog)
        self.assertIn("loopback", changelog)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("all ports are open by default", readme.lower())
        self.assertIn("TCP and UDP", readme)

    def test_new_strings_in_all_14_languages(self):
        i18n = manage.i18n
        self.assertEqual(len(i18n.LANGUAGE_CODES), 14)
        for source in NEW_STRINGS:
            self.assertIn(source, i18n.MESSAGES, source)
            index = i18n.MESSAGES.index(source)
            for code in i18n.LANGUAGE_CODES[1:]:
                rows = i18n.TRANSLATIONS[code]
                self.assertEqual(len(rows), len(i18n.MESSAGES), code)
                translated = rows[index]
                self.assertTrue(translated.strip(), (code, source))
                self.assertNotEqual(translated, source, (code, source))
                self.assertEqual(i18n.placeholders(translated),
                                 i18n.placeholders(source),
                                 (code, source))
        # Commands and the typed word stay exact in every language.
        for code in i18n.LANGUAGE_CODES[1:]:
            rows = i18n.TRANSLATIONS[code]
            self.assertIn("YES", rows[i18n.MESSAGES.index(
                "Type YES to go ahead")], code)
            self.assertIn("menu ports close-all --yes",
                          rows[i18n.MESSAGES.index(
                              "not run: use menu ports close-all --yes")],
                          code)

    def test_installer_strings_in_all_14_languages(self):
        for key in ("configuring_ufw", "ufw_ports_setting"):
            rows = re.findall(r"(?m)^MSG_([A-Za-z_]+)\[%s\]=(.*)$" % key,
                              INSTALL)
            self.assertEqual(len(rows), 14, key)
            self.assertEqual(len({lang for lang, _ in rows}), 14, key)
            for lang, text in rows:
                self.assertIn("TCP + UDP", text, (key, lang))
        self.assertNotIn("ufw_all_ports_open", INSTALL)


if __name__ == "__main__":
    unittest.main()
