"""Versioning, update checking and rollback tests: fake state, a fake
released list and fake installers, mocked subprocess and network.

Nothing here installs, updates or rolls back a real server, talks to
GitHub, or runs install.sh. The one real bash is the version-marker
snippet extracted from install.sh, run in a temporary directory, plus
`bash -n` syntax checks. All 14 languages get the update screens.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="versions-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_VERSION_FILE": os.path.join(TMP, "version.json"),
    "VPS_AUTOSCRIPT_MANAGE": str(ROOT / "manage.py"),
    "VPS_AUTOSCRIPT_PANEL_AUTH": os.path.join(TMP, "web-panel.json"),
    "VPS_AUTOSCRIPT_UNINSTALL_LOG": os.path.join(TMP, "uninstall.log"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})
pathlib.Path(TMP, "state.json").write_text(json.dumps(
    {"version": 2, "domain": "example.com", "language": "en",
     "ssh": [], "xray": [], "hysteria": [], "dnstt": {}}))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_versions_under_test", "manage.py")
telegram = load("telegram_versions_under_test", "telegram_bot.py")
web = load("web_versions_under_test", "web_panel.py")

COMMITS = {"1.0.0": "a" * 40, "1.1.0": "b" * 40, "1.2.0": "c" * 40,
           "1.9.0": "d" * 40, "1.10.0": "e" * 40}


def fake_script(version, edition=None, pad=200):
    return ("#!/bin/bash\n"
            f'SCRIPT_EDITION="{edition or manage.EDITION}"\n'
            f'SCRIPT_VERSION="{version}"\n'
            + "# fake installer, never run\n" * pad).encode()


def entry(version, script=None, state_version=2, released="2026-01-01",
          commit=None, digest=None):
    script = fake_script(version) if script is None else script
    return {"version": version, "commit": commit or COMMITS[version],
            "installer_sha256": digest or hashlib.sha256(script).hexdigest(),
            "released": released, "state_version": state_version}


def manifest(*versions, **kw):
    return {"edition": manage.EDITION,
            "versions": [entry(v, **kw) for v in versions]}


def opener_for(data, scripts=None, calls=None):
    """A urlopen stand-in: versions.json, then exact-commit installers."""
    scripts = scripts if scripts is not None else {
        COMMITS[v]: fake_script(v) for v in COMMITS}

    def opener(url, timeout=None):
        if calls is not None:
            calls.append(url)
        if url.endswith("/versions.json"):
            body = json.dumps(data).encode()
        else:
            body = scripts[url.split("/")[-2]]

        class Response:
            def read(self, limit=-1):
                return body if limit < 0 else body[:limit]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False
        return Response()
    return opener


def switch_language(code):
    with mock.patch.object(manage, "_banner_language_switch"):
        manage.set_language(manage.load_state(), code)
    web.manage.load_state()


class Base(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(manage.SYSTEM_JOBS_DIR, ignore_errors=True)
        pathlib.Path(manage.VERSION_FILE).unlink(missing_ok=True)
        switch_language("en")
        self.state = manage.load_state()
        self.addCleanup(switch_language, "en")

    def marker(self, version="1.0.0", digest=None, edition=None):
        if digest is None:
            digest = hashlib.sha256(fake_script(version)).hexdigest()
        pathlib.Path(manage.VERSION_FILE).write_text(json.dumps(
            {"edition": edition or manage.EDITION, "version": version,
             "installer_sha256": digest,
             "installed_at": "2026-01-01T00:00:00Z"}))

    def status(self, data):
        return manage.update_status(self.state, manifest=data)

    def network(self, data, scripts=None, calls=None):
        return mock.patch.object(manage.urllib.request, "urlopen",
                                 opener_for(data, scripts, calls))

    def capture(self, fn, *args, **kw):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = fn(*args, **kw)
        return result, out.getvalue()


class SemverManifestMarker(Base):
    def test_semver_strict_and_numeric(self):
        self.assertEqual(manage.version_tuple("1.10.0"), (1, 10, 0))
        self.assertGreater(manage.version_tuple("1.10.0"),
                           manage.version_tuple("1.9.0"))
        for bad in ("v1.0.0", "1.0", "1.0.0.0", "01.0.0", "1.0.0-rc1",
                    "1.0.0+build", "", None, 1, "1" * 21 + ".0.0",
                    "1.-1.0", " 1.0.0"):
            self.assertIsNone(manage.version_tuple(bad), bad)
        shuffled = manifest("1.10.0", "1.0.0", "1.9.0")
        self.assertEqual(
            [e["version"] for e in
             manage.validate_versions_manifest(shuffled)["versions"]],
            ["1.0.0", "1.9.0", "1.10.0"])

    def test_manifest_strict(self):
        good = manifest("1.0.0", "1.1.0")
        self.assertEqual(manage.validate_versions_manifest(good), good)
        cases = []
        for mutate in (
                lambda d: d.update(edition="vps-autoscript"),
                lambda d: d.update(extra=1),
                lambda d: d.update(versions={}),
                lambda d: d["versions"].append(dict(d["versions"][0])),
                lambda d: d["versions"][1].update(commit="a" * 40),
                lambda d: d["versions"][0].update(commit="a" * 39),
                lambda d: d["versions"][0].update(commit="A" * 40),
                lambda d: d["versions"][0].update(installer_sha256="x" * 64),
                lambda d: d["versions"][0].update(released="2026-02-30"),
                lambda d: d["versions"][0].update(released="01/01/2026"),
                lambda d: d["versions"][0].update(state_version=True),
                lambda d: d["versions"][0].update(state_version=0),
                lambda d: d["versions"][0].update(version="1.0"),
                lambda d: d["versions"][0].update(url="https://example.com"),
                lambda d: d["versions"][0].pop("commit")):
            data = json.loads(json.dumps(good))
            mutate(data)
            cases.append(data)
        cases += [None, [], "1.0.0", {"edition": manage.EDITION}]
        for data in cases:
            with self.assertRaises(manage.ManageError):
                manage.validate_versions_manifest(data)
        # The shipped list: this edition, with v1.0.0 still listed.
        shipped = json.loads((ROOT / "versions.json").read_text())
        clean = manage.validate_versions_manifest(shipped)
        self.assertEqual(clean["edition"], manage.EDITION)
        self.assertIn("1.0.0", [e["version"] for e in clean["versions"]])

    def test_marker_reading(self):
        self.assertIsNone(manage.installed_version())
        pathlib.Path(manage.VERSION_FILE).write_text("not json")
        self.assertIsNone(manage.installed_version())
        self.marker(edition="unified-vps-panel")
        self.assertIsNone(manage.installed_version())
        self.marker(digest="short")
        self.assertIsNone(manage.installed_version())
        self.marker(digest="")      # piped in: honest, still a version
        self.assertEqual(manage.installed_version()["version"], "1.0.0")
        self.assertEqual(manage.installed_version()["installer_sha256"], "")
        self.marker()
        self.assertEqual(manage._version_suffix(), " · v1.0.0")

    def test_fetch_versions_errors(self):
        def boom(url, timeout=None):
            raise OSError("no network")
        with self.assertRaises(manage.ManageError):
            manage.fetch_versions(opener=boom)
        status = manage.update_status(self.state, opener=boom)
        self.assertEqual(status["state"], "error")
        self.assertIn("no network", status["error"])
        bad = opener_for({"edition": "other", "versions": []})
        self.assertEqual(manage.update_status(
            self.state, opener=bad)["state"], "error")


class States(Base):
    def test_every_state(self):
        self.marker()
        self.assertEqual(self.status(manifest())["state"], "empty")
        self.assertEqual(self.status(manifest("1.0.0"))["state"], "latest")
        status = self.status(manifest("1.0.0", "1.1.0"))
        self.assertEqual(status["state"], "update")
        self.assertEqual([a["action"] for a in
                          manage.update_actions(status)], ["update", "repair"])
        self.assertEqual(status["previous"], [])
        # Hash differs, and no hash at all: repair that exact version.
        for digest in ("f" * 64, ""):
            self.marker(digest=digest)
            status = self.status(manifest("1.0.0"))
            self.assertEqual(status["state"], "repair", digest)
            self.assertEqual(manage.update_actions(status)[0]["version"],
                             "1.0.0")
            # An update as well: both are offered, update first.
            status = self.status(manifest("1.0.0", "1.1.0"))
            self.assertEqual(status["state"], "update")
            self.assertEqual([a["action"] for a in
                              manage.update_actions(status)],
                             ["update", "repair"])
        self.marker("1.2.0")
        status = self.status(manifest("1.0.0", "1.1.0"))
        self.assertEqual(status["state"], "newer")
        self.assertEqual(manage.update_actions(status), [])
        self.assertEqual([e["version"] for e in status["previous"]],
                         ["1.0.0", "1.1.0"])
        # Installed, but never listed: update to the latest, no repair.
        self.marker("1.0.0")
        status = self.status(manifest("1.1.0", "1.2.0"))
        self.assertEqual((status["state"], status["repair"]),
                         ("update", None))

    def test_unknown_marker_latest_and_below(self):
        status = self.status(manifest("1.0.0", "1.1.0", "1.2.0"))
        self.assertEqual(status["state"], "unknown")
        self.assertEqual([e["version"] for e in status["previous"]],
                         ["1.0.0", "1.1.0"])   # below the latest only
        self.assertIn("at your own risk",
                      manage.update_status_message(status))
        self.assertEqual(manage.update_actions(status)[0]["version"],
                         "1.2.0")
        with self.assertRaises(manage.ManageError):
            manage.download_release("1.2.0", "rollback", self.state,
                                    manifest=manifest("1.0.0", "1.2.0"),
                                    opener=opener_for(manifest()))

    def test_eligibility_is_server_side(self):
        self.marker("1.1.0")
        data = manifest("1.0.0", "1.1.0", "1.2.0")
        for version, action in (("1.1.0", "update"), ("1.0.0", "update"),
                                ("1.1.0", "rollback"),
                                ("1.2.0", "rollback"),
                                ("1.0.0", "repair"), ("9.9.9", "update"),
                                ("1.2.0", "install"), ("../x", "update"),
                                ("1.2.0", "")):
            with self.assertRaises(manage.ManageError, msg=(version, action)):
                manage.download_release(version, action, self.state,
                                        manifest=data,
                                        opener=opener_for(data))

    def test_state_format_refusal(self):
        self.marker("1.1.0")
        newer_state = dict(self.state, version=3)
        with self.assertRaises(manage.ManageError) as ctx:
            manage.download_release("1.0.0", "rollback", newer_state,
                                    manifest=manifest("1.0.0", "1.1.0"),
                                    opener=opener_for(manifest()))
        self.assertIn("older state format", str(ctx.exception))
        # Re-checked before the file runs, and before any backup.
        data = manifest("1.0.0", "1.1.0")
        info = manage.download_release("1.0.0", "rollback", self.state,
                                       manifest=data,
                                       opener=opener_for(data))
        with mock.patch.object(manage, "backup") as backup:
            with self.assertRaises(manage.ManageError):
                manage.run_update(newer_state, info["sha256"])
            backup.assert_not_called()
        # A newer state format is never claimed as this code's own.
        self.assertEqual(manage.migrate_state(
            {"version": 3, "domain": "example.com", "ssh": [], "xray": [],
             "hysteria": [], "dnstt": {}, "language": "en"})["version"], 3)



class DownloadAndRun(Base):
    def download(self, version="1.1.0", action="update", data=None,
                 scripts=None):
        data = data or manifest("1.0.0", "1.1.0")
        return manage.download_release(version, action, self.state,
                                       manifest=data,
                                       opener=opener_for(data, scripts))

    def test_mismatches_refused(self):
        self.marker()
        # Hash: the list says one file, the commit serves another.
        with self.assertRaises(manage.ManageError):
            self.download(scripts={COMMITS["1.1.0"]: fake_script("1.1.0")
                                   + b"# tampered\n"})
        # Edition and version, each with its own hash in the list, so
        # only the marker lines in the file can refuse them.
        for script in (fake_script("1.1.0", edition="vps-autoscript"),
                       fake_script("1.0.0"),
                       fake_script("1.1.0", pad=1)):   # and too small
            data = {"edition": manage.EDITION, "versions": [
                entry("1.0.0"), entry("1.1.0", script=script)]}
            with self.assertRaises(manage.ManageError):
                self.download(data=data,
                              scripts={COMMITS["1.1.0"]: script})
        self.assertFalse(list(pathlib.Path(
            manage.SYSTEM_JOBS_DIR).rglob("install-*.sh")))

    def test_metadata_modes_env_and_backup_first(self):
        self.marker()
        calls = []
        data = manifest("1.0.0", "1.1.0")
        info = manage.download_release(
            "1.1.0", "update", self.state, manifest=data,
            opener=opener_for(data, calls=calls))
        self.assertEqual(calls, [f"{manage.REPO_RAW_BASE}/"
                                 f"{COMMITS['1.1.0']}/install.sh"])
        path = pathlib.Path(info["path"])
        record_path = path.with_suffix(".json")
        self.assertEqual(path.name, f"install-{info['sha256']}.sh")
        self.assertEqual(oct(path.stat().st_mode)[-3:], "700")
        self.assertEqual(oct(record_path.stat().st_mode)[-3:], "600")
        record = json.loads(record_path.read_text())
        self.assertEqual((record["edition"], record["version"],
                          record["action"], record["commit"],
                          record["state_version"]),
                         (manage.EDITION, "1.1.0", "update",
                          COMMITS["1.1.0"], 2))
        # The detached job still carries the hash and nothing else.
        self.assertEqual(manage._validate_system_job(
            "update-script", {"sha256": info["sha256"]}),
            {"sha256": info["sha256"]})
        order = []
        def fake_run(cmd, **kw):
            order.append(("run", cmd, kw))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(manage, "backup",
                               side_effect=lambda s: order.append(
                                   ("backup",)) or "/root/b.json"), \
                mock.patch.object(manage, "system_run", fake_run), \
                mock.patch.object(manage, "_unit_active",
                                  return_value=True):
            manage.run_update(self.state, info["sha256"])
        self.assertEqual(order[0], ("backup",))
        self.assertEqual(order[1][1][:2], ["bash", info["path"]])
        self.assertIn("--skip-dns-check", order[1][1])
        self.assertEqual(order[1][2]["env"]["VPS_AUTOSCRIPT_RAW"],
                         f"{manage.REPO_RAW_BASE}/{COMMITS['1.1.0']}")
        self.assertIn("vps-autoscript-telegram", order[2][1])

    def test_backup_failure_aborts(self):
        self.marker()
        info = self.download()
        with mock.patch.object(manage, "backup",
                               side_effect=OSError("disk full")), \
                mock.patch.object(manage, "system_run") as run:
            with self.assertRaises(manage.ManageError) as ctx:
                manage.run_update(self.state, info["sha256"])
            run.assert_not_called()
        self.assertIn("disk full", str(ctx.exception))

    def test_record_and_file_reverified(self):
        self.marker()
        info = self.download()
        record = pathlib.Path(info["path"]).with_suffix(".json")
        saved = record.read_text()
        record.unlink()
        with self.assertRaises(manage.ManageError):
            manage.run_update(self.state, info["sha256"])
        data = json.loads(saved)
        data["action"] = "install"
        record.write_text(json.dumps(data))
        with self.assertRaises(manage.ManageError):
            manage.run_update(self.state, info["sha256"])
        record.write_text(saved)
        pathlib.Path(info["path"]).write_bytes(b"tampered")
        with self.assertRaises(manage.ManageError):
            manage.run_update(self.state, info["sha256"])

    def test_simulated_update_then_rollback(self):
        """1.0.0 -> 1.1.0 -> 1.0.0, the fake installer only writing the
        marker a real verified install would write."""
        data = manifest("1.0.0", "1.1.0")
        self.marker("1.0.0")
        seen = []
        def fake_install(cmd, **kw):
            if cmd[0] == "bash":
                commit = kw["env"]["VPS_AUTOSCRIPT_RAW"].rsplit("/", 1)[1]
                version = next(v for v, c in COMMITS.items() if c == commit)
                seen.append(version)
                self.marker(version)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(manage, "backup",
                               return_value="/root/b.json"), \
                mock.patch.object(manage, "system_run", fake_install), \
                mock.patch.object(manage, "_unit_active",
                                  return_value=False):
            info = self.download("1.1.0", "update", data)
            manage.run_update(self.state, info["sha256"])
            self.assertEqual(self.status(data)["state"], "latest")
            info = self.download("1.0.0", "rollback", data)
            manage.run_update(self.state, info["sha256"])
        self.assertEqual(seen, ["1.1.0", "1.0.0"])
        self.assertEqual(manage.installed_version()["version"], "1.0.0")
        self.assertEqual(self.status(data)["state"], "update")
        warning = manage.rollback_warning()
        for words in ("not a snapshot", "packages are not downgraded",
                      "newer files or units may remain",
                      "refuse a newer OS", "certificates"):
            self.assertIn(words, warning)


class InstallerMarker(Base):
    def snippet(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        start = text.index("# === BEGIN VERSION MARKER")
        end = text.index("# === END VERSION MARKER")
        return text, text[start:end]

    def test_version_only_in_installer_and_after_verification(self):
        text, _block = self.snippet()
        self.assertIn('\nSCRIPT_VERSION="1.0.10"\n', text)
        self.assertIn(f'\nSCRIPT_EDITION="{manage.EDITION}"\n', text)
        for name in ("manage.py", "web_panel.py", "telegram_bot.py",
                     "i18n.py"):
            self.assertNotIn('SCRIPT_VERSION="1.0.5"',
                             (ROOT / name).read_text(encoding="utf-8"), name)
        failed = text.index('[[ $FAILED -eq 0 ]] || die')
        self.assertLess(failed, text.index("\nwrite_version_marker\n",
                                           failed))
        self.assertEqual(text.count("\nwrite_version_marker\n"), 1)
        subprocess.run(["bash", "-n", str(ROOT / "install.sh")],
                       check=True)

    def test_marker_snippet_file_and_stdin(self):
        _text, block = self.snippet()
        with tempfile.TemporaryDirectory() as tmp:
            state = pathlib.Path(tmp, "state")
            state.mkdir()
            script = (f'SCRIPT_EDITION="{manage.EDITION}"\n'
                      'SCRIPT_VERSION="1.0.0"\n'
                      f'STATE_DIR="{state}"\n' + block
                      + "write_version_marker\n")
            path = pathlib.Path(tmp, "install.sh")
            path.write_text(script)
            result = subprocess.run(["bash", str(path)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")   # no new installer output
            marker = json.loads((state / "version.json").read_text())
            self.assertEqual(marker["edition"], manage.EDITION)
            self.assertEqual(marker["version"], "1.0.0")
            self.assertEqual(marker["installer_sha256"],
                             hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertRegex(marker["installed_at"],
                             r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            self.assertEqual(
                manage.installed_version(str(state / "version.json"))
                ["version"], "1.0.0")
            # Piped in: no exact file, so no invented hash.
            (state / "version.json").unlink()
            result = subprocess.run(["bash", "-s"], input=script,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            marker = json.loads((state / "version.json").read_text())
            self.assertIsNone(marker["installer_sha256"])
            self.assertEqual(list(state.iterdir()),
                             [state / "version.json"])   # atomic, no litter



class CliAndTerminal(Base):
    def test_cli_version_update_rollback(self):
        _r, text = self.capture(manage.main, ["version"])
        self.assertIn("unknown", text)
        self.marker("1.0.0")
        _r, text = self.capture(manage.main, ["version"])
        self.assertIn("1.0.0", text)
        data = manifest("1.0.0", "1.1.0")
        with self.network(data), \
                mock.patch.object(manage, "system_run") as run:
            _r, text = self.capture(manage.main, ["update"])
            self.assertIn("--yes", text)
            run.assert_not_called()
        self.marker("1.1.0")
        with self.network(data):
            _r, text = self.capture(manage.main, ["update", "--yes"])
            self.assertNotIn("downloaded", text)  # clean latest: no-op
            _r, text = self.capture(manage.main, ["update", "--repair"])
            self.assertIn("--yes", text)
        with self.network(data):
            _r, text = self.capture(manage.main, ["rollback"])
            self.assertIn("menu rollback VERSION", text)
            self.assertIn("1.0.0", text)
        with self.network(data), \
                mock.patch.object(manage, "backup",
                                  return_value="/root/b.json"), \
                mock.patch.object(manage, "system_run") as run, \
                mock.patch.object(manage, "_unit_active",
                                  return_value=False):
            self.capture(manage.main, ["rollback", "1.0.0"])
            run.assert_not_called()
            self.capture(manage.main, ["rollback", "1.0.0", "--yes"])
            self.assertTrue(run.called)
            self.assertEqual(
                run.call_args[1]["env"]["VPS_AUTOSCRIPT_RAW"],
                f"{manage.REPO_RAW_BASE}/{COMMITS['1.0.0']}")

    def _menu_entries(self):
        seen = {}
        with mock.patch.object(
                manage, "_submenu",
                lambda state, title, entries, note="":
                seen.update(entries=entries, note=note)):
            manage._update_menu(self.state)
        return seen

    def test_terminal_confirmations_exact_words(self):
        self.marker("1.0.0")
        data = manifest("1.0.0", "1.1.0")
        seen = self._menu_entries()
        self.assertIn("1.0.0", seen["note"])
        check = seen["entries"][0][2]
        with self.network(data), \
                mock.patch.object(manage, "_choose", return_value=0), \
                mock.patch.object(manage, "_ask", return_value="run"), \
                mock.patch.object(manage, "run_update") as run:
            self.capture(check)
            run.assert_not_called()          # lowercase cancels
        with self.network(data), \
                mock.patch.object(manage, "_choose", return_value=0), \
                mock.patch.object(manage, "_ask", return_value="RUN"), \
                mock.patch.object(manage, "run_update") as run:
            self.capture(check)
            self.assertTrue(run.called)
        self.marker("1.1.0")
        previous = self._menu_entries()["entries"][1][2]
        with self.network(data), \
                mock.patch.object(manage, "_choose", return_value=0), \
                mock.patch.object(manage, "_ask", return_value="RUN"), \
                mock.patch.object(manage, "run_update") as run:
            _r, text = self.capture(previous)
            run.assert_not_called()          # rollback wants ROLLBACK
            self.assertIn("not a snapshot", text)
        with self.network(data), \
                mock.patch.object(manage, "_choose", return_value=0), \
                mock.patch.object(manage, "_ask", return_value="ROLLBACK"), \
                mock.patch.object(manage, "run_update") as run:
            self.capture(previous)
            self.assertTrue(run.called)


class WebAndTelegram(Base):
    def setUp(self):
        super().setUp()
        self.session = {"username": "admin", "csrf": "csrf-token",
                        "flash": []}
        self.panel = telegram.Panel(mg=manage)

    def handler(self):
        handler = object.__new__(web.PanelHandler)
        handler.result = []
        handler.redirect = lambda url, extra=(): \
            handler.result.append(("redirect", url))
        handler.send_html = lambda text, status=200, extra=(): \
            handler.result.append(("html", status, text))
        return handler

    def test_web_check_download_confirm_csrf_auth(self):
        self.marker("1.0.0")
        data = manifest("1.0.0", "1.1.0")
        calls = []
        with self.network(data, calls=calls):
            page = web.system_tool_page(dict(self.session),
                                        web.manage.load_state(),
                                        "update-script")
        self.assertEqual(calls, [])          # opening fetches nothing
        self.assertIn("1.0.0", page)
        handler = self.handler()
        with self.network(data):
            handler._system_action(self.session, "update-script",
                                   {"action": "check"})
            self.assertIn("1.1.0", handler.result[-1][2])
            self.assertNotIn(COMMITS["1.1.0"], handler.result[-1][2])
            handler._system_action(
                self.session, "update-script",
                {"action": "download", "release_action": "update",
                 "version": "1.1.0"})
            page = handler.result[-1][2]
            self.assertIn("SHA-256", page)
            self.assertNotIn('name="sha256"', page)
            with self.assertRaises(ValueError):
                handler._system_action(
                    self.session, "update-script",
                    {"action": "run", "release_action": "update",
                     "version": "1.1.0", "confirm": "run"})
            with mock.patch.object(web.manage, "start_system_job",
                                   return_value={"id": "f" * 16}) as start:
                handler._system_action(
                    self.session, "update-script",
                    {"action": "run", "release_action": "update",
                     "version": "1.1.0", "confirm": "RUN"})
            self.assertEqual(set(start.call_args[0][1]), {"sha256"})
        web.set_credentials("admin", "a-long-password")
        handler = self.handler()
        handler.path = "/system/tools/update-script"
        handler.current_session = lambda: ("t", dict(self.session))
        handler.read_form = lambda: {"csrf": "wrong", "action": "check"}
        handler.do_POST()
        self.assertEqual(handler.result[0][1], 403)
        handler = self.handler()
        handler.path = "/system/tools/update-script"
        handler.current_session = lambda: (
            "t", dict(self.session, username=None))
        handler.read_form = lambda: {"csrf": "csrf-token",
                                     "action": "check"}
        handler.do_POST()
        self.assertEqual(handler.result[0], ("redirect", "/login"))

    def test_telegram_callbacks_flow_and_exact_group(self):
        self.marker("1.1.0")
        data = manifest("1.0.0", "1.1.0")
        calls = []
        with self.network(data, calls=calls):
            screen = self.panel.system_tool_screen("update-script")
        self.assertEqual(calls, [])
        self.assertEqual([b["callback_data"]
                          for b in screen[1]["inline_keyboard"][-1]],
                         ["st|g|4", "menu"])
        with self.network(data):
            screen, _f, _c = self.panel.handle_callback(
                "st|update-script|previous")
            buttons = [b for row in screen[1]["inline_keyboard"]
                       for b in row]
            self.assertIn("st|update-script|rollback|1.0.0",
                          [b["callback_data"] for b in buttons])
            for b in buttons:
                self.assertLessEqual(len(b["callback_data"].encode()), 64)
                b["callback_data"].encode("ascii")
            screen, flow, _c = self.panel.handle_callback(
                "st|update-script|rollback|1.0.0")
        self.assertIn("<b>ROLLBACK</b>", screen[0])
        self.assertIn("sha256", flow["data"])   # server-side only
        screen, finished = self.panel._advance_system_flow(flow, "RUN")
        self.assertTrue(finished)
        self.assertIn("4/4", screen[0])         # cancel: exact group
        with mock.patch.object(manage, "start_system_job",
                               return_value={"id": "e" * 16}) as start, \
                mock.patch.object(manage, "system_job", return_value={
                    "id": "e" * 16, "tool": "update-script",
                    "label": "Update script", "state": "running",
                    "elapsed": 0, "error": "", "log_tail": ""}):
            self.panel._advance_system_flow(flow, "ROLLBACK")
        self.assertEqual(set(start.call_args[0][1]), {"sha256"})

    def test_all_fourteen_update_screens_and_rtl(self):
        self.marker("1.0.0")
        data = manifest("1.0.0", "1.1.0")
        for code in manage.i18n.LANGUAGE_CODES:
            switch_language(code)
            with self.network(data):
                initial = self.panel.system_tool_screen("update-script")
                check, _f, _c = self.panel.handle_callback(
                    "st|update-script|check")
                previous, _f, _c = self.panel.handle_callback(
                    "st|update-script|previous")
                page = web.system_tool_page(dict(self.session),
                                            web.manage.load_state(),
                                            "update-script")
            for screen in (initial, check, previous):
                self.assertTrue(screen[0], code)
                for row in screen[1]["inline_keyboard"]:
                    for b in row:
                        self.assertLessEqual(
                            len(b["callback_data"].encode()), 64, code)
                        b["callback_data"].encode("ascii")
            self.assertIn("1.1.0", check[0] + str(check[1]), code)
            self.assertIn('dir="rtl"' if code in ("ar", "ur")
                          else 'dir="ltr"', page, code)
            if code in ("es", "ar", "zh-CN"):
                self.assertIn(manage.t("Installed version"), initial[0],
                              code)
                self.assertNotEqual(manage.t("Check for updates"),
                                    "Check for updates", code)


class Pins(Base):
    def test_component_pins_match(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        files = {"MANAGE": "manage.py", "I18N": "i18n.py",
                 "WS": "ssh_ws_proxy.py", "TELEGRAM": "telegram_bot.py",
                 "UDP53": "udp53_mux.py", "PAYLOAD": "ssh_payload_proxy.py",
                 "SOCKS": "socks5_proxy.py",
                 "PANEL": "web_panel.py"}
        for name, filename in files.items():
            pin = re.search(rf'^{name}_SHA256="([0-9a-f]{{64}})"', text,
                            re.M).group(1)
            self.assertEqual(
                pin, hashlib.sha256((ROOT / filename).read_bytes())
                .hexdigest(), filename)


if __name__ == "__main__":
    unittest.main(verbosity=2)
