#!/usr/bin/env python3
"""v1.0.4 download hardening: a bad download changes nothing installed.

These run the real fetch_component extracted from install.sh, with the
real installer i18n tables and msg/die, against a fake curl on PATH
in a temporary directory. Nothing touches a server or the network:
the fake curl serves bytes the test chose (a good file, one cut
halfway, a wrong file, an empty one, or a partial file plus a curl
failure), and the proof is what is left on disk afterwards -- the old
file byte-identical, same inode, no temp file and no __pycache__.
"""
import hashlib
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")

OLD = b"#!/usr/bin/env python3\n# the working installed menu\nprint('old')\n"
NEW = (b"#!/usr/bin/env python3\n# the new menu\n"
       b"def main():\n    print('new')\n\n\nmain()\n")

FAKE_CURL = """#!/usr/bin/env bash
# Fake curl: copy $FAKE_PAYLOAD (if set) to the -o file, then exit
# with $FAKE_CURL_EXIT, so a test can serve a truncated file with a
# clean exit or a partial file with curl's real transfer-closed code.
out=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
[[ -n "$out" ]] || exit 99
if [[ -n "${FAKE_PAYLOAD:-}" ]]; then
    cp "$FAKE_PAYLOAD" "$out"
fi
if [[ "${FAKE_CURL_EXIT:-0}" != "0" ]]; then
    echo "curl: (${FAKE_CURL_EXIT}) transfer closed with bytes remaining" >&2
fi
exit "${FAKE_CURL_EXIT:-0}"
"""


def _fetch_component():
    start = INSTALL.index("\nfetch_component() {\n") + 1
    end = INSTALL.index("\n}\n", start) + 3
    return INSTALL[start:end]


def _installer_i18n():
    start = INSTALL.index("# === BEGIN INSTALLER I18N")
    end = INSTALL.index("# === END INSTALLER I18N")
    return INSTALL[start:end]


class FetchComponent(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = pathlib.Path(self._tmp.name)
        self.script_dir = base / "script"
        self.lib = base / "lib"
        self.bin = base / "bin"
        for directory in (self.script_dir, self.lib, self.bin):
            directory.mkdir()
        curl = self.bin / "curl"
        curl.write_text(FAKE_CURL)
        curl.chmod(0o755)
        # The real i18n tables and msg, the installer's own die, and
        # the real function. LANGUAGE is set after the i18n block
        # (which defaults it to English) exactly as select_language
        # would have left it.
        self.harness = self.script_dir / "install.sh"
        self.harness.write_text(
            "set -Eeuo pipefail\n"
            'STATE_DIR="%s"\n' % (base / "state")
            + 'REPO_RAW="https://example.invalid/repo"\n'
            + _installer_i18n()
            + 'LANGUAGE="${TEST_LANGUAGE:-en}"\n'
            + "die()  { printf '%s: %s\\n' \"$(msg error_prefix)\" "
              "\"$*\" >&2; exit 1; }\n"
            + _fetch_component()
            + 'fetch_component "$1" "$2" "$3"\n',
            encoding="utf-8")
        self.dest = self.lib / "manage.py"
        self.dest.write_bytes(OLD)
        self.dest.chmod(0o755)
        self.old_inode = self.dest.stat().st_ino

    def run_fetch(self, expected=None, payload=None, curl_exit=0,
                  language="en", name="manage.py"):
        if expected is None:
            expected = hashlib.sha256(NEW).hexdigest()
        env = dict(os.environ)
        env["PATH"] = str(self.bin) + os.pathsep + env["PATH"]
        env["FAKE_CURL_EXIT"] = str(curl_exit)
        env["TEST_LANGUAGE"] = language
        env.pop("FAKE_PAYLOAD", None)
        if payload is not None:
            served = pathlib.Path(self._tmp.name) / "served"
            served.write_bytes(payload)
            env["FAKE_PAYLOAD"] = str(served)
        return subprocess.run(
            ["bash", str(self.harness), name, expected, str(self.dest)],
            capture_output=True, text=True, env=env)

    def assert_old_file_untouched(self):
        self.assertEqual(self.dest.read_bytes(), OLD)
        self.assertEqual(self.dest.stat().st_ino, self.old_inode)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o755)
        self.assert_no_leftovers(["manage.py"])

    def assert_no_leftovers(self, names):
        # No temp file, no __pycache__, nothing but what should be there.
        self.assertEqual(sorted(p.name for p in self.lib.iterdir()), names)

    def test_truncated_download_leaves_the_old_file_intact(self):
        # The v1.0.3 bug, at its worst: curl exits cleanly with half
        # the file. The pinned hash refuses it, in the temp file.
        result = self.run_fetch(payload=NEW[:len(NEW) // 2])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hash mismatch", result.stderr)
        self.assert_old_file_untouched()

    def test_hash_mismatch_leaves_the_old_file_intact(self):
        result = self.run_fetch(payload=b"print('someone else')\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hash mismatch", result.stderr)
        self.assert_old_file_untouched()

    def test_curl_failure_with_a_partial_file_changes_nothing(self):
        result = self.run_fetch(payload=NEW[:20], curl_exit=18)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("curl: (18)", result.stderr)
        self.assertIn("nothing already installed was changed",
                      result.stderr)
        self.assert_old_file_untouched()

    def test_empty_download_changes_nothing(self):
        result = self.run_fetch(payload=b"")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("downloaded empty", result.stderr)
        self.assert_old_file_untouched()

    def test_code_this_python_cannot_run_changes_nothing(self):
        # Hash matches the pin exactly; only the compile check can
        # refuse it, and it must do so before the move.
        bad = b"def broken(:\n"
        result = self.run_fetch(
            expected=hashlib.sha256(bad).hexdigest(), payload=bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SyntaxError", result.stderr)
        self.assertIn(str(self.dest), result.stderr)
        self.assert_old_file_untouched()

    def test_good_download_swaps_in_with_mode_755(self):
        self.dest.chmod(0o700)  # prove the mode is set, not inherited
        result = self.run_fetch(payload=NEW)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.read_bytes(), NEW)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o755)
        self.assert_no_leftovers(["manage.py"])

    def test_local_copy_beside_the_installer(self):
        # A component beside install.sh is used as before, through
        # the same temp file and checks; curl must not be reached.
        (self.script_dir / "manage.py").write_bytes(NEW)
        result = self.run_fetch(curl_exit=99)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.read_bytes(), NEW)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o755)
        self.assert_no_leftovers(["manage.py"])

    def test_bad_local_copy_changes_nothing(self):
        (self.script_dir / "manage.py").write_bytes(NEW[:30])
        result = self.run_fetch(curl_exit=99)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("hash mismatch", result.stderr)
        self.assert_old_file_untouched()

    def test_fresh_install_good_and_bad(self):
        self.dest.unlink()
        result = self.run_fetch(payload=NEW[:30])
        self.assertNotEqual(result.returncode, 0)
        self.assert_no_leftovers([])  # no half file left to run
        result = self.run_fetch(payload=NEW)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.read_bytes(), NEW)
        self.assert_no_leftovers(["manage.py"])

    def test_failure_error_is_translated(self):
        result = self.run_fetch(payload=NEW[:20], curl_exit=18,
                                language="ja")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("再実行", result.stderr)
        self.assertNotIn("nothing already installed", result.stderr)
        self.assert_old_file_untouched()


class DownloadSites(unittest.TestCase):
    def test_fetch_component_never_writes_the_destination_directly(self):
        body = _fetch_component()
        self.assertIn('mktemp "$(dirname "$dest")/.$name.XXXXXX"', body)
        self.assertIn('curl -fsSL "$REPO_RAW/$name" -o "$tmp"', body)
        self.assertIn('cp "$script_dir/$name" "$tmp"', body)
        self.assertIn('mv -f "$tmp" "$dest"', body)
        self.assertNotIn('-o "$dest"', body)
        self.assertNotIn("py_compile", body)

    def test_every_curl_output_file_is_a_temp_file(self):
        # The audit, kept true: components, the Xray installer,
        # Hysteria2 and Ookla are the only curl -o sites in
        # install.sh, and every one of them writes a temp file, never
        # a live one. (ipify goes to a validated variable, DNSTT is
        # cloned and built in a temp directory, certbot and apt own
        # their own staging.)
        targets = []
        for line in INSTALL.splitlines():
            stripped = line.strip()
            if stripped.startswith("#") or "curl " not in line:
                continue
            match = re.search(r'\bcurl\b.* -o ("[^"]+")', line)
            if match:
                targets.append(match.group(1))
        self.assertEqual(
            targets,
            ['"$tmp"', '"$XRAY_TMP/Xray-linux-64.zip"', '"$HYSTERIA_TMP"',
             '"$DNSTT_TMP/go.tgz"',
             '"$SPEEDTEST_TMP/speedtest.tgz"'])
        self.assertNotRegex(INSTALL, r"(?m)^\s*wget\b")

    def test_xray_zip_is_hash_checked_before_it_is_unpacked(self):
        self.assertNotIn("XRAY_INSTALLER", INSTALL)
        self.assertLess(INSTALL.index('"$XRAY_ZIP_SHA256"'),
                        INSTALL.index('unzip -q -o "$XRAY_TMP/Xray-linux-64.zip"'))

    def test_new_error_in_all_14_languages(self):
        rows = re.findall(
            r"(?m)^MSG_(\w+)\[download_install_failed\]=(.*)$", INSTALL)
        self.assertEqual(
            [code for code, _text in rows],
            ["en", "es", "id", "ms", "fr", "pt_BR", "ru", "ar", "tr",
             "ur", "hi", "zh_CN", "ko", "ja"])
        for code, text in rows:
            self.assertEqual(text.count("%s"), 1, code)
            self.assertEqual(text.count("%"), 1, code)

    def test_version_and_changelog(self):
        self.assertEqual(
            re.findall(r'(?m)^SCRIPT_VERSION="([^"]+)"$', INSTALL),
            ["1.0.10"])
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, r"(?m)^## v?1\.0\.4$")
        self.assertLess(changelog.index("## 1.0.4"),
                        changelog.index("## 1.0.3"))


if __name__ == "__main__":
    unittest.main()
