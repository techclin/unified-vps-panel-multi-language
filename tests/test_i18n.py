#!/usr/bin/env python3
"""Catalogue, installer-language and banner checks. Local and offline:
    python3 tests/test_i18n.py
No server, certificate, account or network is touched; manage.py is
pointed at a temporary state directory before it is imported.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TMP = tempfile.mkdtemp(prefix="vps-i18n-test-")
os.environ.update(
    VPS_AUTOSCRIPT_TEST="1",
    VPS_AUTOSCRIPT_ETC_DIR=_TMP,
    VPS_AUTOSCRIPT_STATE=os.path.join(_TMP, "state.json"),
    VPS_AUTOSCRIPT_XRAY_CONFIG=os.path.join(_TMP, "xray.json"),
    VPS_AUTOSCRIPT_NO_GEO="1",
)
sys.path.insert(0, ROOT)
import i18n  # noqa: E402
import manage  # noqa: E402

ORDER = ["en", "es", "id", "ms", "fr", "pt-BR", "ru", "ar", "tr",
         "ur", "hi", "zh-CN", "ko", "ja"]


class Catalogue(unittest.TestCase):
    def test_order_and_rtl(self):
        self.assertEqual(list(i18n.LANGUAGE_CODES), ORDER)
        self.assertEqual([c for c in ORDER if i18n.is_rtl(c)], ["ar", "ur"])

    def test_panels_complete(self):
        self.assertEqual(len(set(i18n.MESSAGES)), len(i18n.MESSAGES))
        for code in ORDER[1:]:
            rows = i18n.TRANSLATIONS[code]
            self.assertEqual(len(rows), len(i18n.MESSAGES), code)
            for source, translated in zip(i18n.MESSAGES, rows):
                self.assertTrue(translated.strip(), (code, source))
                self.assertEqual(i18n.placeholders(translated),
                                 i18n.placeholders(source), (code, source))

    def test_dates_and_turkish(self):
        for code in ORDER:
            self.assertEqual(len(i18n.MONTHS[code]), 12, code)
            self.assertEqual(len(i18n.WEEKDAYS[code]), 7, code)
        self.assertEqual(i18n.upper("iı", "tr"), "İI")

    def test_english_fallback(self):
        i18n.set_language("ja")
        self.assertEqual(i18n.t("a string not in the catalogue {p0}", p0=3),
                         "a string not in the catalogue 3")
        i18n.set_language("en")


def _installer_block():
    text = Path(ROOT, "install.sh").read_text(encoding="utf-8")
    start = text.index("# === BEGIN INSTALLER I18N")
    end = text.index("# === END INSTALLER I18N")
    return text[start:end]


def _bash(script, stdin=""):
    prelude = ('STATE_DIR=$(mktemp -d)\n'
               'die() { printf "%s\\n" "$*" >&2; exit 1; }\n')
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False,
                                     encoding="utf-8") as fh:
        fh.write(prelude + _installer_block() + script)
        path = fh.name
    try:
        return subprocess.run(["bash", path], input=stdin,
                              capture_output=True, text=True)
    finally:
        os.unlink(path)


class Installer(unittest.TestCase):
    def test_tables_complete(self):
        script = r'''
for code in "${LANGUAGE_CODES[@]:1}"; do
  suffix=${code//-/_}; declare -n table="MSG_$suffix"
  [ "${#table[@]}" = "${#MSG_en[@]}" ] || { echo "count $code"; exit 1; }
  for key in "${!MSG_en[@]}"; do
    [ -n "${table[$key]:-}" ] || { echo "empty $code $key"; exit 1; }
    a=$(printf %s "${MSG_en[$key]}" | grep -o %s | wc -l)
    b=$(printf %s "${table[$key]}" | grep -o %s | wc -l)
    [ "$a" = "$b" ] || { echo "placeholders $code $key"; exit 1; }
  done
done
echo "${#MSG_en[@]}"
'''
        result = _bash(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertGreater(int(result.stdout.strip()), 100)

    def test_numbered_prompt(self):
        for given, expected in [("\n", "en"), ("1\n", "en"), ("2\n", "es"),
                                ("6\n", "pt-BR"), ("12\n", "zh-CN"),
                                ("14\n", "ja"),
                                ("0\n15\ntext\nes\n-1\n123\n2\n", "es")]:
            with tempfile.TemporaryDirectory() as tmp:
                inp = os.path.join(tmp, "in"); out = os.path.join(tmp, "out")
                Path(inp).write_text(given)
                result = _bash(f'prompt_language {inp} {out} && echo "$LANGUAGE"')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)
                shown = Path(out).read_text(encoding="utf-8")
                self.assertIn("1  English", shown)
                self.assertIn("2  Español", shown)
                self.assertIn("14  日本語", shown)


class BannerAndWidth(unittest.TestCase):
    def test_banner_all_languages(self):
        for code in ORDER:
            text = manage.default_banner(code)
            self.assertLessEqual(len(text.encode("utf-8")), 4096, code)
            self.assertTrue(manage.banner_plain(text).strip(), code)
            self.assertIn("t.me/", text, code)

    def test_width(self):
        self.assertEqual(manage._vlen("中文"), 4)
        self.assertLessEqual(manage._vlen(manage._clip("中文中文中文", 7)), 7)
        for line in manage._wrap("中文" * 30, 20):
            self.assertLessEqual(manage._vlen(line), 20)


if __name__ == "__main__":
    unittest.main(verbosity=2)
