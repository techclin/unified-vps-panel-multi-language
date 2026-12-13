#!/usr/bin/env python3
import os, sys, tempfile, unittest
from unittest import mock
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TMP=tempfile.mkdtemp(prefix="vps-header-test-")
os.environ.update(VPS_AUTOSCRIPT_TEST="1",VPS_AUTOSCRIPT_ETC_DIR=_TMP,
 VPS_AUTOSCRIPT_STATE=os.path.join(_TMP,"state.json"),VPS_AUTOSCRIPT_NO_GEO="1")
sys.path.insert(0,ROOT)
import manage  # noqa
i18n = manage.i18n

class Headers(unittest.TestCase):
    def test_widths_all_languages(self):
        for code in i18n.LANGUAGE_CODES:
            i18n.set_language(code)
            for marker in ({"version":"1.0.1"},None):
                with mock.patch.object(manage,"installed_version",return_value=marker):
                    for w in (40,50,60,64,76,80,100):
                        lines=manage._banner(w)
                        self.assertTrue(all(manage._vlen(x)<=w for x in lines),(code,w))
                        text="\n".join(lines)
                        self.assertIn("UNIFIED VPS GLOBAL",text)
                        self.assertIn("v1.0.1" if marker else i18n.t("unknown"),text)
                        if w<74: self.assertIn("© TECHCLIN",text)
                        else: self.assertIn(manage._TECHCLIN_ART[0],text)
        i18n.set_language("en")
    def test_ssh_banner_migration(self):
        for code in i18n.LANGUAGE_CODES:
            self.assertIn("© TECHCLIN",manage.default_banner(code))
            self.assertIn("UNIFIED VPS GLOBAL",manage.default_banner(code))
            self.assertLessEqual(len(manage.default_banner(code).encode()),4096)
            self.assertTrue(manage._is_known_default_banner(manage.default_banner(code,_legacy=True)))
        self.assertFalse(manage._is_known_default_banner("custom\n"))
    def test_internal_edition_unchanged(self):
        self.assertEqual(manage.EDITION,"unified-vps-panel-multi-language")
if __name__=="__main__": unittest.main(verbosity=2)
