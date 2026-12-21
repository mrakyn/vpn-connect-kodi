import ast
import json
import tempfile
import unittest
from pathlib import Path
from resources.lib.i18n import (EN, LANGUAGES, LOCALES, translator, normalize_language,
                                selected_language, country_label, status_message)
from resources.lib.storage import settings, patch_settings

ROOT=Path(__file__).resolve().parents[1]

class LocalizationTests(unittest.TestCase):
    def test_dictionary_keys_and_nonempty_values(self):
        self.assertEqual(len(LANGUAGES),11)
        self.assertEqual(len(EN),184)
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                d=json.loads((LOCALES/(lang+".json")).read_text(encoding="utf-8"))
                self.assertEqual(d.keys(), EN.keys())
                self.assertTrue(all(isinstance(v,str) and v.strip() for v in d.values()))
                self.assertEqual(translator(lang)("title"),"VPN Connect")
                if lang!="en":
                    self.assertGreater(sum(d[k]!=EN[k] for k in EN),155)

    def test_every_static_ui_key_available(self):
        tree=ast.parse((ROOT/"default.py").read_text())
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="T" and node.args:
                key=node.args[0]
                if isinstance(key,ast.Constant) and isinstance(key.value,str):
                    self.assertIn(key.value,EN)

    def test_language_codes(self):
        for raw,expected in [("cs-CZ","cs"),("cz","cs"),("eng","en"),("de_DE","de"),
                             ("it-IT","it"),("resource.language.it_it","it"),("pl","pl"),("ru_RU","ru"),
                             ("Chinese (Simple)","zh"),("zh_CN","zh"),("ja_JP","ja"),("es-MX","es"),
                             ("pt_BR","pt"),("ar_SA","ar"),("xx","en"),(None,"en")]:
            with self.subTest(raw=raw):
                self.assertEqual(normalize_language(raw),expected)

    def test_manual_override_and_auto(self):
        self.assertEqual(selected_language("auto","de-DE"),"de")
        self.assertEqual(selected_language("it","cs-CZ"),"it")
        self.assertEqual(selected_language("unknown","ja"),"ja")
        self.assertEqual(selected_language({},"ar"),"ar")

    def test_preferences_preserve_vpn(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            self.assertEqual(settings(root)["language"],"auto")
            patch_settings(root,protocol="wireguard",wg_host="cz206.nordvpn.com",
                           failover=True,kill_switch=True,reconnect=True,wg_seed="cz206.nordvpn.com")
            before=settings(root)
            patch_settings(root,language="it")
            after=settings(root)
            self.assertEqual(after.pop("language"),"it")
            before.pop("language")
            self.assertEqual(after,before)

    def test_countries_and_fallback(self):
        for lang in LANGUAGES:
            d=json.loads((LOCALES/("countries-"+lang+".json")).read_text())
            self.assertEqual(len(d),250)
            self.assertTrue(all(d.values()))
        self.assertEqual(country_label("it","CZ","Czech Republic"),"Cechia")
        self.assertEqual(country_label("de","DE"),"Deutschland")
        self.assertEqual(country_label("ar","uk"),"المملكة المتحدة")
        self.assertEqual(country_label("cs","zz","Unknown"),"Unknown")

    def test_known_unknown_status_and_raw_log(self):
        self.assertEqual(status_message("it","connected"),"CONNESSO")
        self.assertEqual(status_message("de",""),"")
        self.assertEqual(status_message("it","iptables runtime error"),translator("it")("technical_error"))
        self.assertEqual(translator("it")("iptables runtime error"),"iptables runtime error")
        self.assertEqual(status_message("cs","Protection recovery needed; select Disconnect"),
                         translator("cs")("protection_recovery"))

    def test_known_script_characters(self):
        for lang,lo,hi in [("ar",0x600,0x6ff),("zh",0x4e00,0x9fff),("ja",0x3040,0x30ff),
                           ("ru",0x400,0x4ff)]:
            self.assertTrue(any(lo<=ord(c)<=hi for c in translator(lang)("quick")))
