"""Offline localization. Never translate protocol values, hostnames or API identifiers."""
import json
from functools import lru_cache
from pathlib import Path

LANGUAGES = {
    "cs": "Čeština", "en": "English", "de": "Deutsch", "it": "Italiano",
    "pl": "Polski", "ru": "Русский", "zh": "简体中文", "ja": "日本語",
    "es": "Español", "pt": "Português", "ar": "العربية",
}
LOCALES = Path(__file__).with_name("locales")
ALIASES = {
    "cz":"cs","ces":"cs","cze":"cs","czech":"cs","čeština":"cs",
    "eng":"en","english":"en","ger":"de","deu":"de","german":"de","deutsch":"de",
    "ita":"it","italian":"it","italiano":"it","pol":"pl","polish":"pl","polski":"pl",
    "rus":"ru","russian":"ru","русский":"ru","chi":"zh","zho":"zh","chinese":"zh",
    "jpn":"ja","japanese":"ja","spa":"es","spanish":"es","español":"es",
    "por":"pt","portuguese":"pt","português":"pt","ara":"ar","arabic":"ar",
}
# Kodi and legacy service status strings remain unchanged on disk.
LEGACY = {"Protection recovery needed; select Disconnect":"protection_recovery",
          "Disconnect first before changing protection":"disconnect_first",
          "Disconnect first to change server while protected network is unavailable":"disconnect_first",
          "Disconnect first to release protection":"disconnect_first",
          "Always-on cached endpoint changed; disable first":"always_on_locked",
          "Always-on installation not verified":"always_on_failed",
          "Protection rules changed or could not be verified; disconnect to recover":"protection_unverified"}

def normalize_language(value):
    if not isinstance(value,str):
        return "en"
    code=value.strip().lower().replace("_","-")
    if code.startswith("resource.language."):
        code=code[len("resource.language."):]
    if code in LANGUAGES:
        return code
    if code in ALIASES:
        return ALIASES[code]
    first=code.split("-",1)[0].split(" ",1)[0]
    return first if first in LANGUAGES else ALIASES.get(first,"en")

def selected_language(preference, kodi_language):
    return normalize_language(kodi_language if not isinstance(preference,str) or preference not in LANGUAGES else preference)

@lru_cache(maxsize=24)
def _load(name):
    try:
        value=json.loads((LOCALES/(name+".json")).read_text(encoding="utf-8"))
        return value if isinstance(value,dict) else {}
    except (OSError,ValueError):
        return {}

EN=_load("en")
CS=_load("cs")

def translator(lang):
    values=_load(normalize_language(lang))
    def translate(key):
        if not isinstance(key,str):
            return key
        k=LEGACY.get(key,key)
        return values.get(k,EN.get(k,key))
    return translate

def status_message(lang, message):
    """Plain UI status, retaining original details separately in diagnostics."""
    if not message:
        return ""
    t=translator(lang)
    if message in EN or message in LEGACY:
        return t(message)
    return t("technical_error")

def country_label(lang, code, fallback=""):
    code=str(code or "").lower()
    if code=="uk": code="gb"
    return _load("countries-"+normalize_language(lang)).get(code, fallback or code.upper())
