"""Unicode normalization, Indic digit mapping, Devanagari transliteration, and Hinglish phonetics."""
from __future__ import annotations

import re
import unicodedata

INDIC_DIGITS = str.maketrans("०१२३४५६७८९٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "0123456789" * 3)

# Fold common visually confusable Cyrillic/Greek characters to ASCII Latin
_HOMOGLYPHS = str.maketrans({
    "\u0410": "A", "\u0430": "a", "\u0412": "B", "\u0415": "E", "\u0435": "e",
    "\u041a": "K", "\u043a": "k", "\u041c": "M", "\u041d": "H", "\u041e": "O",
    "\u043e": "o", "\u0420": "P", "\u0440": "p", "\u0421": "C", "\u0441": "c",
    "\u0422": "T", "\u0425": "X", "\u0445": "x", "\u0456": "i", "\u0406": "I",
})

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")

_VOWELS = {
    "अ": "a", "आ": "aa", "इ": "i", "ई": "ee", "उ": "u", "ऊ": "oo",
    "ऋ": "ri", "ए": "e", "ऐ": "ai", "ओ": "o", "औ": "au",
    "ऑ": "o", "ॲ": "e", "ऍ": "e",
}

_MATRAS = {
    "ा": "a", "ि": "i", "ी": "ee", "ु": "u", "ू": "oo", "ृ": "ri",
    "े": "e", "ै": "ai", "ो": "o", "ौ": "au", "ॉ": "o", "ॅ": "e",
}

_CONSONANTS = {
    "क": "k", "ख": "kh", "ग": "g", "घ": "gh", "ङ": "n",
    "च": "ch", "छ": "chh", "ज": "j", "झ": "jh", "ञ": "n",
    "ट": "t", "ठ": "th", "ड": "d", "ढ": "dh", "ण": "n",
    "त": "t", "थ": "th", "द": "d", "ध": "dh", "न": "n",
    "प": "p", "फ": "ph", "ब": "b", "भ": "bh", "म": "m",
    "य": "y", "र": "r", "ल": "l", "व": "v", "श": "sh",
    "ष": "sh", "स": "s", "ह": "h",
    "क़": "k", "ख़": "kh", "ग़": "gh", "ज़": "z", "ड़": "r",
    "ढ़": "rh", "फ़": "f", "य़": "y", "ळ": "l", "ऩ": "n",
}

_NASAL = {"ं": "n", "ँ": "n", "ः": "h"}
_HALANT = "्"
_NUKTA = "़"

_DEVA_WORD_RE = re.compile(r"[\u0900-\u097F]+")

_HONORIFICS = {
    "ji", "sahab", "saheb", "babu", "bhai", "bhaiya", "didi", "behenji",
    "behen", "ben", "devi", "amma", "chachu", "mama", "papa", "mataji",
    "pitaji", "shri", "smt", "mr", "mrs", "ms", "miss", "kumari", "km",
}

_NAME_ABBREV = {
    "md": "mohammad",
    "mohd": "mohammad",
    "mohammed": "mohammad",
    "muhammad": "mohammad",
    "mohammad": "mohammad",
    "mhd": "mohammad",
    "mahmud": "mohammad",
    "mahmood": "mohammad",
    "mahmoud": "mohammad",
}


def normalize_text(text: str) -> str:
    """NFKC-normalize, strip zero-width chars, fold homoglyphs and Indic digits."""
    s = unicodedata.normalize("NFKC", text)
    s = _ZERO_WIDTH_RE.sub("", s)
    s = s.translate(_HOMOGLYPHS).translate(INDIC_DIGITS)
    return s


def strip_diacritics(text: str) -> str:
    nfd = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")


def transliterate_deva_word(word: str) -> str:
    """Transliterate a single Devanagari token into normalized Latin."""
    chars = list(word)
    out: list[str] = []
    i = 0
    n = len(chars)
    while i < n:
        ch = chars[i]
        # Handle nukta-modified consonants
        if i + 1 < n and chars[i + 1] == _NUKTA and (ch + _NUKTA) in _CONSONANTS:
            cons = _CONSONANTS[ch + _NUKTA]
            i += 2
        elif ch in _CONSONANTS:
            cons = _CONSONANTS[ch]
            i += 1
        elif ch in _VOWELS:
            out.append(_VOWELS[ch])
            i += 1
            continue
        elif ch in _NASAL:
            out.append(_NASAL[ch])
            i += 1
            continue
        elif ch in _MATRAS:
            out.append(_MATRAS[ch])
            i += 1
            continue
        else:
            if ch != _NUKTA and ch != _HALANT:
                out.append(ch)
            i += 1
            continue

        # Special conjuncts
        if cons == "k" and i < n and chars[i] == _HALANT and i + 1 < n and chars[i + 1] == "ष":
            cons = "ksh"
            i += 2
        elif cons == "j" and i < n and chars[i] == _HALANT and i + 1 < n and chars[i + 1] == "ञ":
            cons = "gy"
            i += 2

        out.append(cons)
        # Check following vowel/halant
        if i < n and chars[i] == _HALANT:
            i += 1
        elif i < n and chars[i] in _MATRAS:
            out.append(_MATRAS[chars[i]])
            i += 1
        else:
            # Inherent schwa 'a', deleted at word end or before nasal+end
            is_end = (i >= n) or (i == n - 1 and chars[i] in _NASAL)
            if not is_end:
                out.append("a")
    return "".join(out)


def to_latin(text: str) -> str:
    """Convert mixed Devanagari/Latin text to normalized ASCII-folded Latin."""
    s = normalize_text(text)
    s = _DEVA_WORD_RE.sub(lambda m: transliterate_deva_word(m.group(0)), s)
    s = strip_diacritics(s)
    return s


def phonetic_token(token: str) -> str:
    """Normalize a Latin or Devanagari name token for cross-script matching."""
    lat = to_latin(token).lower()
    lat = re.sub(r"[^a-z]", "", lat)
    if not lat:
        return ""
    if lat in _NAME_ABBREV:
        lat = _NAME_ABBREV[lat]
    # Aspirated consonant & Hinglish spelling normalization (keep 'ch' distinct from 'k')
    lat = lat.replace("chh", "\x01").replace("ch", "\x01")
    lat = lat.replace("ph", "f").replace("sh", "s")
    lat = lat.replace("kh", "k").replace("gh", "g").replace("bh", "b")
    lat = lat.replace("dh", "d").replace("th", "t").replace("jh", "j")
    lat = lat.replace("w", "v").replace("z", "j").replace("q", "k")
    lat = re.sub(r"c(?=[eiy])", "s", lat)
    lat = lat.replace("c", "k")
    lat = lat.replace("\x01", "ch")
    lat = lat.replace("ou", "au").replace("oo", "u").replace("uu", "u")
    lat = lat.replace("ee", "i").replace("ii", "i").replace("ae", "e").replace("ai", "e").replace("ey", "e")
    lat = lat.replace("aa", "a")
    # Collapse consecutive duplicate letters
    lat = re.sub(r"(.)\1+", r"\1", lat)
    # Remove short medial/trailing schwa differences (e.g. kamala vs kamla, pandeya vs pandey)
    if len(lat) > 4 and lat.endswith(("a", "h")):
        lat = lat[:-1]
    return lat


def clean_name_tokens(name: str) -> list[str]:
    """Extract normalized non-honorific name tokens in Latin."""
    lat = to_latin(name).lower()
    raw_tokens = re.findall(r"[a-z]+", lat)
    tokens: list[str] = []
    for tok in raw_tokens:
        if tok in _HONORIFICS:
            continue
        if tok in _NAME_ABBREV:
            tokens.append(_NAME_ABBREV[tok])
        elif len(tok) >= 2:
            tokens.append(tok)
    return tokens


def phonetic_name_tokens(name: str) -> list[str]:
    return [p for p in (phonetic_token(t) for t in clean_name_tokens(name)) if p]
