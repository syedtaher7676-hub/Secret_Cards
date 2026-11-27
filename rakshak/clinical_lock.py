"""Clinical preservation lock: identifies protected medical spans before PII redaction."""
from __future__ import annotations

import re

# Symptom / clinical words after C/O so "C/O fever" is locked while "C/O Ramesh" is not.
_CLINICAL_CO_WORDS = re.compile(
    r"\b(?:fever|bukhar|pain|dard|cough|khansi|cold|headache|giddiness|chills|"
    r"weakness|kamzori|breathlessness|dyspnoea|dyspnea|vomiting|ulti|loose|"
    r"motions|diarrhoea|diarrhea|burning|micturition|swelling|edema|rash|"
    r"chest|abdomen|abdominal|throat|joint|back|body|ache|vertigo|nausea|"
    r"palpitation|jaundice|bleeding|sputum|haemoptysis|hemoptysis|malaise|"
    r"anorexia|generalised|generalized|x\s*\d+|for\s+\d+|\d+\s*(?:days?|wks?|weeks?|months?|दिन))\b",
    re.I,
)

_ADDRESS_MARKERS = re.compile(
    r"\b(?:H\.?\s*No\.?|House|Makan|Ward\s+\d+|Mohalla|Colony|Tola|Basti|"
    r"Vill\.?|Village|Gram|Tehsil|Distt\.?|District|Pin|PIN|near|opp\.?)\b|"
    r"मकान|मोहल्ला|ग्राम|तहसील|जिला",
    re.I,
)

_LOCK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # Clinicians & health workers (Latin & Devanagari)
    ("doctor", re.compile(
        r"\bDr\.?\s+[A-Z][A-Za-z\.]+(?:\s+[A-Z][A-Za-z\.]+){0,3}"
        r"(?:\s*\([A-Z][A-Za-z\s\.]+\))?"
    )),
    ("doctor", re.compile(r"डॉ\.?\s*[\u0900-\u097F]+(?:\s+[\u0900-\u097F]+){0,2}")),
    ("doctor", re.compile(r"\b(?:Nurse|Sister|Sr\.?)\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2}")),
    ("doctor", re.compile(r"(?:सिस्टर|नर्स)\s+[\u0900-\u097F]+(?:\s+[\u0900-\u097F]+){0,2}")),
    ("doctor", re.compile(r"\bASHA\s+workers?\b")),
    ("doctor", re.compile(r"\breferred\s+by\s+ASHA\b", re.I)),

    # Hospital & lab organization names
    ("hospital", re.compile(
        r"\b(?:[A-Z][A-Za-z0-9&\-\.]+(?:\s+[A-Z][A-Za-z0-9&\-\.]+){0,5})\s+"
        r"(?:Multispeciality\s+Hospital|Charitable\s+Hospital|District\s+Hospital(?:\s+[A-Z][a-z]+)?|"
        r"Hospital|Seva\s+Sadan|Pathology|Diagnostics|In-house\s+Lab|Labs?|Medical\s+College|Clinic)\b"
        r"(?:\s*\([^)]+\))?"
    )),
    ("hospital", re.compile(r"(?:AROGYA SEVA SADAN|SANJEEVANI MULTISPECIALITY HOSPITAL|JEEVAN JYOTI CHARITABLE HOSPITAL)(?:,\s*[A-Z]+)?")),

    # Hospital wards (distinguished from residential Ward N inside addresses)
    ("ward", re.compile(r"(?:NURSING NOTES\s*-\s*)?Ward\s+\d+\s*\([^)]+\)(?:\s*[,/]\s*Bed\s+\d+)?", re.I)),
    ("ward", re.compile(r"Ward/Bed:\s*Ward\s+\d+(?:\s*\([^)]+\))?(?:\s*/\s*Bed\s+\d+)?", re.I)),
    ("ward", re.compile(r"(?:admission\s+to|admitted\s+to|shifted\s+to)\s+Ward\s+\d+(?:\s*\([^)]+\))?", re.I)),
    ("ward", re.compile(r"(?m)^Ward:\s*\d+(?:\s*\([^)]+\))?\s*$")),

    # Disease eponyms (e.g. Parkinson's disease, Addison's disease)
    ("eponym", re.compile(
        r"\b[A-Z][a-z]+(?:'s|s')?\s+(?:disease|syndrome|lymphoma|palsy|crisis|phenomenon|triad|sign)\b"
    )),
    ("eponym", re.compile(r"\b[a-z]+(?:'s)\s+(?:disease|syndrome)\b")),

    # Clinical history phrases
    ("history", re.compile(r"\b(?:No\s+)?(?:K/C/O|H/O)\s*:?\s*[^\n\.;]+", re.I)),

    # Prescriptions & doses
    ("medication", re.compile(
        r"(?:Tab|Cap|Inj|Syp|Inh|Sachet|Drops|Oint|Cream|Gel)\.?\s+[^\n,;]+"
    )),
    ("medication", re.compile(r"\bDolo\s+650(?:\s+(?:OD|BD|TDS|QID|SOS)(?:\s+x\s+\d+\s+\w+)?)?", re.I)),
    ("dose", re.compile(
        r"\b\d+(?:\.\d+)?\s*(?:mg|mcg|g|gm|ml|mL|units?|IU|puffs?|sachets?|tablets?|%)"
        r"(?:\s*\+\s*\d+(?:\.\d+)?\s*(?:mg|mcg|g|gm|ml|mL))?\b",
        re.I,
    )),
    ("frequency", re.compile(r"\b[012]-[012]-[012](?:-[012])?\b")),
    ("frequency", re.compile(r"\b(?:OD|BD|TDS|QID|SOS|HS|PRN|STAT)\b(?:\s+x\s+\d+\s+(?:days?|wks?|weeks?|months?))?")),
    ("duration", re.compile(r"\bx\s+\d+\s+(?:days?|wks?|weeks?|months?|yrs?|years?)\b", re.I)),

    # Vitals & labs
    ("vital", re.compile(r"\bBP\s*:?\s*\d{2,3}\s*/\s*\d{2,3}(?:\s*mmHg)?", re.I)),
    ("vital", re.compile(r"\bPulse\s*:?\s*\d{2,3}(?:\s*/\s*min)?", re.I)),
    ("vital", re.compile(r"\bSpO2\s*:?\s*\d{2,3}\s*%?", re.I)),
    ("vital", re.compile(r"\bTemp(?:erature)?\s*:?\s*\d+(?:\.\d+)?\s*°?\s*[FC]\b", re.I)),
    ("vital", re.compile(r"बुखार\s*\d+(?:\.\d+)?\s*[FC]?")),
    ("lab", re.compile(
        r"\b(?:RBS|HbA1c|Haemoglobin|Hemoglobin|Serum\s+Creatinine|Platelet(?:\s+Count)?|"
        r"Total\s+WBC\s+Count|Serum\s+Sodium|TSH|Random\s+Blood\s+Sugar)\s*:?\s*\d+(?:\.\d+)?\s*"
        r"(?:g/dL|mg/dL|mmol/L|mIU/L|/uL|U/L|%)?",
        re.I,
    )),
    ("lab", re.compile(r"\b\d+(?:\.\d+)?\s*(?:g/dL|mg/dL|mmol/L|mIU/L|/uL|U/L)\b")),
    ("code", re.compile(r"\b[A-TV-Z]\d{2}(?:\.\d{1,2})?\b")),
]

_CO_RE = re.compile(r"(?<![A-Za-z/])\bC/O\s*:?\s*([^\n;\.]+)", re.I)


def find_locked_spans(text: str) -> list[tuple[int, int, str]]:
    """Return sorted, merged non-overlapping (start, end, kind) clinical spans."""
    raw: list[tuple[int, int, str]] = []
    for kind, rx in _LOCK_PATTERNS:
        for m in rx.finditer(text):
            raw.append((m.start(), m.end(), kind))

    # Context-disambiguated C/O (complaint of vs care of)
    for m in _CO_RE.finditer(text):
        tail = m.group(1)
        if _CLINICAL_CO_WORDS.search(tail) and not _ADDRESS_MARKERS.search(tail):
            raw.append((m.start(), m.end(), "complaint"))

    if not raw:
        return []
    raw.sort(key=lambda x: (x[0], -(x[1] - x[0])))
    merged: list[tuple[int, int, str]] = [raw[0]]
    for s, e, k in raw[1:]:
        ps, pe, pk = merged[-1]
        if s < pe:
            if e > pe:
                merged[-1] = (ps, e, pk)
        else:
            merged.append((s, e, k))
    return merged


def overlaps_lock(start: int, end: int, locks: list[tuple[int, int, str]]) -> bool:
    """Binary-search check whether [start, end) overlaps any locked clinical span."""
    lo, hi = 0, len(locks) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        ls, le, _ = locks[mid]
        if end <= ls:
            hi = mid - 1
        elif start >= le:
            lo = mid + 1
        else:
            return True
    return False
