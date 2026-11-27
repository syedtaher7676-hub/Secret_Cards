"""Multilingual PII detection, hidden-channel scrubbing, and clinical-safe redaction."""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import re
from dataclasses import dataclass, field

from .clinical_lock import find_locked_spans, overlaps_lock
from .translit import (
    INDIC_DIGITS,
    clean_name_tokens,
    normalize_text,
    phonetic_token,
    to_latin,
)

# Words that look capitalized or Devanagari in clinical docs but are never person names.
_NON_NAME_WORDS = {
    "patient", "name", "age", "sex", "gender", "uhid", "ipd", "opd", "mrn", "dob",
    "date", "mobile", "mob", "phone", "address", "ward", "bed", "tehsil", "distt",
    "district", "village", "gram", "mohalla", "pin", "pincode", "zip", "email",
    "consultant", "doctor", "dr", "nurse", "sister", "hospital", "clinic",
    "diagnostics", "pathology", "labs", "lab", "medicine", "surgery", "pulmonology",
    "emergency", "discharge", "summary", "admission", "admitted", "treated",
    "diagnosis", "complaints", "history", "course", "medications", "advice", "adv",
    "review", "attendant", "consent", "referral", "letter", "report", "sample",
    "forwarded", "attachment", "notes", "nursing", "visitor", "log", "helpdesk",
    "routine", "haemoglobin", "hemoglobin", "random", "blood", "sugar", "serum",
    "creatinine", "platelet", "count", "total", "wbc", "sodium", "tsh", "hba1c",
    "typhoid", "fever", "malaria", "dengue", "anaemia", "anemia", "diabetes",
    "mellitus", "hypertension", "hypothyroidism", "tuberculosis", "lung",
    "pneumonia", "gastroenteritis", "colitis", "urinary", "tract", "infection",
    "parkinson", "addison", "disease", "syndrome", "unspecified", "essential",
    "primary", "chronic", "acute", "stable", "condition", "generalised",
    "generalized", "weakness", "headache", "giddiness", "cough", "burning",
    "micturition", "breathlessness", "exertion", "pain", "abdomen", "conservatively",
    "low", "salt", "diabetic", "diet", "tab", "cap", "inj", "syp", "inh", "sachet",
    "dolo", "paracetamol", "azithromycin", "ceftriaxone", "doxycycline",
    "metformin", "glimepiride", "amlodipine", "telmisartan", "ramipril",
    "pantoprazole", "atorvastatin", "artesunate", "levothyroxine", "salbutamol",
    "rifampicin", "isoniazid", "insulin", "glargine", "ferrous", "sulphate",
    "folic", "acid", "levodopa", "carbidopa", "ors", "inhaler", "uttar", "pradesh",
    "india", "lucknow", "sitapur", "hardoi", "barabanki", "unnao", "raebareli",
    "rae", "bareli", "sultanpur", "bahraich", "mandir", "masjid", "gurudwara",
    "school", "bhawan", "tanki", "chowk", "bazar", "colony", "nagar", "tola",
    "basti", "kalan", "khurd", "january", "february", "march", "april", "may",
    "june", "july", "august", "september", "october", "november", "december",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "next", "morning", "evening", "night", "days", "weeks", "wks", "month",
    "months", "yrs", "years", "year", "male", "female", "other", "final",
    "active", "finished", "approved", "pending", "settled", "closed", "open",
    "caesarean", "section", "cataract", "phacoemulsification", "haemodialysis",
    "laparoscopic", "cholecystectomy", "appendicectomy", "inguinal", "hernia",
    "repair", "whipple", "procedure", "deep", "brain", "stimulation", "pan",
    "abha", "aadhaar", "aadhar", "pmjay", "policy", "remarks", "status", "test",
    "unit", "range", "loinc", "city", "lifeline", "pathkind", "sanjeevani",
    "jeevan", "jyoti", "arogya", "seva", "sadan", "district", "charitable",
    "multispeciality", "kali", "mata", "hanuman", "jama", "shiv", "panchayat",
    "primary", "pani", "subhash", "gandhi", "tilak", "kashiram", "purani",
    "pathan", "harijan", "raja", "khas", "garhi", "khera", "purwa", "ganj",
    "रमेश", "डॉ",  # doctor only when preceded by डॉ, handled via lock
}

# Common non-name Devanagari words in Hindi clinical notes/prescriptions
_DEVA_STOPWORDS = {
    "मरीज़", "का", "की", "के", "को", "से", "में", "पर", "है", "हैं", "था", "थी",
    "थे", "और", "या", "नहीं", "दिन", "सप्ताह", "महीने", "साल", "वर्ष", "नाम",
    "आयु", "लिंग", "पता", "ग्राम", "तहसील", "जिला", "मोबाइल", "पंजीकरण", "आईपीडी",
    "सं", "तारीख", "भर्ती", "छुट्टी", "निदान", "बुखार", "पेट", "दर्द", "खांसी",
    "कमजोरी", "चक्कर", "उल्टी", "दस्त", "सिरदर्द", "सांस", "डिस्चार्ज", "सारांश",
    "ओपीडी", "पर्चा", "पिता", "पति", "पुत्र", "पुत्री", "पत्नी", "मकान", "नं",
    "मोहल्ला", "के", "पास", "पीछे", "सामने", "मंदिर", "मस्जिद", "गुरुद्वारा",
    "स्कूल", "भवन", "टंकी", "चौक", "बाजार", "कॉलोनी", "नगर", "टोला", "बस्ती",
    "फेफड़ों", "टीबी", "निमोनिया", "मलेरिया", "डेंगू", "टाइफाइड", "मधुमेह",
    "उच्च", "रक्तचाप", "अनीमिया", "महिला", "पुरुष", "अन्य", "अस्पताल", "चिकित्सक",
    "दवा", "दवाई", "सलाह", "जांच", "रिपोर्ट", "रोगी", "काला", "अजार", "कलां", "खुर्द",
    "सीतापुर", "हरदोई", "बाराबंकी", "लखनऊ", "उन्नाव", "रायबरेली", "सुलतानपुर", "बहराइच",
    "बिलग्राम", "मिसरिख", "बिसवां", "नवाबगंज", "हैदरगढ़", "मलिहाबाद", "पुरवा",
    "सफीपुर", "लम्भुआ", "लालगंज", "डलमऊ", "नानपारा", "फतेहपुर", "संडीला",
    "काली", "माता", "हनुमान", "जामा", "शिव", "राम", "चौक", "कोतवाली",
}

# Broad pan-Indian given names & surnames (for unanchored text mentions only)
_COMMON_GIVEN = {
    "mahesh", "naresh", "shanti", "prakash", "usha", "rahul", "vijay", "vijai",
    "shyam", "shyaam", "fatima", "fatma", "naseem", "jaspreet", "sukhwinder",
    "sukhvinder", "kuldeep", "neha", "deepak", "salma", "yusuf", "sunita",
    "suneeta", "vikas", "kamal", "sunil", "jagdish", "shabana", "shahid",
    "hareesh", "harish", "raju", "kavita", "kavitha", "dinesh", "kishan",
    "mohammad", "mohammed", "muhammad", "zubair", "anil", "brijesh", "brajesh",
    "zainab", "zenab", "javed", "manoj", "ramesh", "akram", "rajan", "suresh",
    "mohan", "anita", "aneeta", "reema", "reena", "rina", "ajay", "asha",
    "mukesh", "parvati", "parvathi", "geeta", "gita", "kamla", "kamala",
    "ashok", "harpreet", "manpreet", "rukhsana", "sarita", "irfan", "farida",
    "mary", "anthony", "grace", "joseph", "arjun", "umesh", "rakesh", "amit",
    "santosh", "sita", "faizan", "aslam", "nasreen", "gopal", "rajesh",
    "imran", "salim", "kiran", "pooja", "priya", "ankit", "rohit", "sanjay",
    "manish", "vivek", "nisha", "meera", "radha", "lakshmi", "laxmi", "rekha",
    "seema", "babita", "mamta", "savita", "suman", "vandana", "arti", "kavya",
    "tariq", "aamir", "amir", "bilal", "umar", "rizwan", "rashid", "khalid",
    "wasim", "arif", "farhan", "nadim", "rehan", "sohail", "danish", "irshad",
    "gurpreet", "balwinder", "manjinder", "harjinder", "simran", "amanpreet",
    "pradeep", "pankaj", "alok", "vinod", "ashish", "nitin", "sumit", "gaurav",
    "rahul", "sachin", "varun", "tarun", "kapil", "lokesh", "devendra", "mahendra",
    "rajendra", "surendra", "narendra", "upendra", "jitendra", "yogesh", "hemant",
    "kusum", "usha", "pushpa", "kanti", "saroj", "madhu", "renu", "ritu",
    "anjali", "swati", "preeti", "jyoti", "divya", "sneha", "shweta", "pallavi",
}

_COMMON_SURNAMES = {
    "chauhan", "chouhan", "chaudhary", "choudhary", "tiwari", "yadav", "bano",
    "singh", "kaur", "paswan", "ansari", "verma", "thakur", "lodhi", "siddiqui",
    "siddiqi", "pandey", "pandeya", "mishra", "qureshi", "baig", "kumar",
    "kumari", "nishad", "rajput", "patel", "sharma", "sarma", "gupta", "malik",
    "khatoon", "masih", "prajapati", "kushwaha", "maurya", "joshi", "shaikh",
    "sheikh", "khan", "pathan", "mirza", "syed", "rizvi", "zaidi", "srivastava",
    "shrivastava", "saxena", "agarwal", "agrawal", "bansal", "jain", "rastogi",
    "dubey", "dwivedi", "trivedi", "chaturvedi", "shukla", "tripathi", "ojha",
    "pathak", "bhatt", "nair", "menon", "iyer", "iyengar", "reddy", "rao",
    "naidu", "deshmukh", "kulkarni", "joshi", "gokhale", "patil", "shinde",
    "pawar", "jadhav", "more", "banerjee", "chatterjee", "mukherjee", "bose",
    "ghosh", "das", "sen", "dutta", "sarkar", "roy", "bhattacharya",
}


def classify_field_name(col: str) -> str:
    """Classify a CSV column header or JSON key by normalized semantic role."""
    s = re.sub(r"['’]s\b", "", col.lower())
    s = re.sub(r"[^a-z0-9\u0900-\u097f]+", "_", s).strip("_")
    if not s:
        return "other"
    toks = set(s.split("_"))
    if any(k in s for k in ("source_path", "export_path", "filepath", "file_path")):
        return "metadata_path"
    if toks & {"doctor", "consultant", "physician"} or s in ("reviewed_by", "referred_by", "ref_doctor"):
        return "doctor"
    if toks & {"hospital", "facility", "organization", "clinic"}:
        return "hospital"
    if toks & {"result", "value", "amount", "pulse", "spo2", "weight", "beds", "occupied", "loinc"} or s in ("temp_f", "amount_inr", "ref_range", "reference_range"):
        return "clinical_num"
    if toks & {"drug", "medication", "rx", "diagnosis", "complaint", "complaints", "history", "vital", "vitals", "test", "unit", "range", "procedure", "package", "department", "ward"} or s in ("ref_range", "package_code"):
        return "clinical"
    if toks & {"relative", "guardian", "father", "husband", "spouse", "attendant", "pita", "pati", "kin"}:
        return "relative_name"
    if s in ("relation", "rel"):
        return "relation"
    if any(k in s for k in ("patient_name", "patients_name", "first_name", "firstname", "last_name", "lastname", "full_name")) or ("patient" in toks) or ("name" in toks) or toks & {"naam"} or s in ("name", "first", "last", "local"):
        return "patient_name"
    if toks & {"uhid", "mrn", "ipd", "opd"} or s in ("reg_no", "registration_no", "patient_id", "patientid", "patient_ref", "hospital_uhid", "adm_no", "patient_id_no"):
        return "mrn"
    if toks & {"aadhaar", "aadhar", "uidai"}:
        return "aadhaar"
    if "abha_address" in s or "health_id_address" in s:
        return "abha_address"
    if toks & {"abha", "healthid"} or s == "health_id":
        return "abha"
    if toks & {"pan"}:
        return "pan"
    if toks & {"pmjay", "policy", "insurance"} or s == "claim_id":
        return "insurance"
    if toks & {"phone", "mobile", "mob", "contact", "tel", "cell", "callback", "whatsapp"}:
        return "phone"
    if "email" in toks or s == "mail":
        return "email"
    if toks & {"dob", "birthdate", "birth"} or s in ("janm_tithi", "date_of_birth"):
        return "dob"
    if toks & {"age", "umar"} or s == "age_sex":
        return "age"
    if toks & {"gender", "sex", "ling"}:
        return "gender"
    if toks & {"village", "gaon", "gram", "city", "town"}:
        return "village"
    if toks & {"tehsil", "taluka", "block"}:
        return "tehsil"
    if toks & {"district", "jila", "distt"}:
        return "district"
    if toks & {"pin", "pincode", "zip", "postal", "postalcode"} or s == "pin_code":
        return "pin"
    if toks & {"address", "street", "pata", "mohalla", "locality", "house", "landmark"} or s == "address_note":
        return "address"
    if toks & {"date", "registered", "collected", "reported", "admission", "discharge", "performed", "recorded", "authored", "tarikh"} or s in ("registered_on", "collected_on", "reported_on"):
        return "date"
    return "other"


@dataclass
class NameRegistry:
    """Corpus-wide discovered person tokens (Latin, Devanagari, and phonetic)."""
    latin_tokens: set[str] = field(default_factory=set)
    phonetic_tokens: set[str] = field(default_factory=set)
    deva_tokens: set[str] = field(default_factory=set)
    full_names: set[str] = field(default_factory=set)

    def add_name(self, name: str) -> None:
        if not name or not name.strip():
            return
        norm = normalize_text(name).strip()
        for tok in re.findall(r"[A-Za-z]+", norm):
            low = tok.lower()
            if len(low) >= 3 and low not in _NON_NAME_WORDS:
                self.latin_tokens.add(low)
                ph = phonetic_token(low)
                if len(ph) >= 3:
                    self.phonetic_tokens.add(ph)
        for tok in re.findall(r"[\u0900-\u097F]+", norm):
            if len(tok) >= 2 and tok not in _DEVA_STOPWORDS:
                self.deva_tokens.add(tok)
                ph = phonetic_token(tok)
                if len(ph) >= 3:
                    self.phonetic_tokens.add(ph)
        clean_toks = [t for t in clean_name_tokens(norm) if t not in _NON_NAME_WORDS]
        if len(clean_toks) >= 2:
            self.full_names.add(" ".join(clean_toks))

    def is_known_token(self, tok: str) -> bool:
        if any("\u0900" <= c <= "\u097F" for c in tok):
            if tok in _DEVA_STOPWORDS:
                return False
            if tok in self.deva_tokens:
                return True
            ph = phonetic_token(tok)
            return ph in self.phonetic_tokens or ph in _COMMON_GIVEN_PHONETIC or ph in _COMMON_SURNAME_PHONETIC
        low = tok.lower()
        if low in _NON_NAME_WORDS or len(low) < 3:
            return False
        if low in self.latin_tokens or low in _COMMON_GIVEN or low in _COMMON_SURNAMES:
            return True
        ph = phonetic_token(low)
        return ph in self.phonetic_tokens or ph in _COMMON_GIVEN_PHONETIC or ph in _COMMON_SURNAME_PHONETIC


_COMMON_GIVEN_PHONETIC = {phonetic_token(w) for w in _COMMON_GIVEN if phonetic_token(w)}
_COMMON_SURNAME_PHONETIC = {phonetic_token(w) for w in _COMMON_SURNAMES if phonetic_token(w)}


# --------------------------------------------------------------------------- Date parsing & formatting
_MONTH_MAP = {
    "jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3,
    "apr": 4, "april": 4, "may": 5, "jun": 6, "june": 6, "jul": 7, "july": 7,
    "aug": 8, "august": 8, "sep": 9, "sept": 9, "september": 9,
    "oct": 10, "october": 10, "nov": 11, "november": 11, "dec": 12, "december": 12,
}
_MONTH_NAMES = [
    "", "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
]


def infer_date_hint(texts: list[str], header_hint: str | None = None) -> str:
    """Infer whether numeric dates in a file are dmy or mdy without hardcoding hospitals."""
    if header_hint in ("dmy", "mdy", "iso"):
        return header_hint
    dmy_votes = mdy_votes = 0
    for txt in texts:
        for m in re.finditer(r"(?<!\d)(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{2,4})(?!\d)", txt):
            a, b = int(m.group(1)), int(m.group(2))
            if a > 12 and 1 <= b <= 12:
                dmy_votes += 1
            elif b > 12 and 1 <= a <= 12:
                mdy_votes += 1
    if mdy_votes > dmy_votes:
        return "mdy"
    return "dmy"


def parse_date_str(s: str, hint: str = "dmy") -> tuple[dt.date, str] | None:
    """Parse a date or ISO datetime prefix; return (date, style_tag) or None."""
    s = normalize_text(s).strip()
    if not s:
        return None
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})(.*)$", s)
    if m:
        try:
            d = dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            return d, f"iso|{m.group(4)}"
        except ValueError:
            return None
    m = re.match(r"^(\d{1,2})([/\-.])(\d{1,2})\2(\d{2,4})$", s)
    if m:
        a, sep, b, yr = int(m.group(1)), m.group(2), int(m.group(3)), m.group(4)
        full_yr = (2000 + int(yr)) if len(yr) == 2 and int(yr) <= 35 else ((1900 + int(yr)) if len(yr) == 2 else int(yr))
        order = ("mdy" if hint == "mdy" else "dmy")
        if a > 12:
            order = "dmy"
        elif b > 12:
            order = "mdy"
        day, mon = (b, a) if order == "mdy" else (a, b)
        try:
            return dt.date(full_yr, mon, day), f"{order}|{sep}|{len(yr)}"
        except ValueError:
            # Try flipped order if invalid calendar date
            day, mon = mon, day
            try:
                return dt.date(full_yr, mon, day), f"{'dmy' if order == 'mdy' else 'mdy'}|{sep}|{len(yr)}"
            except ValueError:
                return None
    m = re.match(r"^(\d{1,2})\s+([A-Za-z]+)(?:\s+(\d{4}))?$", s)
    if m and m.group(2).lower() in _MONTH_MAP:
        day = int(m.group(1))
        mon = _MONTH_MAP[m.group(2).lower()]
        yr = int(m.group(3)) if m.group(3) else 2026
        has_yr = "1" if m.group(3) else "0"
        try:
            return dt.date(yr, mon, day), f"textmon|{has_yr}"
        except ValueError:
            return None
    return None


def format_date_str(d: dt.date, style: str) -> str:
    if style.startswith("iso|"):
        suffix = style[4:]
        return f"{d.isoformat()}{suffix}"
    if style.startswith(("dmy|", "mdy|")):
        order, sep, yr_len = style.split("|")
        yr = f"{d.year % 100:02d}" if yr_len == "2" else f"{d.year:04d}"
        if order == "mdy":
            return f"{d.month:02d}{sep}{d.day:02d}{sep}{yr}"
        return f"{d.day:02d}{sep}{d.month:02d}{sep}{yr}"
    if style.startswith("textmon|"):
        has_yr = style.split("|")[1] == "1"
        return f"{d.day} {_MONTH_NAMES[d.month]} {d.year}" if has_yr else f"{d.day} {_MONTH_NAMES[d.month]}"
    return d.isoformat()


def format_age_band(age: int, band_years: int = 5) -> str:
    lo = (max(0, age) // band_years) * band_years
    return f"{lo}-{lo + band_years - 1}"


# --------------------------------------------------------------------------- Regex detectors
_RE_ABHA_NUM = re.compile(r"(?<!\d)91[ \t\-]?[\d०-९]{4}[ \t\-]?[\d०-९]{4}[ \t\-]?[\d०-९]{4}(?!\d)")
_RE_AADHAAR = re.compile(r"(?<!\d)[\d०-९]{4}[ \t\-\.]?[\d०-९]{4}[ \t\-\.]?[\d०-९]{4}(?!\d)")
_RE_AADHAAR_MASKED = re.compile(r"\b[Xx\*]{4}[ \t\-]?[Xx\*]{4}[ \t\-]?[\d०-९]{4}\b")
_RE_PAN = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_RE_ABHA_ADDR = re.compile(r"\b[\w.+-]+@(?:abdm|ndhm|sbx)\b", re.I)
_RE_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_RE_PHONE = re.compile(
    r"(?<!\d)(?:\+?91[ \t\-]?|0)?[6-9][\d०-९]{2,4}[ \t\-]?[\d०-९]{3,5}(?:[ \t\-]?[\d०-९]{1,5})?(?!\d)"
)
_RE_PHONE_MASKED = re.compile(r"\b\d{2}[Xx\*]{5,6}\d{2,3}\b")
_RE_INSURANCE = re.compile(r"\b(?:PMJAY-[A-Z]{2}-[\d०-९]{6,14}|POL/\d{2}/\d{6,12})\b", re.I)
_RE_MRN = re.compile(
    r"\b(?:SNJ/\d{2}/\d{4,8}|SNJ-\d{2}-\d{4,8}|JJH-\d{5,10}|UHID-\d{4,10}|"
    r"DHH\d{4}-\d{4,8}|DHH-IPD-\d{4,8}|IPD-\d{4}-\d{4,8}|IP/\d{2}/\d{4,8}|IP-\d{2}-\d{4,8}|"
    r"ADM\d{5,10}|MRN[\-/]?\d{4,10})\b",
    re.I,
)
_RE_LABELED_MRN = re.compile(
    r"(?:UHID|Reg(?:istration)?[ \t]*No\.?|IPD[ \t]*No\.?|MRN|Patient[ \t]*ID|"
    r"पंजीकरण[ \t]*सं\.?|आईपीडी[ \t]*सं\.?)[ \t]*[:.]?[ \t]*([A-Z0-9/\-]{5,24})",
    re.I,
)
_RE_HOUSE = re.compile(
    r"(?:H\.?\s*No\.?|House(?:\s*No\.?)?|Makan(?:\s*No\.?)?|मकान\s*नं\.?)\s*[:.]?\s*[A-Za-z0-9\-\/]+",
    re.I,
)
_RE_LOCALITY_MOHALLA = re.compile(
    r"(?:Mohalla|मोहल्ला)\s+[A-Za-z\u0900-\u097F0-9\s]+?(?=,|\.|;|\n|$|\bnear\b|\bopp\b|\bTehsil\b|\bDistt\b|तहसील|जिला|के\s+पास)",
    re.I,
)
_RE_LOCALITY_WARD = re.compile(r"\bWard\s+\d+\b", re.I)
_RE_LANDMARK = re.compile(
    r"(?:\b(?:near|opp\.?|behind|beside)\s+[A-Za-z0-9\.\s]{2,40}?(?=,|\.|;|\n|$|\bTehsil\b|\bDistt\b|तहसील|जिला)|"
    r"[\u0900-\u097F0-9\s]{2,40}?\s+के\s+(?:पास|पीछे|सामने))",
    re.I,
)
_RE_VILLAGE = re.compile(
    r"(?:Vill\.?|Village|Gram|ग्राम)\s*[:.]?\s*[A-Za-z\u0900-\u097F\s]+?(?=,|\.|;|\n|$|\bTehsil\b|\bDistt\b|तहसील|जिला|\-)",
    re.I,
)
_RE_PRE_TEHSIL_VILLAGE = re.compile(
    r"(?<=,)\s*([A-Za-z\u0900-\u097F][A-Za-z\u0900-\u097F\s]{1,35}?)(?=\s*,\s*(?:Tehsil|तहसील)\b)",
    re.I,
)
_RE_TEHSIL = re.compile(
    r"(?:Tehsil|तहसील)\s*[:.]?\s*[A-Za-z\u0900-\u097F\s]+?(?=,|\.|;|\n|$|\bDistt\b|\bDistrict\b|जिला|\-)",
    re.I,
)
_RE_DISTRICT_TAG = re.compile(
    r"(?:Distt\.?|District|जिला)\s*[:.]?\s*([A-Za-z\u0900-\u097F\s]+?)(?=,|\.|;|\n|$|\s*\-\s*\d|\d)",
    re.I,
)
_RE_PIN = re.compile(r"(?<!\d)([1-8][\d०-९]{2})[\d०-९]{3}(?!\d)")

_RE_DOB_LINE = re.compile(
    r"\b(?:DOB|D\.O\.B\.?|Date\s+of\s+Birth|जन्म\s*(?:तिथि|तारीख))\s*[:.]?\s*(\d{1,4}[/\-.]\d{1,2}[/\-.]\d{2,4})",
    re.I,
)
_RE_DATE_ANY = re.compile(r"(?<!\d)(\d{4}-\d{2}-\d{2}|\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4})(?!\d)")
_RE_TEXT_DATE = re.compile(
    r"\b(\d{1,2})\s+(January|February|March|April|May|June|July|August|September|October|November|December)(?:\s+(\d{4}))?\b",
    re.I,
)

# Age patterns in free text (require word boundary before Age so "stage 3" never matches)
_RE_AGE_LABEL = re.compile(
    r"(\b(?:Age(?:/Sex)?|आयु)\s*[:.]?\s*)(\d{1,3})(\s*(?:Yrs?|Y|वर्ष)?\s*(?:/\s*[MFmf]|/\s*(?:महिला|पुरुष))?)",
    re.I,
)
_RE_AGE_INLINE = re.compile(
    r"(?<!\d)(\d{1,3})(\s*(?:Y\s*/\s*[MF]|Yrs?\s*/\s*[MF]|/\s*[MF]|वर्ष\s*/\s*(?:महिला|पुरुष)))\b",
    re.I,
)
_RE_AGE_YRS = re.compile(r"\b(\d{1,3})\s+(?:yrs|years)\b(?=\s*,|\s*$)", re.I)

# Name context patterns
_RE_LABELED_PAT_NAME = re.compile(
    r"(?:Patient(?:\s*Name)?|Pt\.?(?:\s*Name)?|Name|मरीज़(?:\s*का\s*नाम)?|नाम)\s*[:.]\s*"
    r"([^\n,;|\t]+?)(?=\s{2,}|\s+(?:Age|आयु|Reg|UHID|Mob|Mobile|Sex|Gender|Date|तारीख)\b|\n|,|;|\||$)",
    re.I,
)
_RE_LABELED_REL_NAME = re.compile(
    r"(?:Attendant|Father(?:'s)?\s*Name|Husband(?:'s)?\s*Name|Guardian|Spouse|"
    r"पिता\s*का\s*नाम|पति\s*का\s*नाम|पिता/पति\s*का\s*नाम|अभिभावक)\s*[:.]\s*"
    r"([^\n,;|\t]+?)(?=\s{2,}|\s+(?:Mob|Mobile|Phone|Age|आयु)\b|\n|,|;|\||$)",
    re.I,
)
_RE_REL_PREFIX = re.compile(
    r"\b(?:S/o|D/o|W/o|C/O)\s+([A-Za-z\u0900-\u097F\.]+(?:\s+[A-Za-z\u0900-\u097F\.]+){0,2})"
    r"(?=\s*,|\s*;|\s*\)|\s*\n|\s+Mob|\s+Age|\s*$)",
    re.I,
)
_RE_WA_SENDER = re.compile(r"^(\[\d{1,2}/\d{1,2}/\d{2,4},\s*[^\]]+\]\s*)([^:\n]+?)(?=:)", re.M)
_RE_HONORIFIC_LAT = re.compile(
    r"\b([A-Z][a-z]{1,24}(?:\s+[A-Z][a-z]{1,24})?)\s+"
    r"(?:ji|sahab|saheb|babu|bhai|bhaiya|didi|behenji|ben|devi|amma|chachu|mama|papa)\b"
)
_RE_HONORIFIC_DEVA = re.compile(
    r"([\u0900-\u097F]{2,25}(?:\s+[\u0900-\u097F]{2,25}){0,2})\s+"
    r"(?:जी|साहब|बाबू|भाई|दीदी|बहनजी|देवी|अम्मा)\b"
)
_RE_POSTPOS_LAT = re.compile(
    r"\b([A-Z][a-z]{1,24}(?:\s+[A-Z][a-z]{1,24})?)\s+(?:ka|ki|ke)\s+(?:BP|pulse|temp|sugar|condition|haalat|report)\b"
)
_RE_POSTPOS_DEVA = re.compile(
    r"([\u0900-\u097F]{2,25}(?:\s+[\u0900-\u097F]{2,25}){0,2})\s+(?:को|की|का)\s+(?:\d+\s*दिन|बुखार|पेट|BP|तबीयत)"
)
_RE_CTX_PERSON_PHRASE = re.compile(
    r"(?:called\s+by|witnessed\s+by|referred\s+by|Report\s+of|OPD\s+note\s+for|Referral:|"
    r"\d{2}:\d{2}\s*-\s*)\s*"
    r"([A-Z][a-z]{1,24}(?:\s+[A-Z][a-z]{1,24}){0,2})",
)
_RE_ABBREV_NAME = re.compile(
    r"\b(?:Mohd\.?|Md\.?|Smt\.?|Shri|Sh\.?|Mr\.?|Mrs\.?|Ms\.?|Km\.?|श्री|श्रीमती|सुश्री)\s*"
    r"[A-Za-z\u0900-\u097F]{2,25}(?:\s+[A-Za-z\u0900-\u097F]{2,25})?",
    re.I,
)
_RE_POSSESSIVE_PERSON = re.compile(r"\b([A-Z][a-z]{2,24})'s\s+(?:attendant|family|husband|wife|father|mother|son|daughter)\b")
_RE_FRAG_REL_PAIR = re.compile(r"\b([A-Z][a-z]{2,24}),\s*(?:S/o|D/o|W/o)\b")


def _clean_digits(s: str) -> str:
    return re.sub(r"\D", "", s.translate(INDIC_DIGITS))


def _is_valid_10_phone(raw: str) -> str | None:
    d = _clean_digits(raw)
    if len(d) == 12 and d.startswith("91"):
        d = d[2:]
    elif len(d) == 11 and d.startswith("0"):
        d = d[1:]
    if len(d) == 10 and d[0] in "6789":
        return d
    return None


@dataclass
class TextClues:
    mrns: set[str] = field(default_factory=set)
    aadhaars: set[str] = field(default_factory=set)
    abhas: set[str] = field(default_factory=set)
    pans: set[str] = field(default_factory=set)
    phones: set[str] = field(default_factory=set)
    emails: set[str] = field(default_factory=set)
    patient_names: list[str] = field(default_factory=list)
    relative_names: list[str] = field(default_factory=list)
    dobs: set[dt.date] = field(default_factory=set)
    ages: list[int] = field(default_factory=list)
    genders: set[str] = field(default_factory=set)
    villages: list[str] = field(default_factory=list)
    districts: list[str] = field(default_factory=list)
    pins: set[str] = field(default_factory=set)
    diagnoses: set[str] = field(default_factory=set)
    procedures: set[str] = field(default_factory=set)


def extract_text_clues(text: str, hint: str = "dmy") -> TextClues:
    """Extract identifying & quasi-identifying clues from free text."""
    clues = TextClues()
    norm = normalize_text(text)
    locks = find_locked_spans(norm)

    for m in _RE_MRN.finditer(norm):
        clues.mrns.add(m.group(0).upper())
    for m in _RE_LABELED_MRN.finditer(norm):
        val = m.group(1).strip()
        if len(val) >= 5 and any(c.isdigit() for c in val):
            clues.mrns.add(val.upper())
    abha_spans: list[tuple[int, int]] = []
    for m in _RE_ABHA_NUM.finditer(norm):
        d = _clean_digits(m.group(0))
        if len(d) == 14:
            clues.abhas.add(d)
            abha_spans.append((m.start(), m.end()))
    for m in _RE_AADHAAR.finditer(norm):
        if overlaps_lock(m.start(), m.end(), locks):
            continue
        if any(not (m.end() <= as_ or m.start() >= ae_) for as_, ae_ in abha_spans):
            continue
        d = _clean_digits(m.group(0))
        if len(d) == 12:
            clues.aadhaars.add(d)
    for m in _RE_PAN.finditer(norm):
        clues.pans.add(m.group(0).upper())
    for m in _RE_EMAIL.finditer(norm):
        clues.emails.add(m.group(0).lower())
    for m in _RE_PHONE.finditer(norm):
        if overlaps_lock(m.start(), m.end(), locks):
            continue
        ph = _is_valid_10_phone(m.group(0))
        if ph:
            clues.phones.add(ph)

    for m in _RE_LABELED_PAT_NAME.finditer(norm):
        if not overlaps_lock(m.start(), m.end(), locks):
            cand = m.group(1).strip()
            toks = [t.lower() for t in cand.split()]
            if toks and not all(t in _NON_NAME_WORDS for t in toks) and not re.fullmatch(r"[\d\s/\-MFmf]+", cand):
                clues.patient_names.append(cand)
    for m in _RE_LABELED_REL_NAME.finditer(norm):
        if not overlaps_lock(m.start(), m.end(), locks):
            clues.relative_names.append(m.group(1).strip())
    for m in _RE_REL_PREFIX.finditer(norm):
        if not overlaps_lock(m.start(), m.end(), locks):
            clues.relative_names.append(m.group(1).strip())
    for m in _RE_FRAG_REL_PAIR.finditer(norm):
        clues.patient_names.append(m.group(1).strip())
    for m in _RE_HONORIFIC_LAT.finditer(norm):
        if not overlaps_lock(m.start(), m.end(), locks):
            clues.patient_names.append(m.group(1).strip())
    for m in _RE_HONORIFIC_DEVA.finditer(norm):
        if not overlaps_lock(m.start(), m.end(), locks):
            clues.patient_names.append(m.group(1).strip())
    for m in _RE_POSTPOS_LAT.finditer(norm):
        if not overlaps_lock(m.start(), m.end(), locks):
            clues.patient_names.append(m.group(1).strip())
    for m in _RE_POSTPOS_DEVA.finditer(norm):
        if not overlaps_lock(m.start(), m.end(), locks):
            clues.patient_names.append(m.group(1).strip())
    for m in _RE_ABBREV_NAME.finditer(norm):
        if not overlaps_lock(m.start(), m.end(), locks):
            clues.patient_names.append(m.group(0).strip())

    for m in _RE_DOB_LINE.finditer(norm):
        parsed = parse_date_str(m.group(1), hint=hint)
        if parsed:
            clues.dobs.add(parsed[0])

    for rx in (_RE_AGE_LABEL, _RE_AGE_INLINE):
        for m in rx.finditer(norm):
            age_val = int(m.group(2) if rx is _RE_AGE_LABEL else m.group(1))
            if 0 <= age_val <= 120:
                clues.ages.append(age_val)
            tail = (m.group(3) if rx is _RE_AGE_LABEL else m.group(2)).lower()
            if "/m" in tail or "पुरुष" in tail:
                clues.genders.add("M")
            elif "/f" in tail or "महिला" in tail:
                clues.genders.add("F")

    for m in _RE_VILLAGE.finditer(norm):
        v = re.sub(r"^(?:Vill\.?|Village|Gram|ग्राम)\s*[:.]?\s*", "", m.group(0), flags=re.I).strip()
        if v:
            clues.villages.append(v)
    for m in _RE_DISTRICT_TAG.finditer(norm):
        d = m.group(1).strip(" .,-")
        if d:
            clues.districts.append(d)
    for m in _RE_PIN.finditer(norm):
        if not overlaps_lock(m.start(), m.end(), locks):
            clues.pins.add(_clean_digits(m.group(0)))

    for m in re.finditer(r"\b([A-TV-Z]\d{2}(?:\.\d{1,2})?)\b", norm):
        clues.diagnoses.add(m.group(1))
    return clues


def _shift_date_token(raw_date: str, offset: int | None, hint: str) -> str:
    parsed = parse_date_str(raw_date, hint=hint)
    if not parsed:
        return "[DATE]"
    if offset is None:
        return "[DATE]"
    d, style = parsed
    shifted = d + dt.timedelta(days=offset)
    return format_date_str(shifted, style)


def _format_gender_age(age: int, band_years: int) -> str:
    return format_age_band(age, band_years)


def redact_text(
    text: str,
    *,
    name_registry: NameRegistry,
    pid: str | None = None,
    date_offset: int | None = None,
    date_hint: str = "dmy",
    age_band_years: int = 5,
    coarsen_geo: bool = False,
    suppress_dob: bool = False,
    counts: dict[str, int] | None = None,
    embed_pid: bool = False,
    shift_dates: bool = True,
) -> str:
    """Scrub all PII in text while preserving locked clinical spans and shifting dates."""
    if not text:
        return text

    norm = normalize_text(text)
    locks = find_locked_spans(norm)
    # List of (start, end, priority, pii_type, replacement)
    spans: list[tuple[int, int, int, str, str]] = []

    def add(s: int, e: int, prio: int, kind: str, repl: str, allow_in_lock: bool = False) -> None:
        if s >= e:
            return
        if not allow_in_lock and overlaps_lock(s, e, locks):
            return
        spans.append((s, e, prio, kind, repl))

    # 1. Explicit structured PII identifiers (highest priority)
    for m in _RE_ABHA_NUM.finditer(norm):
        if len(_clean_digits(m.group(0))) == 14:
            add(m.start(), m.end(), 100, "ABHA_NUMBER", "[ABHA_NUMBER]")

    for m in _RE_ABHA_ADDR.finditer(norm):
        add(m.start(), m.end(), 100, "ABHA_ADDRESS", "[ABHA_ADDRESS]")

    for m in _RE_EMAIL.finditer(norm):
        add(m.start(), m.end(), 99, "EMAIL", "[EMAIL]")

    for m in _RE_PAN.finditer(norm):
        add(m.start(), m.end(), 98, "PAN", "[PAN]")

    for m in _RE_INSURANCE.finditer(norm):
        add(m.start(), m.end(), 98, "INSURANCE_ID", "[INSURANCE_ID]")

    for m in _RE_AADHAAR_MASKED.finditer(norm):
        add(m.start(), m.end(), 97, "AADHAAR_MASKED", "[AADHAAR_MASKED]")

    for m in _RE_AADHAAR.finditer(norm):
        if len(_clean_digits(m.group(0))) == 12:
            add(m.start(), m.end(), 96, "AADHAAR", "[AADHAAR]")

    for m in _RE_PHONE_MASKED.finditer(norm):
        add(m.start(), m.end(), 95, "PHONE", "[PHONE]")

    for m in _RE_PHONE.finditer(norm):
        if _is_valid_10_phone(m.group(0)):
            add(m.start(), m.end(), 94, "PHONE", "[PHONE]")

    for m in _RE_MRN.finditer(norm):
        add(m.start(), m.end(), 93, "MRN", "[MRN]")

    for m in _RE_LABELED_MRN.finditer(norm):
        val = m.group(1).strip()
        if len(val) >= 5 and any(c.isdigit() for c in val):
            add(m.start(1), m.end(1), 92, "MRN", "[MRN]")

    # 2. Addresses & quasi-identifiers
    for m in _RE_HOUSE.finditer(norm):
        add(m.start(), m.end(), 85, "HOUSE", "[HOUSE]")

    for m in _RE_LOCALITY_MOHALLA.finditer(norm):
        add(m.start(), m.end(), 84, "LOCALITY", "[LOCALITY]")

    for m in _RE_LOCALITY_WARD.finditer(norm):
        # Locked hospital wards are automatically skipped by overlaps_lock
        add(m.start(), m.end(), 83, "LOCALITY", "[LOCALITY]")

    for m in _RE_LANDMARK.finditer(norm):
        add(m.start(), m.end(), 82, "LANDMARK", "[LANDMARK]")

    for m in _RE_VILLAGE.finditer(norm):
        add(m.start(), m.end(), 81, "VILLAGE", "[VILLAGE]")

    for m in _RE_PRE_TEHSIL_VILLAGE.finditer(norm):
        cand = m.group(1).strip()
        if cand and not re.match(r"^(?:H\.?\s*No|House|Makan|Ward|Mohalla|near|opp|मकान|मोहल्ला)\b", cand, re.I):
            add(m.start(1), m.end(1), 81, "VILLAGE", "[VILLAGE]")

    for m in _RE_TEHSIL.finditer(norm):
        add(m.start(), m.end(), 80, "TEHSIL", "[TEHSIL]")

    if coarsen_geo:
        for m in _RE_DISTRICT_TAG.finditer(norm):
            add(m.start(1), m.end(1), 79, "DISTRICT", "[DISTRICT]")

    for m in _RE_PIN.finditer(norm):
        raw_pin = _clean_digits(m.group(0))
        # Skip hyphenated numeric lab ranges like 150000-410000
        if (m.end() < len(norm) and norm[m.end()] == "-" and m.end() + 1 < len(norm) and norm[m.end() + 1].isdigit()):
            continue
        if (m.start() > 1 and norm[m.start() - 1] == "-" and norm[m.start() - 2].isdigit()):
            continue
        ctx_before = norm[max(0, m.start() - 18):m.start()].lower()
        has_pin_ctx = bool(re.search(r"(?:pin|pincode|zip|-\s*$|,\s*$)", ctx_before))
        if raw_pin.endswith("000") and not has_pin_ctx:
            continue
        prefix = m.group(1).translate(INDIC_DIGITS)
        repl = "[PIN]" if coarsen_geo else f"{prefix}***"
        add(m.start(), m.end(), 78, "PIN", repl)

    # 3. DOB and clinical dates
    dob_ranges: list[tuple[int, int]] = []
    for m in _RE_DOB_LINE.finditer(norm):
        dob_ranges.append((m.start(1), m.end(1)))
        repl = "[DOB]" if suppress_dob else _shift_date_token(m.group(1), date_offset, date_hint)
        add(m.start(1), m.end(1), 90, "DOB", repl)

    if shift_dates and date_offset is not None:
        for m in _RE_DATE_ANY.finditer(norm):
            if any(ds <= m.start() and m.end() <= de for ds, de in dob_ranges):
                continue
            if overlaps_lock(m.start(), m.end(), locks):
                continue
            parsed = parse_date_str(m.group(1), hint=date_hint)
            if parsed:
                d, style = parsed
                shifted = d + dt.timedelta(days=date_offset)
                add(m.start(1), m.end(1), 75, "DATE", format_date_str(shifted, style))
        for m in _RE_TEXT_DATE.finditer(norm):
            if overlaps_lock(m.start(), m.end(), locks):
                continue
            parsed = parse_date_str(m.group(0), hint=date_hint)
            if parsed:
                d, style = parsed
                shifted = d + dt.timedelta(days=date_offset)
                add(m.start(), m.end(), 74, "DATE", format_date_str(shifted, style))

    # 4. Ages -> truthful bands
    for m in _RE_AGE_LABEL.finditer(norm):
        age_val = int(m.group(2))
        if 0 <= age_val <= 120:
            add(m.start(2), m.end(2), 70, "AGE", _format_gender_age(age_val, age_band_years))
    for m in _RE_AGE_INLINE.finditer(norm):
        age_val = int(m.group(1))
        if 0 <= age_val <= 120:
            add(m.start(1), m.end(1), 70, "AGE", _format_gender_age(age_val, age_band_years))
    for m in _RE_AGE_YRS.finditer(norm):
        age_val = int(m.group(1))
        if 0 <= age_val <= 120:
            add(m.start(1), m.end(1), 69, "AGE", _format_gender_age(age_val, age_band_years))

    # 5. Context-anchored names & relatives
    for m in _RE_LABELED_PAT_NAME.finditer(norm):
        cand = m.group(1).strip()
        toks = [t.lower() for t in cand.split()]
        if toks and not all(t in _NON_NAME_WORDS for t in toks) and not re.fullmatch(r"[\d\s/\-MFmf]+", cand):
            add(m.start(1), m.end(1), 89, "PATIENT_NAME", "[PATIENT_NAME]")

    for m in _RE_LABELED_REL_NAME.finditer(norm):
        add(m.start(1), m.end(1), 89, "RELATIVE_NAME", "[RELATIVE_NAME]")

    for m in _RE_REL_PREFIX.finditer(norm):
        add(m.start(1), m.end(1), 88, "RELATIVE_NAME", "[RELATIVE_NAME]")

    for m in _RE_WA_SENDER.finditer(norm):
        add(m.start(2), m.end(2), 88, "RELATIVE_NAME", "[RELATIVE_NAME]")

    for m in _RE_CTX_PERSON_PHRASE.finditer(norm):
        cand = m.group(1).strip()
        toks = [t.lower() for t in cand.split()]
        if toks and not all(t in _NON_NAME_WORDS for t in toks):
            add(m.start(1), m.end(1), 87, "PATIENT_NAME", "[PATIENT_NAME]")

    for m in _RE_HONORIFIC_LAT.finditer(norm):
        cand = m.group(1).strip()
        if all(t.lower() not in _NON_NAME_WORDS for t in cand.split()):
            add(m.start(), m.end(), 86, "PATIENT_NAME", "[PATIENT_NAME]")

    for m in _RE_HONORIFIC_DEVA.finditer(norm):
        cand = m.group(1).strip()
        if any(t not in _DEVA_STOPWORDS for t in cand.split()):
            add(m.start(), m.end(), 86, "PATIENT_NAME", "[PATIENT_NAME]")

    for m in _RE_POSTPOS_LAT.finditer(norm):
        cand = m.group(1).strip()
        if all(t.lower() not in _NON_NAME_WORDS for t in cand.split()):
            add(m.start(1), m.end(1), 86, "PATIENT_NAME", "[PATIENT_NAME]")

    for m in _RE_POSTPOS_DEVA.finditer(norm):
        cand = m.group(1).strip()
        if any(t not in _DEVA_STOPWORDS for t in cand.split()):
            add(m.start(1), m.end(1), 86, "PATIENT_NAME", "[PATIENT_NAME]")

    for m in _RE_ABBREV_NAME.finditer(norm):
        add(m.start(), m.end(), 85, "PATIENT_NAME", "[PATIENT_NAME]")

    for m in _RE_POSSESSIVE_PERSON.finditer(norm):
        if m.group(1).lower() not in _NON_NAME_WORDS:
            add(m.start(1), m.end(1), 84, "PATIENT_NAME", "[PATIENT_NAME]")

    for m in _RE_FRAG_REL_PAIR.finditer(norm):
        if m.group(1).lower() not in _NON_NAME_WORDS:
            add(m.start(1), m.end(1), 84, "PATIENT_NAME", "[PATIENT_NAME]")

    # 6. Registry + pan-Indian gazetteer scan for unanchored Latin/Devanagari names
    for m in re.finditer(r"\b[A-Za-z]{3,25}(?:\s+[A-Za-z]{2,25}){0,2}\b", norm):
        if overlaps_lock(m.start(), m.end(), locks):
            continue
        words = m.group(0).split()
        # Match multi-word sequences where all tokens are known names, or single capitalized known token
        known_flags = [name_registry.is_known_token(w) for w in words]
        if len(words) >= 2 and all(known_flags):
            add(m.start(), m.end(), 65, "PATIENT_NAME", "[PATIENT_NAME]")
        elif len(words) == 1 and words[0][0].isupper() and known_flags[0]:
            # Only redact single capitalized name token when not a common sentence starter or non-name
            add(m.start(), m.end(), 60, "PATIENT_NAME", "[PATIENT_NAME]")

    for m in re.finditer(r"[\u0900-\u097F]{2,25}(?:\s+[\u0900-\u097F]{2,25}){0,2}", norm):
        if overlaps_lock(m.start(), m.end(), locks):
            continue
        words = m.group(0).split()
        known_flags = [name_registry.is_known_token(w) for w in words]
        if any(known_flags) and all((f or w in name_registry.deva_tokens) for f, w in zip(known_flags, words)):
            # Trim trailing stopwords if any matched
            if all(w not in _DEVA_STOPWORDS for w in words):
                add(m.start(), m.end(), 64, "PATIENT_NAME", "[PATIENT_NAME]")

    if not spans:
        return norm

    # Resolve overlaps: higher priority, then longer span, then earlier start
    spans.sort(key=lambda x: (-x[2], -(x[1] - x[0]), x[0]))
    chosen: list[tuple[int, int, str, str]] = []
    occupied: list[tuple[int, int]] = []
    for s, e, _prio, kind, repl in spans:
        if any(not (e <= os_ or s >= oe_) for os_, oe_ in occupied):
            continue
        occupied.append((s, e))
        chosen.append((s, e, kind, repl))

    chosen.sort(key=lambda x: x[0])

    # Embed pid inside primary PATIENT_NAME or MRN slot when requested
    pid_embedded = False
    if embed_pid and pid:
        for idx, (s, e, kind, _repl) in enumerate(chosen):
            if kind in ("PATIENT_NAME", "MRN"):
                chosen[idx] = (s, e, kind, pid)
                pid_embedded = True
                break

    out_parts: list[str] = []
    cursor = 0
    for s, e, kind, repl in chosen:
        out_parts.append(norm[cursor:s])
        out_parts.append(repl)
        cursor = e
        if counts is not None and kind not in ("DATE", "AGE", "DISTRICT"):
            counts[kind] = counts.get(kind, 0) + 1
    out_parts.append(norm[cursor:])
    result = "".join(out_parts)

    if embed_pid and pid and not pid_embedded:
        # Prepend minimal patient tag only if no patient slot was found in text
        result = f"Patient: {pid}\n{result}"
    return result


_B64_RUN_RE = re.compile(r"^[A-Za-z0-9+/=\s]{24,}$")
_B64_INLINE_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def sanitize_base64_if_text(
    val: str,
    *,
    name_registry: NameRegistry,
    pid: str | None = None,
    date_offset: int | None = None,
    counts: dict[str, int] | None = None,
) -> str:
    """Decode base64 UTF-8 text payloads, sanitize them, and re-encode cleanly."""
    stripped = re.sub(r"\s+", "", val)
    if len(stripped) < 24 or len(stripped) % 4 != 0 or not _B64_RUN_RE.match(val):
        return val
    try:
        raw = base64.b64decode(stripped, validate=True)
        decoded = raw.decode("utf-8", errors="strict")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return val
    # Must look like readable text
    printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
    if not decoded or printable / len(decoded) < 0.85:
        return val
    cleaned = redact_text(
        decoded,
        name_registry=name_registry,
        pid=pid,
        date_offset=date_offset,
        counts=counts,
        embed_pid=False,
    )
    return base64.b64encode(cleaned.encode("utf-8")).decode("ascii")


def scrub_metadata_or_key(
    s: str,
    *,
    name_registry: NameRegistry,
    pid: str | None = None,
    counts: dict[str, int] | None = None,
) -> str:
    """Scrub PII hidden inside file paths, JSON keys, or CSV headers (including underscore-joined names)."""
    tmp = re.sub(r"(?<=[A-Za-z0-9])_(?=[A-Za-z0-9])", " ", s)
    cleaned = redact_text(
        tmp,
        name_registry=name_registry,
        pid=pid,
        date_offset=None,
        counts=counts,
        embed_pid=False,
        shift_dates=False,
    )
    # Catch numeric MRN/UHID cores inside paths/keys (e.g. \064371\ or 0077270)
    def _repl_id(m: re.Match[str]) -> str:
        if counts is not None:
            counts["MRN"] = counts.get("MRN", 0) + 1
        return "[MRN]"

    cleaned = re.sub(r"(?<![\d\.])\b0\d{4,9}\b(?![\d\.])", _repl_id, cleaned)
    return cleaned


def filename_has_pii(rel_path: str, name_registry: NameRegistry) -> bool:
    """Detect whether a filename contains a phone number, MRN/IPD, or person name."""
    name = rel_path.rsplit("/", 1)[-1]
    stem = name.rsplit(".", 1)[0]
    norm_stem = re.sub(r"_+", " ", stem)
    if _RE_MRN.search(norm_stem):
        return True
    for m in re.finditer(r"\d{10,12}", norm_stem):
        if _is_valid_10_phone(m.group(0)):
            return True
    tokens = [t for t in re.split(r"[^A-Za-z\u0900-\u097F]+", stem) if len(t) >= 3]
    for tok in tokens:
        if name_registry.is_known_token(tok):
            return True
    return False
