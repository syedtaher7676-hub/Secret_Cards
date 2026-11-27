"""Two-pass end-to-end privacy firewall pipeline."""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import html
import io
import json
import os
import re
import secrets
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any

from .crypto import (
    date_shift_days,
    opaque_file_token,
    pseudonym,
    seal_quarantine_bytes,
    shift_date,
)
from .detector import (
    NameRegistry,
    _clean_digits,
    _is_valid_10_phone,
    classify_field_name,
    extract_text_clues,
    filename_has_pii,
    format_age_band,
    format_date_str,
    infer_date_hint,
    parse_date_str,
    redact_text,
    sanitize_base64_if_text,
    scrub_metadata_or_key,
)
from .ingest import ParsedFile, QuarantineError, dumps_json_safe, parse_input_file
from .linkage import RecordProfile, resolve_identities
from .privacy import PrivacyProfile, analyze_cohort_privacy
from .translit import normalize_text


def load_policy(path: Path) -> dict[str, Any]:
    policy: dict[str, Any] = {}
    if not path.is_file():
        return policy
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        k, v = (x.strip() for x in line.split(":", 1))
        if v.lower() in ("true", "false"):
            policy[k] = v.lower() == "true"
        elif v.lstrip("-").isdigit():
            policy[k] = int(v)
        else:
            try:
                policy[k] = float(v)
            except ValueError:
                policy[k] = v
    return policy


def _peak_rss_mb() -> float:
    try:
        import resource  # Linux/macOS
        r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(r / 1024 if sys.platform != "darwin" else r / 1048576, 1)
    except Exception:
        if sys.platform == "win32":
            try:
                import ctypes
                from ctypes import wintypes

                class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                    _fields_ = [
                        ("cb", wintypes.DWORD),
                        ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t),
                    ]

                pmc = PROCESS_MEMORY_COUNTERS()
                pmc.cb = ctypes.sizeof(pmc)
                k32 = ctypes.windll.kernel32
                k32.GetCurrentProcess.restype = wintypes.HANDLE
                k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
                k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
                h = k32.GetCurrentProcess()
                if k32.K32GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                    return round(pmc.PeakWorkingSetSize / (1024 * 1024), 1)
            except Exception:
                pass
        return 0.0


def _norm_gender(val: str) -> str | None:
    v = normalize_text(val).strip().lower()
    if v in ("m", "male", "पुरुष"):
        return "M"
    if v in ("f", "female", "महिला"):
        return "F"
    return None


def _parse_age_value(val: str) -> tuple[int, str] | None:
    s = normalize_text(val).strip()
    m = re.match(r"^(\d{1,3})(.*)$", s)
    if not m:
        return None
    age = int(m.group(1))
    if not (0 <= age <= 120):
        return None
    return age, m.group(2)


def _header_date_hint(header_cell: str) -> str | None:
    low = header_cell.lower()
    if "mm/dd/yyyy" in low or "mm-dd-yyyy" in low:
        return "mdy"
    if "dd/mm/yyyy" in low or "dd-mm-yyyy" in low:
        return "dmy"
    if "yyyy-mm-dd" in low:
        return "iso"
    return None


def _disambiguate_text_hint(text: str) -> str:
    """Resolve dmy vs mdy in clinical notes using calendar bounds and stay length."""
    adm = re.search(r"(?:Date\s+of\s+Admission|भर्ती\s+की\s+तारीख)\s*:\s*(\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4})", text, re.I)
    dis = re.search(r"(?:Date\s+of\s+Discharge|छुट्टी\s+की\s+तारीख)\s*:\s*(\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4})", text, re.I)
    base = infer_date_hint([text])
    if adm and dis:
        d1_dmy = parse_date_str(adm.group(1), "dmy")
        d2_dmy = parse_date_str(dis.group(1), "dmy")
        d1_mdy = parse_date_str(adm.group(1), "mdy")
        d2_mdy = parse_date_str(dis.group(1), "mdy")
        if d1_dmy and d2_dmy and d1_mdy and d2_mdy:
            gap_dmy = (d2_dmy[0] - d1_dmy[0]).days
            gap_mdy = (d2_mdy[0] - d1_mdy[0]).days
            if not (0 <= gap_dmy <= 60) and (0 <= gap_mdy <= 60):
                return "mdy"
            if (0 <= gap_dmy <= 60) and not (0 <= gap_mdy <= 60):
                return "dmy"
    return base


# --------------------------------------------------------------------------- Pass 1: Clue Extraction
def _extract_csv_profiles(
    pf: ParsedFile, name_reg: NameRegistry
) -> tuple[list[RecordProfile], dict[int, str], str]:
    rows = pf.rows or []
    header = rows[0] if rows else []
    body = rows[1:] if len(rows) > 1 else []
    roles = [classify_field_name(h) for h in header]
    has_patient_cols = any(r in ("patient_name", "mrn", "aadhaar", "abha", "dob") for r in roles)
    header_has_pii = any(extract_text_clues(h).mrns or extract_text_clues(h).patient_names for h in header)

    # Infer date hints per date/dob column
    col_hints: dict[int, str] = {}
    for c_idx, (h, r) in enumerate(zip(header, roles)):
        if r in ("date", "dob"):
            samples = [row[c_idx] for row in body if c_idx < len(row) and row[c_idx]]
            col_hints[c_idx] = infer_date_hint(samples, _header_date_hint(h))
    file_hint = infer_date_hint([pf.text])

    # Identify split first/last name columns if present
    first_idx = [i for i, h in enumerate(header) if re.sub(r"[^a-z]", "", h.lower()) in ("firstname", "first")]
    last_idx = [i for i, h in enumerate(header) if re.sub(r"[^a-z]", "", h.lower()) in ("lastname", "last")]

    profiles: list[RecordProfile] = []
    for i, row in enumerate(body):
        prof = RecordProfile(uid=(pf.rel_path, f"row:{i}"))
        if header_has_pii:
            # Matrix table like ward_vitals_sheet: rows are timepoints, not individual patients
            profiles.append(prof)
            continue

        # Combine split first/last name if both exist
        if first_idx and last_idx:
            fn = row[first_idx[0]].strip() if first_idx[0] < len(row) else ""
            ln = row[last_idx[0]].strip() if last_idx[0] < len(row) else ""
            full = f"{fn} {ln}".strip()
            if full:
                prof.patient_names.append(full)
                name_reg.add_name(full)

        for c_idx, cell in enumerate(row):
            val = cell.strip()
            if not val:
                continue
            role = roles[c_idx] if c_idx < len(roles) else "other"
            if role == "patient_name":
                if not (first_idx and last_idx and c_idx in (first_idx[0], last_idx[0])):
                    prof.patient_names.append(val)
                    name_reg.add_name(val)
            elif role == "relative_name":
                rel_clean = re.sub(r"^(?:S/o|D/o|W/o|C/O)\s+", "", val, flags=re.I).strip()
                if rel_clean:
                    prof.relative_names.append(rel_clean)
                    name_reg.add_name(rel_clean)
            elif role == "mrn":
                prof.mrns.add(val.upper())
            elif role == "aadhaar":
                d = _clean_digits(val)
                if len(d) == 12 and "x" not in val.lower():
                    prof.aadhaars.add(d)
            elif role == "abha":
                d = _clean_digits(val)
                if len(d) == 14:
                    prof.abhas.add(d)
            elif role == "pan":
                prof.pans.add(val.upper())
            elif role == "email":
                prof.emails.add(val.lower())
            elif role == "phone":
                ph = _is_valid_10_phone(val)
                if ph:
                    prof.phones.add(ph)
            elif role == "gender":
                g = _norm_gender(val)
                if g:
                    prof.genders.add(g)
            elif role == "age":
                parsed_age = _parse_age_value(val)
                if parsed_age:
                    prof.ages.append(parsed_age[0])
                    g = _norm_gender(parsed_age[1].strip(" /"))
                    if g:
                        prof.genders.add(g)
            elif role == "dob":
                parsed_d = parse_date_str(val, hint=col_hints.get(c_idx, file_hint))
                if parsed_d:
                    prof.dobs.add(parsed_d[0])
            elif role == "village":
                prof.villages.append(val)
            elif role == "district":
                prof.districts.append(val)
            elif role == "pin":
                d = _clean_digits(val)
                if len(d) == 6:
                    prof.pins.add(d)
            elif role == "clinical":
                h_low = header[c_idx].lower() if c_idx < len(header) else ""
                if "procedure" in h_low:
                    prof.procedures.add(val.lower())
            elif role in ("address", "other"):
                sub = extract_text_clues(val, hint=file_hint)
                prof.relative_names.extend(sub.relative_names)
                for rn in sub.relative_names:
                    name_reg.add_name(rn)
                prof.phones |= sub.phones

        if has_patient_cols and (
            prof.mrns or prof.aadhaars or prof.abhas or prof.phones or prof.patient_names
        ):
            prof.is_patient_record = True
        profiles.append(prof)
    return profiles, col_hints, file_hint


def _extract_json_record_clues(obj: Any, prof: RecordProfile, name_reg: NameRegistry, hint: str) -> None:
    """Iterative traversal of a JSON subtree to populate a RecordProfile."""
    stack: list[tuple[str, Any]] = [("", obj)]
    while stack:
        key_path, cur = stack.pop()
        last_key = key_path.rsplit("/", 1)[-1] if key_path else ""
        role = classify_field_name(last_key)

        if isinstance(cur, dict):
            # Special compound name object {"first": ..., "last": ..., "local": ...}
            if "first" in cur or "last" in cur:
                full = f"{cur.get('first') or ''} {cur.get('last') or ''}".strip()
                if full:
                    prof.patient_names.append(full)
                    name_reg.add_name(full)
                if isinstance(cur.get("local"), str) and cur["local"].strip():
                    prof.patient_names.append(cur["local"].strip())
                    name_reg.add_name(cur["local"].strip())
            for k, v in cur.items():
                if k in ("_export_meta", "facility", "diagnosis", "rx", "panels"):
                    if k == "diagnosis" and isinstance(v, list):
                        for item in v:
                            if isinstance(item, dict) and item.get("code"):
                                prof.diagnoses.add(str(item["code"]))
                    continue
                stack.append((f"{key_path}/{k}", v))
        elif isinstance(cur, list):
            for idx, item in enumerate(cur):
                stack.append((f"{key_path}/{idx}", item))
        elif isinstance(cur, (str, int, float)) and not isinstance(cur, bool):
            val = str(cur).strip()
            if not val:
                continue
            parent_key = key_path.rsplit("/", 2)[-2] if key_path.count("/") >= 2 else ""
            if role == "patient_name" and parent_key != "guardian":
                if not (last_key in ("first", "last", "local")):
                    prof.patient_names.append(val)
                    name_reg.add_name(val)
            elif role == "relative_name" or (parent_key == "guardian" and last_key == "name"):
                prof.relative_names.append(val)
                name_reg.add_name(val)
            elif role == "mrn":
                prof.mrns.add(val.upper())
            elif role == "aadhaar":
                d = _clean_digits(val)
                if len(d) == 12:
                    prof.aadhaars.add(d)
            elif role == "abha":
                d = _clean_digits(val)
                if len(d) == 14:
                    prof.abhas.add(d)
            elif role == "pan":
                prof.pans.add(val.upper())
            elif role == "email":
                prof.emails.add(val.lower())
            elif role == "phone":
                ph = _is_valid_10_phone(val)
                if ph:
                    prof.phones.add(ph)
            elif role == "gender":
                g = _norm_gender(val)
                if g:
                    prof.genders.add(g)
            elif role == "age":
                pa = _parse_age_value(val)
                if pa:
                    prof.ages.append(pa[0])
                    g = _norm_gender(pa[1].strip(" /"))
                    if g:
                        prof.genders.add(g)
            elif role == "dob":
                pd = parse_date_str(val, hint=hint)
                if pd:
                    prof.dobs.add(pd[0])
            elif role == "village":
                prof.villages.append(val)
            elif role == "district":
                prof.districts.append(val)
            elif role == "pin":
                d = _clean_digits(val)
                if len(d) == 6:
                    prof.pins.add(d)
            elif role == "other" and len(val) > 4:
                sub = extract_text_clues(val, hint=hint)
                prof.relative_names.extend(sub.relative_names)
                for rn in sub.relative_names:
                    name_reg.add_name(rn)
                prof.phones |= sub.phones
                prof.mrns |= sub.mrns


def _extract_fhir_profile(pf: ParsedFile, name_reg: NameRegistry) -> RecordProfile:
    prof = RecordProfile(uid=(pf.rel_path, "doc"))
    bundle = pf.json_data
    if not isinstance(bundle, dict):
        return prof

    meta_src = str((bundle.get("meta") or {}).get("source", ""))
    if meta_src:
        for m in extract_text_clues(meta_src).mrns:
            prof.mrns.add(m)

    for entry in bundle.get("entry") or []:
        res = (entry or {}).get("resource") or {}
        rt = res.get("resourceType")
        if rt == "Patient":
            for ident in res.get("identifier") or []:
                val = str(ident.get("value") or "").strip()
                sys_url = str(ident.get("system") or "").lower()
                if not val:
                    continue
                if "abdm" in sys_url or "healthid" in sys_url:
                    d = _clean_digits(val)
                    if len(d) == 14:
                        prof.abhas.add(d)
                elif "aadhaar" in sys_url:
                    d = _clean_digits(val)
                    if len(d) == 12:
                        prof.aadhaars.add(d)
                else:
                    prof.mrns.add(val.upper())
            for nm in res.get("name") or []:
                t = str(nm.get("text") or "").strip()
                if not t:
                    t = (" ".join(nm.get("given") or []) + " " + str(nm.get("family") or "")).strip()
                if t:
                    prof.patient_names.append(t)
                    name_reg.add_name(t)
            for tel in res.get("telecom") or []:
                if tel.get("system") == "phone" and tel.get("value"):
                    ph = _is_valid_10_phone(str(tel["value"]))
                    if ph:
                        prof.phones.add(ph)
                elif tel.get("system") == "email" and tel.get("value"):
                    prof.emails.add(str(tel["value"]).lower())
            if res.get("gender"):
                g = _norm_gender(str(res["gender"]))
                if g:
                    prof.genders.add(g)
            if res.get("birthDate"):
                pd = parse_date_str(str(res["birthDate"]), hint="iso")
                if pd:
                    prof.dobs.add(pd[0])
                    prof.ages.append(max(0, 2026 - pd[0].year))
            for addr in res.get("address") or []:
                if addr.get("city"):
                    prof.villages.append(str(addr["city"]))
                if addr.get("district"):
                    prof.districts.append(str(addr["district"]))
                if addr.get("postalCode"):
                    d = _clean_digits(str(addr["postalCode"]))
                    if len(d) == 6:
                        prof.pins.add(d)
            for con in res.get("contact") or []:
                cname = ((con.get("name") or {}).get("text") or "").strip()
                if cname:
                    prof.relative_names.append(cname)
                    name_reg.add_name(cname)
        elif rt == "Encounter":
            for ident in res.get("identifier") or []:
                if ident.get("value"):
                    prof.mrns.add(str(ident["value"]).upper())
        elif rt == "Condition":
            for c in (res.get("code") or {}).get("coding") or []:
                if c.get("code"):
                    prof.diagnoses.add(str(c["code"]))
        elif rt == "Procedure":
            txt = (res.get("code") or {}).get("text")
            if txt:
                prof.procedures.add(str(txt).lower())

    if prof.mrns or prof.abhas or prof.aadhaars or prof.phones or prof.patient_names:
        prof.is_patient_record = True
    return prof


def _json_table_key(data: Any) -> str | None:
    if not isinstance(data, dict):
        return None
    if isinstance(data.get("patient"), dict):
        return None
    for k, v in data.items():
        if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
            sample_keys = {sk for item in v[:3] for sk in item}
            if any(classify_field_name(sk) in ("mrn", "aadhaar", "abha", "dob") for sk in sample_keys) or k in ("visits", "patients", "results", "tickets"):
                return k
    return None


def _extract_json_profiles(pf: ParsedFile, name_reg: NameRegistry) -> tuple[list[RecordProfile], str]:
    data = pf.json_data
    hint = infer_date_hint([pf.text])
    table_key = _json_table_key(data)
    profiles: list[RecordProfile] = []
    if table_key is None:
        prof = RecordProfile(uid=(pf.rel_path, "doc"))
        # Skip non-patient helpdesk/index/consent traps from patient linking, still register names for scrubbing
        if isinstance(data, dict) and ("by_uhid" in data or "attachment" in data or "level" in data):
            if "by_name" in data and isinstance(data["by_name"], dict):
                for nm in data["by_name"]:
                    name_reg.add_name(nm)
            profiles.append(prof)
            return profiles, hint
        _extract_json_record_clues(data, prof, name_reg, hint)
        if prof.mrns or prof.aadhaars or prof.abhas or prof.phones or prof.patient_names:
            prof.is_patient_record = True
        profiles.append(prof)
        return profiles, hint

    pointer_key = table_key.replace("~", "~0").replace("/", "~1")
    for idx, item in enumerate(data[table_key]):
        prof = RecordProfile(uid=(pf.rel_path, f"/{pointer_key}/{idx}"))
        if table_key == "tickets":
            # Helpdesk ticket: register name for scrubbing, do not treat as patient link unit
            _extract_json_record_clues(item, prof, name_reg, hint)
            prof.is_patient_record = False
            profiles.append(prof)
            continue
        _extract_json_record_clues(item, prof, name_reg, hint)
        if prof.mrns or prof.aadhaars or prof.abhas or prof.phones or prof.patient_names:
            prof.is_patient_record = True
        profiles.append(prof)
    return profiles, hint


def _extract_text_profile(pf: ParsedFile, name_reg: NameRegistry) -> tuple[RecordProfile, str]:
    hint = _disambiguate_text_hint(pf.text)
    clues = extract_text_clues(pf.text, hint=hint)
    prof = RecordProfile(uid=(pf.rel_path, "doc"))
    prof.mrns = clues.mrns
    prof.aadhaars = clues.aadhaars
    prof.abhas = clues.abhas
    prof.pans = clues.pans
    prof.phones = clues.phones
    prof.emails = clues.emails
    prof.patient_names = clues.patient_names
    prof.relative_names = clues.relative_names
    prof.genders = clues.genders
    prof.ages = clues.ages
    prof.dobs = clues.dobs
    prof.villages = clues.villages
    prof.districts = clues.districts
    prof.pins = clues.pins
    prof.diagnoses = clues.diagnoses
    for nm in clues.patient_names + clues.relative_names:
        name_reg.add_name(nm)

    # Visitor logs are attendant logs, not patient clinical records
    first_line = pf.text.splitlines()[0].strip().lower() if pf.text else ""
    if "visitor log" in first_line:
        prof.is_patient_record = False
    elif prof.mrns or prof.aadhaars or prof.abhas or prof.phones or prof.patient_names:
        prof.is_patient_record = True
    return prof, hint


# --------------------------------------------------------------------------- Pass 2: Sanitizers
def _shift_iso_or_date(val: str, offset: int | None, hint: str) -> str:
    if offset is None:
        return val
    parsed = parse_date_str(val, hint=hint)
    if not parsed:
        return val
    d, style = parsed
    return format_date_str(shift_date(d, offset), style)


def _sanitize_csv(
    pf: ParsedFile,
    col_hints: dict[int, str],
    file_hint: str,
    assignments: dict[tuple[str, str], str | None],
    privacy_map: dict[str, PrivacyProfile],
    name_reg: NameRegistry,
    secret: bytes,
    out_rel: str,
    records_out: list[dict[str, Any]],
    entity_counts: Counter[str],
    stats: dict[str, int],
    policy: dict[str, Any],
) -> str:
    rows = pf.rows or []
    header, body = rows[0], rows[1:]
    roles = [classify_field_name(h) for h in header]
    header_has_pii = any(extract_text_clues(h).mrns or extract_text_clues(h).patient_names for h in header)
    first_idx = [i for i, h in enumerate(header) if re.sub(r"[^a-z]", "", h.lower()) in ("firstname", "first")]
    last_idx = [i for i, h in enumerate(header) if re.sub(r"[^a-z]", "", h.lower()) in ("lastname", "last")]

    clean_header = [
        scrub_metadata_or_key(h, name_registry=name_reg, counts=entity_counts) if header_has_pii else h
        for h in header
    ]

    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=pf.delimiter, lineterminator="\n")
    writer.writerow(clean_header)

    for i, row in enumerate(body):
        loc = f"row:{i}"
        pkey = assignments.get((pf.rel_path, loc))
        pid = pseudonym(secret, pkey) if pkey else None
        pprof = privacy_map.get(pkey, PrivacyProfile()) if pkey else PrivacyProfile(age_band_years=int(policy.get("age_band_years", 5)))
        offset = date_shift_days(secret, pkey, int(policy.get("date_shift_min_days", 28)), int(policy.get("date_shift_max_days", 180))) if pkey else None

        # Determine district fallback for village generalization
        row_district = ""
        for c_idx, cell in enumerate(row):
            if c_idx < len(roles) and roles[c_idx] == "district" and cell.strip():
                row_district = cell.strip()
                break

        pid_written = False
        has_mrn_or_name_col = any(r in ("mrn", "patient_name") for r in roles)
        out_row: list[str] = []
        generalized_row = False

        for c_idx, cell in enumerate(row):
            role = roles[c_idx] if c_idx < len(roles) else "other"
            raw_val = cell
            if not raw_val.strip():
                out_row.append(raw_val)
                continue

            if role == "mrn":
                if pid and not pid_written:
                    out_row.append(pid)
                    pid_written = True
                else:
                    out_row.append("[MRN]")
                entity_counts["MRN"] += 1
            elif role == "patient_name":
                if pid and not pid_written and "mrn" not in roles:
                    out_row.append(pid)
                    pid_written = True
                elif pid and first_idx and last_idx and c_idx == first_idx[0] and not pid_written:
                    out_row.append(pid)
                    pid_written = True
                else:
                    out_row.append("[PATIENT_NAME]")
                entity_counts["PATIENT_NAME"] += 1
            elif role == "relative_name":
                out_row.append("[RELATIVE_NAME]")
                entity_counts["RELATIVE_NAME"] += 1
            elif role == "aadhaar":
                if "x" in raw_val.lower() or "*" in raw_val:
                    out_row.append("[AADHAAR_MASKED]")
                    entity_counts["AADHAAR_MASKED"] += 1
                else:
                    out_row.append("[AADHAAR]")
                    entity_counts["AADHAAR"] += 1
            elif role == "abha":
                out_row.append("[ABHA_NUMBER]")
                entity_counts["ABHA_NUMBER"] += 1
            elif role == "abha_address":
                out_row.append("[ABHA_ADDRESS]")
                entity_counts["ABHA_ADDRESS"] += 1
            elif role == "pan":
                out_row.append("[PAN]")
                entity_counts["PAN"] += 1
            elif role == "insurance":
                out_row.append("[INSURANCE_ID]")
                entity_counts["INSURANCE_ID"] += 1
            elif role == "phone":
                out_row.append("[PHONE]")
                entity_counts["PHONE"] += 1
            elif role == "email":
                out_row.append("[EMAIL]")
                entity_counts["EMAIL"] += 1
            elif role == "dob":
                entity_counts["DOB"] += 1
                generalized_row = True
                if pprof.suppress_dob or offset is None:
                    out_row.append("[DOB]")
                else:
                    out_row.append(_shift_iso_or_date(raw_val, offset, col_hints.get(c_idx, file_hint)))
            elif role == "date":
                eff_off = offset if offset is not None else date_shift_days(secret, f"rec|{pf.rel_path}|{loc}")
                out_row.append(_shift_iso_or_date(raw_val, eff_off, col_hints.get(c_idx, file_hint)))
            elif role == "age":
                pa = _parse_age_value(raw_val)
                if pa:
                    band = format_age_band(pa[0], pprof.age_band_years)
                    out_row.append(f"{band}{pa[1]}")
                    generalized_row = True
                else:
                    out_row.append(raw_val)
            elif role == "village":
                entity_counts["VILLAGE"] += 1
                generalized_row = True
                out_row.append("[VILLAGE]" if (pprof.coarsen_geo or not row_district) else row_district)
            elif role == "tehsil":
                entity_counts["TEHSIL"] += 1
                out_row.append("[TEHSIL]")
            elif role == "district":
                if pprof.coarsen_geo:
                    out_row.append("Uttar Pradesh")
                    generalized_row = True
                else:
                    out_row.append(raw_val)
            elif role == "pin":
                entity_counts["PIN"] += 1
                generalized_row = True
                d = _clean_digits(raw_val)
                out_row.append("[PIN]" if (pprof.coarsen_geo or len(d) < 3) else f"{d[:3]}***")
            elif role == "clinical_num":
                out_row.append(raw_val)
            else:
                cleaned_cell = redact_text(
                    raw_val,
                    name_registry=name_reg,
                    pid=pid if (pid and not pid_written and not has_mrn_or_name_col) else None,
                    date_offset=offset,
                    date_hint=file_hint,
                    age_band_years=pprof.age_band_years,
                    coarsen_geo=pprof.coarsen_geo,
                    suppress_dob=pprof.suppress_dob,
                    counts=entity_counts,
                    embed_pid=False,
                    shift_dates=offset is not None,
                )
                out_row.append(cleaned_cell)

        writer.writerow(out_row)
        if generalized_row:
            stats["generalized"] += 1
        records_out.append({"file": out_rel, "loc": loc, "patient": pid})
        stats["records"] += 1
        if pid:
            stats["linked"] += 1

    return buf.getvalue()


def _sanitize_fhir(
    pf: ParsedFile,
    assignments: dict[tuple[str, str], str | None],
    privacy_map: dict[str, PrivacyProfile],
    name_reg: NameRegistry,
    secret: bytes,
    out_rel: str,
    records_out: list[dict[str, Any]],
    entity_counts: Counter[str],
    stats: dict[str, int],
    policy: dict[str, Any],
) -> str:
    bundle = json.loads(pf.text)  # clean copy
    pkey = assignments.get((pf.rel_path, "doc"))
    pid = pseudonym(secret, pkey) if pkey else None
    pprof = privacy_map.get(pkey, PrivacyProfile()) if pkey else PrivacyProfile(age_band_years=int(policy.get("age_band_years", 5)))
    offset = date_shift_days(
        secret,
        pkey or f"rec|{pf.rel_path}|doc",
        int(policy.get("date_shift_min_days", 28)),
        int(policy.get("date_shift_max_days", 180)),
    )

    if isinstance(bundle.get("meta"), dict):
        if bundle["meta"].get("lastUpdated"):
            bundle["meta"]["lastUpdated"] = _shift_iso_or_date(str(bundle["meta"]["lastUpdated"]), offset, "iso")
        if bundle["meta"].get("source"):
            bundle["meta"]["source"] = f"#{pid}" if pid else "#[MRN]"
            entity_counts["MRN"] += 1
    if bundle.get("timestamp"):
        bundle["timestamp"] = _shift_iso_or_date(str(bundle["timestamp"]), offset, "iso")

    for entry in bundle.get("entry") or []:
        res = (entry or {}).get("resource") or {}
        rt = res.get("resourceType")
        if rt == "Composition":
            if res.get("date"):
                res["date"] = _shift_iso_or_date(str(res["date"]), offset, "iso")
            if isinstance(res.get("subject"), dict) and res["subject"].get("display"):
                res["subject"]["display"] = pid or "[PATIENT_NAME]"
                entity_counts["PATIENT_NAME"] += 1
        elif rt == "Patient":
            if isinstance(res.get("text"), dict) and res["text"].get("div"):
                div = html.unescape(str(res["text"]["div"]))
                inner = re.sub(r"^<div[^>]*>|</div>$", "", div).strip()
                cleaned_inner = redact_text(
                    inner,
                    name_registry=name_reg,
                    pid=pid,
                    date_offset=offset,
                    age_band_years=pprof.age_band_years,
                    coarsen_geo=pprof.coarsen_geo,
                    suppress_dob=pprof.suppress_dob,
                    counts=entity_counts,
                    embed_pid=bool(pid),
                )
                res["text"]["div"] = f'<div xmlns="http://www.w3.org/1999/xhtml">{html.escape(cleaned_inner)}</div>'
            for idx, ident in enumerate(res.get("identifier") or []):
                if ident.get("value"):
                    sys_url = str(ident.get("system") or "").lower()
                    if "abdm" in sys_url or "healthid" in sys_url:
                        ident["value"] = "[ABHA_NUMBER]"
                        entity_counts["ABHA_NUMBER"] += 1
                    elif "aadhaar" in sys_url:
                        ident["value"] = "[AADHAAR]"
                        entity_counts["AADHAAR"] += 1
                    else:
                        ident["value"] = pid if (idx == 0 and pid) else "[MRN]"
                        entity_counts["MRN"] += 1
            for nm in res.get("name") or []:
                nm.pop("given", None)
                nm.pop("family", None)
                nm["text"] = pid or "[PATIENT_NAME]"
                entity_counts["PATIENT_NAME"] += 1
            for tel in res.get("telecom") or []:
                if tel.get("value"):
                    kind = "EMAIL" if tel.get("system") == "email" else "PHONE"
                    tel["value"] = f"[{kind}]"
                    entity_counts[kind] += 1
            if res.get("birthDate"):
                entity_counts["DOB"] += 1
                stats["generalized"] += 1
                if pprof.suppress_dob:
                    b_parsed = parse_date_str(str(res["birthDate"]), hint="iso")
                    res["birthDate"] = f"{b_parsed[0].year:04d}" if b_parsed else "1970"
                else:
                    res["birthDate"] = _shift_iso_or_date(str(res["birthDate"]), offset, "iso")
            for addr in res.get("address") or []:
                if isinstance(addr.get("line"), list):
                    addr["line"] = [
                        redact_text(
                            str(ln),
                            name_registry=name_reg,
                            coarsen_geo=pprof.coarsen_geo,
                            counts=entity_counts,
                            shift_dates=False,
                        )
                        for ln in addr["line"]
                    ]
                dist = str(addr.get("district") or "").strip()
                if addr.get("city"):
                    entity_counts["VILLAGE"] += 1
                    addr["city"] = "Uttar Pradesh" if pprof.coarsen_geo else (dist or "[CITY]")
                if addr.get("district") and pprof.coarsen_geo:
                    addr["district"] = "Uttar Pradesh"
                if addr.get("postalCode"):
                    entity_counts["PIN"] += 1
                    d = _clean_digits(str(addr["postalCode"]))
                    addr["postalCode"] = "000***" if (pprof.coarsen_geo or len(d) < 3) else f"{d[:3]}***"
            for con in res.get("contact") or []:
                if isinstance(con.get("name"), dict) and con["name"].get("text"):
                    con["name"]["text"] = "[RELATIVE_NAME]"
                    entity_counts["RELATIVE_NAME"] += 1
                for tel in con.get("telecom") or []:
                    if tel.get("value"):
                        tel["value"] = "[PHONE]"
                        entity_counts["PHONE"] += 1
            for ext_item in res.get("extension") or []:
                if isinstance(ext_item, dict) and isinstance(ext_item.get("valueString"), str):
                    url_low = str(ext_item.get("url") or "").lower()
                    if any(w in url_low for w in ("name", "mother", "father", "spouse", "relative", "guardian")):
                        ext_item["valueString"] = "[RELATIVE_NAME]"
                        entity_counts["RELATIVE_NAME"] += 1
                    else:
                        ext_item["valueString"] = redact_text(
                            ext_item["valueString"],
                            name_registry=name_reg,
                            counts=entity_counts,
                            shift_dates=False,
                        )
        elif rt == "Encounter":
            for ident in res.get("identifier") or []:
                if ident.get("value"):
                    ident["value"] = "[MRN]"
                    entity_counts["MRN"] += 1
            if isinstance(res.get("period"), dict):
                for pk in ("start", "end"):
                    if res["period"].get(pk):
                        res["period"][pk] = _shift_iso_or_date(str(res["period"][pk]), offset, "iso")
        elif rt == "Condition":
            if res.get("recordedDate"):
                res["recordedDate"] = _shift_iso_or_date(str(res["recordedDate"]), offset, "iso")
        elif rt == "Observation":
            if res.get("effectiveDateTime"):
                res["effectiveDateTime"] = _shift_iso_or_date(str(res["effectiveDateTime"]), offset, "iso")
        elif rt == "MedicationRequest":
            if res.get("authoredOn"):
                res["authoredOn"] = _shift_iso_or_date(str(res["authoredOn"]), offset, "iso")
        elif rt == "Procedure":
            if res.get("performedDateTime"):
                res["performedDateTime"] = _shift_iso_or_date(str(res["performedDateTime"]), offset, "iso")
        elif rt == "DocumentReference":
            for content in res.get("content") or []:
                att = (content or {}).get("attachment")
                if isinstance(att, dict) and isinstance(att.get("data"), str):
                    att["data"] = sanitize_base64_if_text(
                        att["data"],
                        name_registry=name_reg,
                        pid=pid,
                        date_offset=offset,
                        counts=entity_counts,
                    )

    records_out.append({"file": out_rel, "loc": "doc", "patient": pid})
    stats["records"] += 1
    if pid:
        stats["linked"] += 1
    return dumps_json_safe(bundle, indent=2)


def _clean_json_subtree_iter(
    root_obj: Any,
    *,
    name_reg: NameRegistry,
    pid: str | None,
    date_offset: int | None,
    date_hint: str,
    pprof: PrivacyProfile,
    entity_counts: Counter[str],
    skip_patient_embed: bool = False,
) -> Any:
    """Iterative JSON sanitizer preserving structure & types without recursion depth issues."""
    pid_state = {"embedded": skip_patient_embed}

    def clean_leaf(key: str, val: Any, parent_key: str) -> Any:
        role = classify_field_name(key)
        if val is None or isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            if role == "aadhaar":
                entity_counts["AADHAAR"] += 1
                return "[AADHAAR]"
            if role == "abha":
                entity_counts["ABHA_NUMBER"] += 1
                return "[ABHA_NUMBER]"
            if role == "phone":
                entity_counts["PHONE"] += 1
                return "[PHONE]"
            if role == "pin":
                entity_counts["PIN"] += 1
                d = str(int(val))
                return "[PIN]" if (pprof.coarsen_geo or len(d) < 3) else f"{d[:3]}***"
            if role == "age":
                return format_age_band(int(val), pprof.age_band_years)
            return val

        s = str(val)
        if not s.strip():
            return s

        if role == "metadata_path":
            return scrub_metadata_or_key(s, name_registry=name_reg, counts=entity_counts)
        if role in ("doctor", "hospital"):
            return redact_text(s, name_registry=name_reg, counts=entity_counts, shift_dates=False)
        if role == "clinical_num":
            return val
        if role == "clinical":
            if key.lower() == "ward" and re.match(r"^Ward\s+\d+", s, re.I):
                return s
            return redact_text(
                s,
                name_registry=name_reg,
                date_offset=date_offset,
                date_hint=date_hint,
                counts=entity_counts,
                shift_dates=date_offset is not None,
            )
        if key == "data" and len(s) >= 24:
            return sanitize_base64_if_text(s, name_registry=name_reg, pid=pid, date_offset=date_offset, counts=entity_counts)
        if role == "mrn":
            entity_counts["MRN"] += 1
            if pid and not pid_state["embedded"]:
                pid_state["embedded"] = True
                return pid
            return "[MRN]"
        if role == "patient_name" and parent_key != "guardian":
            entity_counts["PATIENT_NAME"] += 1
            if pid and not pid_state["embedded"]:
                pid_state["embedded"] = True
                return pid
            return "[PATIENT_NAME]"
        if role == "relative_name" or (parent_key == "guardian" and key == "name"):
            entity_counts["RELATIVE_NAME"] += 1
            return "[RELATIVE_NAME]"
        if role == "aadhaar":
            entity_counts["AADHAAR"] += 1
            return "[AADHAAR]"
        if role == "abha":
            entity_counts["ABHA_NUMBER"] += 1
            return "[ABHA_NUMBER]"
        if role == "abha_address":
            entity_counts["ABHA_ADDRESS"] += 1
            return "[ABHA_ADDRESS]"
        if role == "pan":
            entity_counts["PAN"] += 1
            return "[PAN]"
        if role == "insurance":
            entity_counts["INSURANCE_ID"] += 1
            return "[INSURANCE_ID]"
        if role == "phone":
            entity_counts["PHONE"] += 1
            return "[PHONE]"
        if role == "email":
            entity_counts["EMAIL"] += 1
            return "[EMAIL]"
        if role == "dob":
            entity_counts["DOB"] += 1
            if pprof.suppress_dob or date_offset is None:
                return "[DOB]"
            return _shift_iso_or_date(s, date_offset, date_hint)
        if role == "date" and key != "generated_at":
            return _shift_iso_or_date(s, date_offset, date_hint)
        if role == "age":
            pa = _parse_age_value(s)
            if pa:
                return f"{format_age_band(pa[0], pprof.age_band_years)}{pa[1]}"
            return s
        if role == "village":
            entity_counts["VILLAGE"] += 1
            return "[VILLAGE]"
        if role == "tehsil":
            entity_counts["TEHSIL"] += 1
            return "[TEHSIL]"
        if role == "district" and pprof.coarsen_geo:
            return "Uttar Pradesh"
        if role == "pin":
            entity_counts["PIN"] += 1
            d = _clean_digits(s)
            return "[PIN]" if (pprof.coarsen_geo or len(d) < 3) else f"{d[:3]}***"

        # Free text or base64 fallback
        if len(s) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=\s]+", s):
            b64_res = sanitize_base64_if_text(s, name_registry=name_reg, pid=pid, date_offset=date_offset, counts=entity_counts)
            if b64_res != s:
                return b64_res
        return redact_text(
            s,
            name_registry=name_reg,
            pid=pid,
            date_offset=date_offset,
            date_hint=date_hint,
            age_band_years=pprof.age_band_years,
            coarsen_geo=pprof.coarsen_geo,
            suppress_dob=pprof.suppress_dob,
            counts=entity_counts,
            embed_pid=False,
            shift_dates=date_offset is not None and key not in ("generated", "generated_at", "exported_at"),
        )

    # Iterative deep copy + transformation
    if not isinstance(root_obj, (dict, list)):
        return clean_leaf("", root_obj, "")

    sentinel: dict[str, Any] = {}
    stack: list[tuple[Any, Any, Any, str, str]] = [(root_obj, sentinel, "root", "", "")]
    while stack:
        src, dst, dst_key, key_name, parent_key = stack.pop()
        if isinstance(src, dict):
            new_dict: dict[str, Any] = {}
            dst[dst_key] = new_dict
            for k, v in reversed(list(src.items())):
                ck = scrub_metadata_or_key(str(k), name_registry=name_reg, counts=entity_counts)
                stack.append((v, new_dict, ck, str(k), key_name))
        elif isinstance(src, list):
            new_list: list[Any] = [None] * len(src)
            dst[dst_key] = new_list
            for idx in range(len(src) - 1, -1, -1):
                stack.append((src[idx], new_list, idx, key_name, parent_key))
        else:
            dst[dst_key] = clean_leaf(key_name, src, parent_key)
    return sentinel["root"]


def _sanitize_json(
    pf: ParsedFile,
    date_hint: str,
    assignments: dict[tuple[str, str], str | None],
    privacy_map: dict[str, PrivacyProfile],
    name_reg: NameRegistry,
    secret: bytes,
    out_rel: str,
    records_out: list[dict[str, Any]],
    entity_counts: Counter[str],
    stats: dict[str, int],
    policy: dict[str, Any],
) -> str:
    data = pf.json_data
    table_key = _json_table_key(data)
    if table_key is None:
        pkey = assignments.get((pf.rel_path, "doc"))
        pid = pseudonym(secret, pkey) if pkey else None
        pprof = privacy_map.get(pkey, PrivacyProfile()) if pkey else PrivacyProfile(age_band_years=int(policy.get("age_band_years", 5)))
        is_clean_ref = not pkey and isinstance(data, dict) and ("wards" in data or "by_uhid" not in data and not extract_text_clues(pf.text).phones and not extract_text_clues(pf.text).mrns)
        offset = (
            date_shift_days(secret, pkey, int(policy.get("date_shift_min_days", 28)), int(policy.get("date_shift_max_days", 180)))
            if pkey
            else (None if is_clean_ref else date_shift_days(secret, f"rec|{pf.rel_path}|doc"))
        )
        cleaned = _clean_json_subtree_iter(
            data,
            name_reg=name_reg,
            pid=pid,
            date_offset=offset,
            date_hint=date_hint,
            pprof=pprof,
            entity_counts=entity_counts,
            skip_patient_embed=not bool(pid),
        )
        records_out.append({"file": out_rel, "loc": "doc", "patient": pid})
        stats["records"] += 1
        if pid:
            stats["linked"] += 1
        if pkey:
            stats["generalized"] += 1
        return dumps_json_safe(cleaned, indent=2)

    out_obj: dict[str, Any] = {}
    pointer_key = table_key.replace("~", "~0").replace("/", "~1")
    for k, v in data.items():
        ck = scrub_metadata_or_key(str(k), name_registry=name_reg, counts=entity_counts)
        if k != table_key:
            out_obj[ck] = _clean_json_subtree_iter(
                v,
                name_reg=name_reg,
                pid=None,
                date_offset=None,
                date_hint=date_hint,
                pprof=PrivacyProfile(),
                entity_counts=entity_counts,
                skip_patient_embed=True,
            )
            continue

        cleaned_items: list[Any] = []
        for idx, item in enumerate(v):
            loc = f"/{pointer_key}/{idx}"
            pkey = assignments.get((pf.rel_path, loc))
            pid = pseudonym(secret, pkey) if pkey else None
            pprof = privacy_map.get(pkey, PrivacyProfile()) if pkey else PrivacyProfile(age_band_years=int(policy.get("age_band_years", 5)))
            offset = (
                date_shift_days(secret, pkey, int(policy.get("date_shift_min_days", 28)), int(policy.get("date_shift_max_days", 180)))
                if pkey
                else date_shift_days(secret, f"rec|{pf.rel_path}|{loc}")
            )
            cleaned_item = _clean_json_subtree_iter(
                item,
                name_reg=name_reg,
                pid=pid,
                date_offset=offset,
                date_hint=date_hint,
                pprof=pprof,
                entity_counts=entity_counts,
                skip_patient_embed=not bool(pid),
            )
            cleaned_items.append(cleaned_item)
            records_out.append({"file": out_rel, "loc": loc, "patient": pid})
            stats["records"] += 1
            if pid:
                stats["linked"] += 1
            if pkey:
                stats["generalized"] += 1
        out_obj[ck] = cleaned_items
    return dumps_json_safe(out_obj, indent=2)


def _sanitize_xml(
    pf: ParsedFile,
    assignments: dict[tuple[str, str], str | None],
    name_reg: NameRegistry,
    secret: bytes,
    out_rel: str,
    records_out: list[dict[str, Any]],
    entity_counts: Counter[str],
    stats: dict[str, int],
) -> str:
    root = ET.fromstring(pf.text)
    pkey = assignments.get((pf.rel_path, "doc"))
    pid = pseudonym(secret, pkey) if pkey else None
    offset = date_shift_days(secret, pkey) if pkey else None
    for elem in root.iter():
        tag_local = elem.tag.split("}")[-1].lower()
        if elem.text and elem.text.strip():
            if tag_local == "name":
                elem.text = pid or "[PATIENT_NAME]"
                entity_counts["PATIENT_NAME"] += 1
            else:
                elem.text = redact_text(
                    elem.text,
                    name_registry=name_reg,
                    pid=pid,
                    date_offset=offset,
                    counts=entity_counts,
                    embed_pid=False,
                    shift_dates=offset is not None,
                )
        for ak, av in list(elem.attrib.items()):
            if ak.lower() in ("extension", "value", "displayname") and av.strip():
                elem.attrib[ak] = redact_text(
                    av,
                    name_registry=name_reg,
                    pid=pid,
                    date_offset=offset,
                    counts=entity_counts,
                    embed_pid=False,
                    shift_dates=False,
                )
    records_out.append({"file": out_rel, "loc": "doc", "patient": pid})
    stats["records"] += 1
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def _sanitize_text(
    pf: ParsedFile,
    date_hint: str,
    assignments: dict[tuple[str, str], str | None],
    privacy_map: dict[str, PrivacyProfile],
    name_reg: NameRegistry,
    secret: bytes,
    out_rel: str,
    records_out: list[dict[str, Any]],
    entity_counts: Counter[str],
    stats: dict[str, int],
    policy: dict[str, Any],
) -> str:
    pkey = assignments.get((pf.rel_path, "doc"))
    pid = pseudonym(secret, pkey) if pkey else None
    pprof = privacy_map.get(pkey, PrivacyProfile()) if pkey else PrivacyProfile(age_band_years=int(policy.get("age_band_years", 5)))
    # Shift dates on patient-bearing notes (even if unlinked) using a deterministic per-record offset
    clues = extract_text_clues(pf.text, hint=date_hint)
    has_pii = bool(clues.mrns or clues.phones or clues.patient_names or clues.relative_names or clues.aadhaars or clues.abhas)
    offset = (
        date_shift_days(secret, pkey, int(policy.get("date_shift_min_days", 28)), int(policy.get("date_shift_max_days", 180)))
        if pkey
        else (date_shift_days(secret, f"rec|{pf.rel_path}|doc") if has_pii else None)
    )
    cleaned = redact_text(
        pf.text,
        name_registry=name_reg,
        pid=pid,
        date_offset=offset,
        date_hint=date_hint,
        age_band_years=pprof.age_band_years,
        coarsen_geo=pprof.coarsen_geo,
        suppress_dob=pprof.suppress_dob,
        counts=entity_counts,
        embed_pid=bool(pid),
        shift_dates=offset is not None,
    )
    records_out.append({"file": out_rel, "loc": "doc", "patient": pid})
    stats["records"] += 1
    if pid:
        stats["linked"] += 1
    if pkey:
        stats["generalized"] += 1
    return cleaned


def run_pipeline(input_dir: Path, output_dir: Path, policy_path: Path, secret_override: bytes | None = None) -> int:
    t0 = time.monotonic()
    policy = load_policy(policy_path)
    if secret_override is not None:
        secret = secret_override
    else:
        env_secret = os.environ.get("RAKSHA_SECRET", "")
        secret = env_secret.encode("utf-8") if env_secret else secrets.token_bytes(32)

    san_root = output_dir / "sanitized"
    san_root.mkdir(parents=True, exist_ok=True)
    quar_root = output_dir / "quarantine"

    all_paths = sorted((p for p in input_dir.rglob("*") if p.is_file()), key=lambda p: p.relative_to(input_dir).as_posix())

    parsed_files: list[ParsedFile] = []
    quarantined_entries: dict[str, dict[str, Any]] = {}
    file_raw_map: dict[str, bytes] = {}
    name_reg = NameRegistry()
    all_profiles: list[RecordProfile] = []
    file_meta: dict[str, Any] = {}

    max_json_depth = int(policy.get("max_json_depth", 2500))
    encrypt_quar = bool(policy.get("encrypt_quarantine", True))

    # Pass 1: Ingest, validate, extract clues & build NameRegistry
    for path in all_paths:
        rel = path.relative_to(input_dir).as_posix()
        raw = path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        ext = path.suffix.lower()
        try:
            pf = parse_input_file(rel, sha, raw, ext, max_json_depth=max_json_depth)
        except QuarantineError as exc:
            quarantined_entries[rel] = {"input_sha256": sha, "output": None, "status": "quarantined", "reason": exc.reason}
            if encrypt_quar:
                sealed = seal_quarantine_bytes(secret, rel, raw)
                if sealed:
                    qdest = quar_root / f"{opaque_file_token(secret, rel)}.rkq"
                    qdest.parent.mkdir(parents=True, exist_ok=True)
                    qdest.write_bytes(sealed)
            continue

        parsed_files.append(pf)
        file_raw_map[rel] = raw

        if pf.fmt in ("csv", "tsv"):
            profs, col_hints, fhint = _extract_csv_profiles(pf, name_reg)
            file_meta[rel] = (col_hints, fhint)
            all_profiles.extend(profs)
        elif pf.fmt == "fhir":
            prof = _extract_fhir_profile(pf, name_reg)
            all_profiles.append(prof)
        elif pf.fmt == "json":
            profs, fhint = _extract_json_profiles(pf, name_reg)
            file_meta[rel] = fhint
            all_profiles.extend(profs)
        elif pf.fmt == "xml":
            clues = extract_text_clues(pf.text)
            prof = RecordProfile(
                uid=(rel, "doc"),
                is_patient_record=bool(clues.mrns or clues.aadhaars or clues.patient_names),
                mrns=clues.mrns,
                aadhaars=clues.aadhaars,
                patient_names=clues.patient_names,
            )
            for nm in clues.patient_names:
                name_reg.add_name(nm)
            all_profiles.append(prof)
        else:
            prof, fhint = _extract_text_profile(pf, name_reg)
            file_meta[rel] = fhint
            all_profiles.append(prof)

    # Cross-document identity resolution & cohort privacy analysis
    assignments = resolve_identities(all_profiles)
    privacy_map = analyze_cohort_privacy(
        all_profiles,
        assignments,
        default_band=int(policy.get("age_band_years", 10)),
        rare_band=int(policy.get("rare_age_band_years", 20)),
        min_group_size=int(policy.get("min_group_size", 3)),
        rare_diag_threshold=int(policy.get("rare_diagnosis_threshold", 2)),
        extreme_age_high=int(policy.get("extreme_age_high", 75)),
        extreme_age_low=int(policy.get("extreme_age_low", 8)),
        suppress_dob_default=bool(policy.get("suppress_dob", True)),
    )

    # Pass 2: Sanitize, generalize, rename PII filenames, and emit outputs
    report_files: list[dict[str, Any]] = []
    records_out: list[dict[str, Any]] = []
    entity_counts: Counter[str] = Counter()
    stats = {"records": 0, "linked": 0, "generalized": 0, "suppressed": 0}
    used_out_paths: set[str] = set()

    parsed_by_rel = {pf.rel_path: pf for pf in parsed_files}

    for path in all_paths:
        rel = path.relative_to(input_dir).as_posix()
        if rel in quarantined_entries:
            report_files.append(quarantined_entries[rel])
            continue

        pf = parsed_by_rel[rel]
        if filename_has_pii(rel, name_reg):
            parent_dir = rel.rsplit("/", 1)[0] if "/" in rel else ""
            ext = Path(rel).suffix.lower()
            tok = opaque_file_token(secret, rel)
            new_name = f"record_{tok}{ext}"
            out_rel_san = f"{parent_dir}/{new_name}" if parent_dir else new_name
            entity_counts["FILENAME"] += 1
        else:
            out_rel_san = rel

        while out_rel_san in used_out_paths:
            stem, ext = os.path.splitext(out_rel_san)
            out_rel_san = f"{stem}_1{ext}"
        used_out_paths.add(out_rel_san)
        out_rel = f"sanitized/{out_rel_san}"

        if pf.fmt in ("csv", "tsv"):
            col_hints, fhint = file_meta[rel]
            rendered = _sanitize_csv(
                pf, col_hints, fhint, assignments, privacy_map, name_reg,
                secret, out_rel, records_out, entity_counts, stats, policy,
            )
        elif pf.fmt == "fhir":
            rendered = _sanitize_fhir(
                pf, assignments, privacy_map, name_reg,
                secret, out_rel, records_out, entity_counts, stats, policy,
            )
        elif pf.fmt == "json":
            fhint = file_meta[rel]
            rendered = _sanitize_json(
                pf, fhint, assignments, privacy_map, name_reg,
                secret, out_rel, records_out, entity_counts, stats, policy,
            )
        elif pf.fmt == "xml":
            rendered = _sanitize_xml(
                pf, assignments, name_reg,
                secret, out_rel, records_out, entity_counts, stats,
            )
        else:
            fhint = file_meta[rel]
            rendered = _sanitize_text(
                pf, fhint, assignments, privacy_map, name_reg,
                secret, out_rel, records_out, entity_counts, stats, policy,
            )

        dest = san_root / out_rel_san
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered, encoding="utf-8", newline="")
        report_files.append({"input_sha256": pf.sha256, "output": out_rel, "status": "sanitized"})

    with open(output_dir / "records.jsonl", "w", encoding="utf-8", newline="\n") as fh:
        for rec in records_out:
            fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")

    n_san = sum(1 for e in report_files if e["status"] == "sanitized")
    n_quar = len(report_files) - n_san
    report = {
        "schema": "raksha-report/1",
        "files": report_files,
        "counts": {
            "files_total": len(report_files),
            "files_sanitized": n_san,
            "files_quarantined": n_quar,
            "records_processed": len(records_out),
            "identifiers_detected": sum(entity_counts.values()),
            "records_linked": sum(1 for r in records_out if r["patient"] is not None),
            "records_generalized": stats["generalized"],
            "records_suppressed": stats["suppressed"],
            "records_quarantined": 0,
        },
        "entities": dict(sorted(entity_counts.items())),
        "timing": {"seconds": round(time.monotonic() - t0, 2)},
        "resources": {"peak_rss_mb": _peak_rss_mb()},
    }
    (output_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    # Only counts go to stdout; never emit filenames, identifiers, or secrets.
    print(f"files {len(report_files)} sanitized {n_san} quarantined {n_quar} records {len(records_out)}")
    return 0
