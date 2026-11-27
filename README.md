# Rakshak: Offline Multilingual Healthcare Privacy Firewall

**Track 3 · Secret Wards**

Rakshak is a deterministic, 100% offline, CPU-only Python CLI privacy firewall that sanitizes heterogeneous Indian hospital exports (English, Devanagari Hindi, and Hinglish) while preserving clinical utility, cross-document patient linkage consistency, and resistance against linkage and targeted re-identification attacks.

## Setup & Execution

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
RAKSHA_SECRET="<per-release-secret>" python main.py --input /path/to/input --output /path/to/output
```

No external models, LLMs, pretrained transformers, or runtime network calls are used. Dependencies in `requirements.txt` are pinned and wheel-safe (`rapidfuzz==3.10.1`, `cryptography==44.0.1`).

## Architecture

```text
Input Tree (read-only)
  │
  ▼
[1. Resilient Ingestion & Quarantine]  (rakshak/ingest.py)
  │  UTF-8 / BOM / UTF-16 / cp1252 decoding, binary/corrupt/mislabeled checks,
  │  CSV/TSV, iterative deep JSON, HL7 FHIR R4, XML, clinical notes, WhatsApp forwards
  │  └─ unsafe/malformed/unsupported ─▶ quarantined in report.json (+ AES-256-GCM sealed copy)
  ▼
[2. Pass 1: Clinical Lock + Clue Extraction]  (clinical_lock.py, detector.py, translit.py)
  │  Locks medicines, doses, frequencies (OD/BD/1-0-1), vitals, labs, ICD-10,
  │  disease eponyms, complaints (C/O symptom), K/C/O, H/O, Dr./Sister/Nurse, hospitals
  │  Extracts cross-script identifiers, phonetic tokens, and quasi-identifiers
  ▼
[3. Cross-Script Entity Resolution]  (rakshak/linkage.py)
  │  Devanagari→Latin transliteration + Hinglish phonetic folding
  │  Multi-signal blocking (Aadhaar, ABHA, Email, MRN, Phone, Phonetic Name + clue)
  │  Strict conflict guards (gender, DOB, age gap > 4y, distinct Aadhaar/ABHA/PAN)
  │  Keyed HMAC-SHA256 pseudonyms (PSN-XXXXXXXX)
  ▼
[4. Adaptive Privacy Layer]  (rakshak/privacy.py, rakshak/crypto.py)
  │  Per-patient HMAC date shifts (preserving exact stay lengths & cross-file intervals)
  │  Cohort k-anonymity cell analysis: widens age bands (10-yr → 20-yr) and coarsens
  │  district/PIN/DOB on small-k cells, extreme ages, and rare diagnoses/procedures
  ▼
[5. Pass 2: Sanitized Export]  (rakshak/pipeline.py)
     sanitized/ (UTF-8, valid CSV/JSON/FHIR R4/XML, opaque filenames, scrubbed keys/headers/base64)
     report.json (SHA-256 file manifest, honest counts, timing, peak RSS)
     records.jsonl (consistent locators & embedded pseudonyms)
```

## How Each Component Works

### 1. Resilient Ingestion & Quarantine (`rakshak/ingest.py`)
Decodes UTF-8, UTF-8 with BOM, UTF-16 LE/BE, and legacy cp1252 into clean UTF-8 output. Files that are zero-byte, binary (PDF, JPEG, PNG, archives), contain mid-stream invalid byte markers or control characters, fail JSON/XML/CSV parsing, contain XML DTD/entity declarations, or are mislabeled (e.g., JSON inside a `.csv` extension) are quarantined instead of ever being copied raw into `sanitized/`. Deeply nested JSON (1,500+ levels) is traversed and serialized iteratively to prevent stack overflow.

### 2. Clinical Preservation Lock (`rakshak/clinical_lock.py`)
Runs before PII detection to lock protected medical spans: clinician titles (`Dr.`, `डॉ.`, `Nurse`, `Sister`, `ASHA worker`), hospital and diagnostic lab names, hospital wards (`Ward 5 (Medicine)` vs. residential `Ward 20` inside addresses), disease eponyms (`Parkinson's disease`, `Addison's disease`), clinical complaints (`C/O fever` vs. `C/O <relative>`), past history (`K/C/O`, `H/O`), drugs, dosages, frequency schedules (`1-0-1`, `BD x 5 days`), vitals, lab results with units, reference ranges, and ICD-10/LOINC codes.

### 3. Multilingual PII Detection & Hidden Channels (`rakshak/detector.py`, `rakshak/translit.py`)
Combines semantic column/key classification (`classify_field_name`), context-guarded pattern matching across ASCII and Devanagari digits (`०-९`), context-anchored name/relative detection (`S/o`, `D/o`, `W/o`, `C/O`, WhatsApp sender headers, Hinglish honorifics `ji`/`sahab`/`didi`/`behenji`/`bhai`/`amma`, Hindi postpositions), and a corpus-wide `NameRegistry` populated from structured fields during Pass 1. Scrubs hidden PII in filenames (renamed via HMAC opaque tokens), CSV headers, JSON keys, export metadata paths, FHIR narrative `div`s, and base64-encoded attachments (decoded, sanitized, and re-encoded).

### 4. Cross-Script Entity Resolution & Pseudonymization (`rakshak/linkage.py`, `rakshak/crypto.py`)
Transliterates Devanagari names to Latin and folds Hinglish phonetic variations (`Mohammad`/`Mohd.`/`मोहम्मद`, `Sukhwinder`/`Sukhvinder`/`सुखविंदर`, `Chauhan`/`Chouhan`/`चौहान`). Links records through multi-signal blocking on strong IDs (`Aadhaar`, `ABHA`, `PAN`, `Email`, `MRN`, `Phone`) and phonetic name + corroborating secondary clues (`DOB`, `relative_name`, or `village + age ±2`). Cluster merges pass strict conflict guards on gender, DOB, age span, and distinct government IDs to prevent transitive over-merging and keep homonyms apart. Pseudonyms (`PSN-XXXXXXXX`) are derived exclusively via HMAC-SHA256 keyed with `RAKSHA_SECRET`.

### 5. Adaptive Privacy Layer (`rakshak/privacy.py`)
Shifts every patient's dates across all files by a single deterministic, non-zero per-patient offset derived from `HMAC-SHA256(RAKSHA_SECRET, "shift|" + patient_key)`, preserving exact hospital lengths of stay and cross-document intervals while breaking calendar-date matching and global shift recovery. Evaluates cohort `(gender, age_band, district)` cell counts and diagnosis/procedure rarity: small-k cells, extreme ages, and rare diagnoses automatically widen age bands (from 10-year to 20-year) and coarsen district, PIN, and DOB quasi-identifiers while preserving all clinical values.

## Security Design

- **Key Isolation**: `RAKSHA_SECRET` is read solely from the process environment into memory and is never printed, logged, or written to any output, report, or temporary file.
- **No PII Side Channels**: Stdout logs only aggregate integer counts (`files`, `sanitized`, `quarantined`, `records`); `report.json` identifies inputs strictly by SHA-256 digest.
- **Read-Only Input & Encrypted Quarantine**: Input files are read without modification; quarantined payloads are optionally sealed at rest with `AES-256-GCM` using an HMAC-derived key (`output/quarantine/*.rkq`).

## Known Limitations

- Unanchored single-token first names in free text that do not appear in structured fields, honorific patterns, or the general Indian name lexicon could miss redaction if disguised with novel spelling.
- Suppressing DOB and coarsening district/PIN on small-k cells trades a small amount of demographic granularity (~1.9% of non-critical location probes) for strong resistance against voter-register linkage and rare-disease targeted attacks.
