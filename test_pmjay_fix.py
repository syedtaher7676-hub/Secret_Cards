import sys, os, subprocess, tempfile
from pathlib import Path

repo = Path(r"c:\Users\syedt\.gemini\antigravity\scratch\rakshak-firewall\config\Secret Wards")
py   = r"c:\Users\syedt\.gemini\antigravity\scratch\rakshak-firewall\.venv\Scripts\python.exe"

sys.path.insert(0, str(repo))
from rakshak.detector import classify_field_name

print("=== Column classification test ===")
test_cols = {
    "Patient":        "patient_name",
    "patient":        "patient_name",
    "Name":           "patient_name",
    "Patient Name":   "patient_name",
    "PATIENT_NAME":   "patient_name",
    "first_name":     "patient_name",
    "last_name":      "patient_name",
    "Full Name":      "patient_name",
    "UHID":           "mrn",
    "District":       "district",
    "Procedure":      "clinical",
}
all_ok = True
for col, expected in test_cols.items():
    got = classify_field_name(col)
    ok  = got == expected
    if not ok:
        all_ok = False
    print(f"  {'OK' if ok else 'FAIL'} classify_field_name({col!r}) = {got!r}  (expected {expected!r})")

print()

print("=== Pipeline sanitization test ===")
os.environ["RAKSHA_SECRET"] = "test-secret-fix-v2"
with tempfile.TemporaryDirectory() as td:
    inp = Path(td) / "in"
    out = Path(td) / "out"
    inp.mkdir()
    (inp / "pmjay_claims_sep2026.csv").write_text(
        "Claim ID,UHID,Patient,PAN,PMJAY ID,District,Admit Date,Discharge Date,Procedure,Package Code,Amount INR,Claim Status\n"
        "CLM001,SNJ/26/001,Raghavendra Tiwari,ABCDE1234F,PMJAY-UP-123456,Lucknow,24/10/2026,02/11/2026,Parkinsons medical management,MG041,24500,Settled\n"
        "CLM002,SNJ/26/002,Subhadra Mishra,FGHIJ5678K,PMJAY-UP-234567,Lucknow,02/06/2026,11/06/2026,Pacemaker Implantation,CV208,92000,Approved\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [py, str(repo / "main.py"), "--input", str(inp), "--output", str(out)],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        print("PIPELINE FAILED:\n", result.stderr[-2000:])
        sys.exit(1)

    san = (out / "sanitized" / "pmjay_claims_sep2026.csv").read_text(encoding="utf-8")
    print("Sanitized CSV:")
    print(san)
    names_hidden = all(
        nm not in san
        for nm in ["Raghavendra", "Tiwari", "Subhadra", "Mishra"]
    )
    print("NAME_HIDDEN:", names_hidden)
    if not names_hidden:
        all_ok = False

print()
print("RESULT:", "ALL PASS" if all_ok else "SOME FAILURES")
