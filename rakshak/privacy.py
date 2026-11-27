"""Quasi-identifier risk analysis, k-anonymity grouping, and adaptive generalization."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from .linkage import RecordProfile
from .translit import phonetic_token


@dataclass(frozen=True)
class PrivacyProfile:
    """Per-patient generalization directives derived from cohort k-anonymity analysis."""
    age_band_years: int = 5
    coarsen_geo: bool = False
    suppress_dob: bool = False


def analyze_cohort_privacy(
    profiles: list[RecordProfile],
    assignments: dict[tuple[str, str], str | None],
    *,
    default_band: int = 10,
    rare_band: int = 20,
    min_group_size: int = 3,
    rare_diag_threshold: int = 2,
    extreme_age_high: int = 75,
    extreme_age_low: int = 8,
    suppress_dob_default: bool = True,
) -> dict[str, PrivacyProfile]:
    """Compute quasi-identifier group sizes and flag high-risk patient clusters."""
    patient_genders: dict[str, Counter[str]] = defaultdict(Counter)
    patient_ages: dict[str, list[int]] = defaultdict(list)
    patient_districts: dict[str, Counter[str]] = defaultdict(Counter)
    patient_diags: dict[str, set[str]] = defaultdict(set)
    patient_procs: dict[str, set[str]] = defaultdict(set)

    for p in profiles:
        pkey = assignments.get(p.uid)
        if not pkey:
            continue
        for g in p.genders:
            patient_genders[pkey][g] += 1
        patient_ages[pkey].extend(p.ages)
        for d in p.districts:
            ph = phonetic_token(d)
            if ph:
                patient_districts[pkey][ph] += 1
        patient_diags[pkey].update(p.diagnoses)
        patient_procs[pkey].update(p.procedures)

    all_pkeys = sorted(set(patient_genders) | set(patient_ages) | set(patient_districts) | set(patient_diags))
    diag_freq: Counter[str] = Counter()
    proc_freq: Counter[str] = Counter()
    cell_freq: Counter[tuple[str, str, str]] = Counter()
    patient_cells: dict[str, tuple[str, str, str]] = {}

    for pkey in all_pkeys:
        for d in patient_diags[pkey]:
            diag_freq[d] += 1
        for pr in patient_procs[pkey]:
            proc_freq[pr] += 1
        gender = patient_genders[pkey].most_common(1)[0][0] if patient_genders[pkey] else "?"
        ages = patient_ages[pkey]
        band = f"{(max(ages) // default_band) * default_band}" if ages else "?"
        dist = patient_districts[pkey].most_common(1)[0][0] if patient_districts[pkey] else "?"
        cell = (gender, band, dist)
        patient_cells[pkey] = cell
        cell_freq[cell] += 1

    directives: dict[str, PrivacyProfile] = {}
    for pkey in all_pkeys:
        ages = patient_ages[pkey]
        max_age = max(ages) if ages else 40
        min_age = min(ages) if ages else 40
        cell = patient_cells[pkey]
        has_rare_diag = any(diag_freq[d] <= rare_diag_threshold for d in patient_diags[pkey])
        has_rare_proc = any(proc_freq[pr] <= rare_diag_threshold for pr in patient_procs[pkey])
        extreme_age = bool(ages and (max_age >= extreme_age_high or min_age <= extreme_age_low))
        small_cell = cell_freq[cell] < min_group_size

        if extreme_age or has_rare_proc or has_rare_diag or small_cell:
            directives[pkey] = PrivacyProfile(
                age_band_years=rare_band,
                coarsen_geo=True,
                suppress_dob=True,
            )
        else:
            directives[pkey] = PrivacyProfile(
                age_band_years=default_band,
                coarsen_geo=False,
                suppress_dob=suppress_dob_default,
            )
    return directives
