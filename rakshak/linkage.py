"""Cross-script record linkage with multi-signal blocking, conflict guards, and clustering."""
from __future__ import annotations

import datetime as dt
from collections import defaultdict
from dataclasses import dataclass, field

from rapidfuzz import fuzz

from .translit import clean_name_tokens, phonetic_name_tokens, phonetic_token


@dataclass
class RecordProfile:
    """Normalized identifying and clinical evidence extracted from one record unit."""
    uid: tuple[str, str]  # (rel_path, loc)
    is_patient_record: bool = False
    mrns: set[str] = field(default_factory=set)
    aadhaars: set[str] = field(default_factory=set)
    abhas: set[str] = field(default_factory=set)
    pans: set[str] = field(default_factory=set)
    emails: set[str] = field(default_factory=set)
    phones: set[str] = field(default_factory=set)
    patient_names: list[str] = field(default_factory=list)
    relative_names: list[str] = field(default_factory=list)
    genders: set[str] = field(default_factory=set)
    ages: list[int] = field(default_factory=list)
    dobs: set[dt.date] = field(default_factory=set)
    villages: list[str] = field(default_factory=list)
    districts: list[str] = field(default_factory=list)
    pins: set[str] = field(default_factory=set)
    diagnoses: set[str] = field(default_factory=set)
    procedures: set[str] = field(default_factory=set)

    # Derived phonetic representations
    name_phonetics: list[list[str]] = field(default_factory=list)
    rel_phonetics: list[list[str]] = field(default_factory=list)
    village_phonetics: set[str] = field(default_factory=set)
    district_phonetics: set[str] = field(default_factory=set)

    def finalize(self) -> None:
        self.name_phonetics = [phonetic_name_tokens(n) for n in self.patient_names if phonetic_name_tokens(n)]
        self.rel_phonetics = [phonetic_name_tokens(n) for n in self.relative_names if phonetic_name_tokens(n)]
        self.village_phonetics = {phonetic_token(v) for v in self.villages if phonetic_token(v)}
        self.district_phonetics = {phonetic_token(d) for d in self.districts if phonetic_token(d)}


def _has_conflict(c1: dict, c2: dict) -> bool:
    """Strict conflict guards preventing false merges across clusters."""
    if c1["genders"] and c2["genders"] and c1["genders"].isdisjoint(c2["genders"]):
        return True
    if c1["dobs"] and c2["dobs"] and c1["dobs"].isdisjoint(c2["dobs"]):
        return True
    if c1["aadhaars"] and c2["aadhaars"] and c1["aadhaars"].isdisjoint(c2["aadhaars"]):
        return True
    if c1["abhas"] and c2["abhas"] and c1["abhas"].isdisjoint(c2["abhas"]):
        return True
    if c1["pans"] and c2["pans"] and c1["pans"].isdisjoint(c2["pans"]):
        return True
    if c1["ages"] and c2["ages"]:
        lo = min(c1["min_age"], c2["min_age"])
        hi = max(c1["max_age"], c2["max_age"])
        if hi - lo > 4:
            return True
    # Block merging two clusters with incompatible full surnames/first names unless they share a strong ID
    shared_strong = bool(
        (c1["aadhaars"] & c2["aadhaars"])
        or (c1["abhas"] & c2["abhas"])
        or (c1["pans"] & c2["pans"])
        or (c1["mrns"] & c2["mrns"])
        or (c1["phones"] & c2["phones"])
        or (c1["emails"] & c2["emails"])
    )
    if not shared_strong:
        # Different relatives (e.g. S/o Naresh vs S/o Suresh) indicate distinct homonyms
        if c1["rel_firsts"] and c2["rel_firsts"] and c1["rel_firsts"].isdisjoint(c2["rel_firsts"]):
            best_rel = max(fuzz.ratio(a, b) for a in c1["rel_firsts"] for b in c2["rel_firsts"])
            if best_rel < 84:
                return True
        # Different PIN codes without a shared strong ID or DOB match indicate distinct people
        if c1["pins"] and c2["pins"] and c1["pins"].isdisjoint(c2["pins"]) and not (c1["dobs"] & c2["dobs"]):
            return True
        # Two distinct MRNs issued by the same hospital prefix (e.g. SNJ/01 vs SNJ/02) are distinct patients
        if not (c1["dobs"] & c2["dobs"]):
            for pfx in c1["mrn_prefixes"] & c2["mrn_prefixes"]:
                m1 = {m for m in c1["mrns"] if m.startswith(pfx)}
                m2 = {m for m in c2["mrns"] if m.startswith(pfx)}
                if m1 and m2 and m1.isdisjoint(m2):
                    return True
        # Check swapped-order match (e.g. "Sharma, Anita" vs "Anita Sharma")
        swapped_match = bool(
            c1["first_phonetics"]
            and c2["last_phonetics"]
            and (c1["first_phonetics"] & c2["last_phonetics"])
            and c1["last_phonetics"]
            and c2["first_phonetics"]
            and (c1["last_phonetics"] & c2["first_phonetics"])
        )
        if not swapped_match:
            if c1["first_phonetics"] and c2["first_phonetics"]:
                if c1["first_phonetics"].isdisjoint(c2["first_phonetics"]):
                    best_f = max(fuzz.ratio(a, b) for a in c1["first_phonetics"] for b in c2["first_phonetics"])
                    if best_f < 84:
                        return True
            if c1["last_phonetics"] and c2["last_phonetics"]:
                if c1["last_phonetics"].isdisjoint(c2["last_phonetics"]):
                    best_l = max(fuzz.ratio(a, b) for a in c1["last_phonetics"] for b in c2["last_phonetics"])
                    # Allow differing surname only when exact DOB and relative both match (e.g. maiden vs married name)
                    same_dob_and_rel = bool(
                        (c1["dobs"] & c2["dobs"])
                        and c1["rel_firsts"]
                        and c2["rel_firsts"]
                        and (c1["rel_firsts"] & c2["rel_firsts"])
                    )
                    if best_l < 84 and not same_dob_and_rel:
                        return True
    return False


def _best_name_similarity(
    p1: RecordProfile, p2: RecordProfile, *, allow_surname_change: bool = False
) -> tuple[float, bool]:
    """Return (similarity_in_0_1, both_have_full_name)."""
    if not p1.name_phonetics or not p2.name_phonetics:
        return 0.0, False
    best = 0.0
    both_full = False
    for t1 in p1.name_phonetics:
        for t2 in p2.name_phonetics:
            if len(t1) >= 2 and len(t2) >= 2:
                both_full = True
                f_sim = 100.0 if t1[0] == t2[0] else fuzz.ratio(t1[0], t2[0])
                l_sim = 100.0 if t1[-1] == t2[-1] else fuzz.ratio(t1[-1], t2[-1])
                if f_sim >= 82 and l_sim >= 82:
                    best = max(best, (f_sim + l_sim) / 200.0)
                elif allow_surname_change and f_sim >= 88:
                    best = max(best, f_sim / 100.0 * 0.90)
                # Also check swapped order ("Sharma, Anita" vs "Anita Sharma")
                sf_sim = 100.0 if t1[0] == t2[-1] else fuzz.ratio(t1[0], t2[-1])
                sl_sim = 100.0 if t1[-1] == t2[0] else fuzz.ratio(t1[-1], t2[0])
                if sf_sim >= 85 and sl_sim >= 85:
                    best = max(best, (sf_sim + sl_sim) / 200.0)
            else:
                tok = t1[0] if len(t1) == 1 else t2[0]
                other = t2 if len(t1) == 1 else t1
                cand_sims = [100.0 if tok == o else fuzz.ratio(tok, o) for o in (other[0], other[-1])]
                f_sim = max(cand_sims)
                if f_sim >= 85:
                    best = max(best, f_sim / 100.0 * 0.90)
    return best, both_full


def _relative_matches(p1: RecordProfile, p2: RecordProfile) -> bool:
    if not p1.rel_phonetics or not p2.rel_phonetics:
        return False
    for r1 in p1.rel_phonetics:
        for r2 in p2.rel_phonetics:
            f_sim = 100.0 if r1[0] == r2[0] else fuzz.ratio(r1[0], r2[0])
            if f_sim < 85:
                continue
            if len(r1) >= 2 and len(r2) >= 2:
                l_sim = 100.0 if r1[-1] == r2[-1] else fuzz.ratio(r1[-1], r2[-1])
                if l_sim >= 82:
                    return True
            else:
                return True
    return False


def resolve_identities(profiles: list[RecordProfile]) -> dict[tuple[str, str], str | None]:
    """Cluster patient-bearing records into canonical patient keys without transitive over-merging."""
    patient_recs = [p for p in profiles if p.is_patient_record]
    for p in patient_recs:
        p.finalize()

    n = len(patient_recs)
    if n == 0:
        return {}

    parent = list(range(n))
    clusters: dict[int, dict] = {}
    for i, p in enumerate(patient_recs):
        firsts = {t[0] for t in p.name_phonetics if t}
        lasts = {t[-1] for t in p.name_phonetics if len(t) >= 2}
        rel_firsts = {r[0] for r in p.rel_phonetics if r}
        mrn_prefixes = {m.split("/", 1)[0] + "/" for m in p.mrns if "/" in m}
        clusters[i] = {
            "members": [i],
            "mrns": set(p.mrns),
            "mrn_prefixes": mrn_prefixes,
            "aadhaars": set(p.aadhaars),
            "abhas": set(p.abhas),
            "pans": set(p.pans),
            "emails": set(p.emails),
            "phones": set(p.phones),
            "pins": set(p.pins),
            "genders": set(p.genders),
            "dobs": set(p.dobs),
            "ages": bool(p.ages),
            "min_age": min(p.ages) if p.ages else 0,
            "max_age": max(p.ages) if p.ages else 0,
            "first_phonetics": firsts,
            "last_phonetics": lasts,
            "rel_firsts": rel_firsts,
        }

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def try_union(i: int, j: int) -> bool:
        ri, rj = find(i), find(j)
        if ri == rj:
            return True
        c1, c2 = clusters[ri], clusters[rj]
        if _has_conflict(c1, c2):
            return False
        if len(c1["members"]) < len(c2["members"]):
            ri, rj = rj, ri
            c1, c2 = c2, c1
        parent[rj] = ri
        c1["members"].extend(c2["members"])
        c1["mrns"] |= c2["mrns"]
        c1["mrn_prefixes"] |= c2["mrn_prefixes"]
        c1["aadhaars"] |= c2["aadhaars"]
        c1["abhas"] |= c2["abhas"]
        c1["pans"] |= c2["pans"]
        c1["emails"] |= c2["emails"]
        c1["phones"] |= c2["phones"]
        c1["pins"] |= c2["pins"]
        c1["genders"] |= c2["genders"]
        c1["dobs"] |= c2["dobs"]
        if c2["ages"]:
            if c1["ages"]:
                c1["min_age"] = min(c1["min_age"], c2["min_age"])
                c1["max_age"] = max(c1["max_age"], c2["max_age"])
            else:
                c1["ages"] = True
                c1["min_age"] = c2["min_age"]
                c1["max_age"] = c2["max_age"]
        c1["first_phonetics"] |= c2["first_phonetics"]
        c1["last_phonetics"] |= c2["last_phonetics"]
        c1["rel_firsts"] |= c2["rel_firsts"]
        del clusters[rj]
        return True

    # 1. Strong unique identifier blocking (Aadhaar, ABHA, PAN, Email, MRN, Phone)
    id_blocks: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, p in enumerate(patient_recs):
        for val in p.aadhaars:
            id_blocks[("aadhaar", val)].append(i)
        for val in p.abhas:
            id_blocks[("abha", val)].append(i)
        for val in p.pans:
            id_blocks[("pan", val)].append(i)
        for val in p.emails:
            id_blocks[("email", val)].append(i)
        for val in p.mrns:
            id_blocks[("mrn", val)].append(i)
        for val in p.phones:
            id_blocks[("phone", val)].append(i)

    # Link strongest IDs first (aadhaar/abha/pan/email -> mrn -> phone)
    for id_kind in ("aadhaar", "abha", "pan", "email", "mrn", "phone"):
        for (k, _val), idxs in sorted(id_blocks.items()):
            if k != id_kind or len(idxs) < 2:
                continue
            anchor = idxs[0]
            for other in idxs[1:]:
                try_union(anchor, other)

    # 2. Cross-script phonetic name blocking + secondary clue verification
    first_blocks: dict[str, list[int]] = defaultdict(list)
    for i, p in enumerate(patient_recs):
        seen_f: set[str] = set()
        for toks in p.name_phonetics:
            for t in toks:
                if t:
                    seen_f.add(t[:3])
        for f in sorted(seen_f):
            first_blocks[f].append(i)

    candidate_edges: list[tuple[float, int, int]] = []
    seen_pairs: set[tuple[int, int]] = set()
    for _tok, idxs in sorted(first_blocks.items()):
        if len(idxs) < 2:
            continue
        for a_pos in range(len(idxs)):
            i = idxs[a_pos]
            for b_pos in range(a_pos + 1, len(idxs)):
                j = idxs[b_pos]
                pair = (min(i, j), max(i, j))
                if pair in seen_pairs or find(i) == find(j):
                    continue
                seen_pairs.add(pair)
                p1, p2 = patient_recs[i], patient_recs[j]
                dob_match = bool(p1.dobs and p2.dobs and not p1.dobs.isdisjoint(p2.dobs))
                rel_match = _relative_matches(p1, p2)
                name_sim, both_full = _best_name_similarity(p1, p2, allow_surname_change=(dob_match and rel_match))
                if name_sim < 0.78:
                    continue

                # Secondary clues (must have at least one non-name corroborating signal)
                village_match = False
                if p1.village_phonetics and p2.village_phonetics:
                    if not p1.village_phonetics.isdisjoint(p2.village_phonetics):
                        village_match = True
                    else:
                        best_v = max(fuzz.ratio(a, b) for a in p1.village_phonetics for b in p2.village_phonetics)
                        village_match = best_v >= 82
                age_close = bool(p1.ages and p2.ages and abs(p1.ages[0] - p2.ages[0]) <= 2)
                gender_ok = not (p1.genders and p2.genders and p1.genders.isdisjoint(p2.genders))

                if not gender_ok:
                    continue
                score = 0.0
                if dob_match:
                    score = name_sim + 0.50
                elif rel_match and (both_full or name_sim >= 0.85):
                    score = name_sim + 0.40
                elif village_match and age_close and both_full:
                    score = name_sim + 0.35
                if score >= 1.15:
                    candidate_edges.append((score, i, j))

    # Merge highest-confidence pairs first, guarding against ambiguous single-clue ties
    candidate_edges.sort(key=lambda x: (-x[0], x[1], x[2]))
    for _score, i, j in candidate_edges:
        try_union(i, j)

    # 3. Assign deterministic canonical patient_key only to clusters with sufficient identifying anchor
    #    (at least a strong ID OR full name + secondary clue OR 2+ linked records OR name + relative)
    assignments: dict[tuple[str, str], str | None] = {}
    cluster_keys: dict[int, str | None] = {}
    for root, cl in sorted(clusters.items()):
        has_strong_id = bool(cl["mrns"] or cl["aadhaars"] or cl["abhas"] or cl["pans"] or cl["phones"] or cl["emails"])
        has_rel_and_name = any(patient_recs[idx].relative_names and patient_recs[idx].patient_names for idx in cl["members"])
        has_dob_and_name = any(patient_recs[idx].dobs and patient_recs[idx].patient_names for idx in cl["members"])
        if not (has_strong_id or has_rel_and_name or has_dob_and_name or len(cl["members"]) >= 2):
            cluster_keys[root] = None
            continue

        # Deterministic key independent of traversal order
        anchors: list[str] = []
        if cl["aadhaars"]:
            anchors.append("aad:" + min(cl["aadhaars"]))
        elif cl["abhas"]:
            anchors.append("abha:" + min(cl["abhas"]))
        elif cl["pans"]:
            anchors.append("pan:" + min(cl["pans"]))
        elif cl["mrns"]:
            anchors.append("mrn:" + min(cl["mrns"]))
        elif cl["phones"]:
            anchors.append("ph:" + min(cl["phones"]))
        else:
            uids = sorted(f"{patient_recs[idx].uid[0]}|{patient_recs[idx].uid[1]}" for idx in cl["members"])
            anchors.append("uid:" + uids[0])
        cluster_keys[root] = anchors[0]

    for i, p in enumerate(patient_recs):
        assignments[p.uid] = cluster_keys[find(i)]

    return assignments
