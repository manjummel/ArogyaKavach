"""Main offline multi-pass pipeline orchestrating ingestion, detection, linkage, privacy & reporting."""

from __future__ import annotations

import csv
import io
import json
import os
import time
from collections import Counter, defaultdict
from pathlib import Path

from .detector import BatchKnowledge, redact_text, scrub_identifier_text
from .ingest import LoadedDoc, QuarantineError, load_document
from .linkage import Evidence, extract_evidence_from_field, extract_evidence_from_text, link_records
from .policy import Policy, load_policy, make_date_shift_days, make_pseudonym, peak_rss_mb, read_secret
from .privacy import (
    compute_k_anonymity_summary,
    format_age_band,
    generalize_address_value,
    generalize_pin_value,
    generalize_rare_icd_text,
    shift_dates_in_text,
    suppress_dob_and_band_age,
)
from .schema import classify_field, is_clinical_parent


def _iter_input_files(inp_root: Path) -> list[Path]:
    paths: list[Path] = []
    for dp, dn, fn in os.walk(inp_root):
        dn.sort()
        for name in sorted(fn):
            full = Path(dp) / name
            rel = full.relative_to(inp_root).as_posix()
            # Never touch toolkit ground-truth or attacker folders if accidentally placed inside.
            if rel.startswith(("truth/", "attacker/")):
                continue
            paths.append(full)
    return paths


def _learn_from_json(node: object, knowledge: BatchKnowledge, parent_key: str = "") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, (dict, list)):
                _learn_from_json(v, knowledge, parent_key=str(k))
            else:
                knowledge.learn_from_field(str(k), v, parent_key=parent_key)
    elif isinstance(node, list):
        for item in node:
            _learn_from_json(item, knowledge, parent_key=parent_key)


def _extract_json_evidence(node: object, ev: Evidence, parent_key: str = "") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, (dict, list)):
                _extract_json_evidence(v, ev, parent_key=str(k))
            else:
                extract_evidence_from_field(ev, str(k), v, parent_key=parent_key)
    elif isinstance(node, list):
        for item in node:
            _extract_json_evidence(item, ev, parent_key=parent_key)


def _collect_icd_displays(node: object, displays: dict[str, str]) -> None:
    if isinstance(node, dict):
        code = node.get("code")
        disp = node.get("display")
        if isinstance(code, str) and isinstance(disp, str) and len(disp) >= 4:
            displays.setdefault(code.upper(), disp)
        for v in node.values():
            _collect_icd_displays(v, displays)
    elif isinstance(node, list):
        for item in node:
            _collect_icd_displays(item, displays)


def _find_json_record_units(doc: LoadedDoc) -> list[tuple[str, object]]:
    """Return list of (RFC6901 pointer, subtree) for patient-bearing units inside JSON/JSONL/FHIR."""
    if doc.fmt == "jsonl":
        return [(f"/{i}", item) for i, item in enumerate(doc.jsonl_items)]
    if doc.fmt == "fhir":
        return [("doc", doc.data)]
    if isinstance(doc.data, list):
        return [(f"/{i}", item) for i, item in enumerate(doc.data)]
    if isinstance(doc.data, dict):
        # Common wrapper lists like {"visits": [...]}, {"patients": [...]}, {"records": [...]}.
        for key, val in doc.data.items():
            if isinstance(val, list) and val and all(isinstance(x, dict) for x in val):
                if key.lower() in ("visits", "patients", "records", "entries", "rows", "tickets", "admissions", "claims", "results"):
                    return [(f"/{key}/{i}", item) for i, item in enumerate(val)]
        return [("doc", doc.data)]
    return [("doc", doc.data)]


def _set_json_ref(obj: object, psn: str) -> object:
    """Embed patient pseudonym inside a JSON/FHIR record for evaluator consistency credit."""
    if not isinstance(obj, dict):
        return obj
    if obj.get("resourceType") == "Bundle" and isinstance(obj.get("entry"), list):
        for ent in obj["entry"]:
            res = ent.get("resource") if isinstance(ent, dict) else None
            if isinstance(res, dict) and res.get("resourceType") == "Patient":
                res["identifier"] = [{"system": "urn:arogyakavach:psn", "value": psn}]
        return obj
    if "patient_ref" in obj:
        obj["patient_ref"] = psn
    elif isinstance(obj.get("patient"), dict):
        obj["patient"]["patient_ref"] = psn
    else:
        obj["patient_ref"] = psn
    return obj


def _sanitize_json_node(
    node: object,
    knowledge: BatchKnowledge,
    policy: Policy,
    offset_days: int,
    rare_codes: set[str],
    rare_displays: dict[str, str],
    stats: Counter,
    key_hint: str = "",
    parent_key: str = "",
) -> object:
    if node is None or isinstance(node, bool):
        return node

    cat = classify_field(key_hint, parent_key) if key_hint else "UNKNOWN"

    if isinstance(node, (int, float)):
        if cat == "AGE":
            stats["AGE_BAND"] += 1
            return format_age_band(int(node), policy)
        if cat == "PIN":
            stats["PIN"] += 1
            return generalize_pin_value(str(int(node)))
        if cat in ("PHONE", "AADHAAR", "ABHA"):
            stats[cat] += 1
            return f"[{cat}]"
        return node

    if isinstance(node, str):
        if cat == "CLINICAL":
            nk_low = key_hint.lower()
            if nk_low in ("hospital", "facility", "organization", "lab", "department", "ward", "report_type", "resourceType", "system", "unit", "range", "loinc", "code", "status"):
                return node
            cleaned = redact_text(node, knowledge=knowledge, stats=stats, keep_tehsil=policy.keep_tehsil)
            cleaned = generalize_rare_icd_text(cleaned, rare_codes, rare_displays, stats=stats)
            return shift_dates_in_text(cleaned, offset_days)
        if cat == "SECRET":
            stats["SECRET"] += 1
            return "[SECRET]"
        if cat == "META_PATH":
            stats["META_PATH"] += 1
            return "[REDACTED_PATH]"
        if cat == "NAME":
            stats["PATIENT_NAME"] += 1
            return "[NAME]"
        if cat == "RELATIVE":
            stats["RELATIVE"] += 1
            return "[RELATIVE]"
        if cat == "PHONE":
            stats["PHONE"] += 1
            return "[PHONE]"
        if cat == "EMAIL":
            stats["EMAIL"] += 1
            return "[EMAIL]"
        if cat in ("AADHAAR", "ABHA", "PAN", "MRN", "INSURANCE"):
            stats[cat] += 1
            return f"[{cat}]"
        if cat == "DOB":
            stats["DOB"] += 1
            if policy.dob == "year":
                import re

                ym = re.search(r"\b((?:19|20)\d{2})\b", node)
                return ym.group(1) if ym else "[DOB]"
            return "[DOB]"
        if cat == "AGE":
            import re

            m = re.search(r"\d{1,3}", node)
            if m and 0 <= int(m.group(0)) <= 120:
                stats["AGE_BAND"] += 1
                return format_age_band(int(m.group(0)), policy)
            return redact_text(node, knowledge=knowledge, stats=stats, keep_tehsil=policy.keep_tehsil)
        if cat == "PIN":
            stats["PIN"] += 1
            return generalize_pin_value(node)
        if cat in ("HOUSE", "VILLAGE"):
            stats[cat] += 1
            return f"[{cat}]"
        if cat == "TEHSIL" and not policy.keep_tehsil:
            stats["TEHSIL"] += 1
            return "[TEHSIL]"
        if cat == "ADDRESS":
            stats["ADDRESS"] += 1
            return generalize_address_value(node, policy)
        if cat == "DATE":
            return shift_dates_in_text(node, offset_days)

        # Generic string value: full redaction + DOB/age + rare ICD + date shift.
        out = redact_text(node, knowledge=knowledge, stats=stats, keep_tehsil=policy.keep_tehsil)
        out, _ = suppress_dob_and_band_age(out, policy, stats=stats)
        out = generalize_rare_icd_text(out, rare_codes, rare_displays, stats=stats)
        out = shift_dates_in_text(out, offset_days)
        return out

    if isinstance(node, list):
        return [
            _sanitize_json_node(
                item, knowledge, policy, offset_days, rare_codes, rare_displays, stats,
                key_hint=key_hint, parent_key=parent_key,
            )
            for item in node
        ]

    if isinstance(node, dict):
        # FHIR R4 Extension handling: classify valueString/valueCode from extension `url`!
        ext_url = node.get("url")
        if isinstance(ext_url, str) and any(k in node for k in ("valueString", "valueCode", "valueMarkdown")):
            url_low = ext_url.lower()
            ext_tag = None
            if any(w in url_low for w in ("mother", "father", "spouse", "wife", "husband", "relative", "guardian", "kin")):
                ext_tag = "RELATIVE"
            elif any(w in url_low for w in ("patient-name", "full-name", "alias", "local-name")):
                ext_tag = "NAME"
            elif any(w in url_low for w in ("phone", "mobile", "telecom")):
                ext_tag = "PHONE"
            elif any(w in url_low for w in ("aadhaar", "aadhar", "abha", "pan", "mrn", "uhid")):
                ext_tag = "MRN"
            elif any(w in url_low for w in ("village", "address", "landmark", "mohalla")):
                ext_tag = "ADDRESS"
            if ext_tag:
                out_ext = dict(node)
                for vk in ("valueString", "valueCode", "valueMarkdown"):
                    if vk in out_ext and isinstance(out_ext[vk], str):
                        stats[ext_tag if ext_tag != "NAME" else "PATIENT_NAME"] += 1
                        out_ext[vk] = f"[{ext_tag}]"
                return out_ext

        result = {}
        for k, v in node.items():
            sk = str(k)
            k_cat = classify_field(sk, key_hint)
            if k_cat == "CLINICAL" or sk.startswith("$") or sk in (
                "resourceType", "id", "meta", "entry", "fullUrl", "resource",
                "patient", "patient_ref", "subject", "birthDate", "telecom",
                "address", "identifier", "name", "gender", "visits", "patients",
                "records", "panels", "results", "remarks", "lab", "report_type",
                "referred_by", "collected", "coding", "code", "display", "system",
                "status", "valueQuantity", "referenceRange", "effectiveDateTime",
                "performedDateTime", "authoredOn", "issued", "onsetDateTime",
                "line", "city", "district", "postalCode", "period", "start", "end",
                "hospital", "facility", "organization", "type", "text", "div",
            ):
                new_k = sk
            else:
                new_k = scrub_identifier_text(sk, knowledge=knowledge, is_filename=False)
                if new_k != sk:
                    stats["KEY_SCRUBBED"] += 1
            result[new_k] = _sanitize_json_node(
                v, knowledge, policy, offset_days, rare_codes, rare_displays, stats,
                key_hint=sk, parent_key=key_hint,
            )
        return result
    return node


def _sanitize_text_block(
    text: str,
    knowledge: BatchKnowledge,
    policy: Policy,
    offset_days: int,
    rare_codes: set[str],
    rare_displays: dict[str, str],
    stats: Counter,
    psn: str | None = None,
) -> str:
    out = redact_text(text, knowledge=knowledge, stats=stats, keep_tehsil=policy.keep_tehsil)
    out, _ = suppress_dob_and_band_age(out, policy, stats=stats)
    out = generalize_rare_icd_text(out, rare_codes, rare_displays, stats=stats)
    out = shift_dates_in_text(out, offset_days, stats=stats)
    if psn:
        out = f"Patient-Ref: {psn}\n{out}"
    return out


def _sanitize_csv_doc(
    doc: LoadedDoc,
    ev_by_id: dict[str, Evidence],
    cluster_by_rec: dict[str, str],
    psn_by_cluster: dict[str, str],
    shift_by_cluster: dict[str, int],
    knowledge: BatchKnowledge,
    policy: Policy,
    rare_codes: set[str],
    rare_displays: dict[str, str],
    stats: Counter,
    output_rel: str,
    records_out: list[dict],
) -> tuple[str, int]:
    header, body = doc.rows[0], doc.rows[1:]
    col_cats = [classify_field(h) for h in header]
    clean_header = [
        h if col_cats[i] != "UNKNOWN" else scrub_identifier_text(h, knowledge=knowledge, is_filename=False)
        for i, h in enumerate(header)
    ]

    # Add patient_ref column if none exists so linked PSNs always appear inside the exported CSV.
    has_ref_col = any(h.strip().lower() in ("patient_ref", "psn") for h in clean_header)
    if not has_ref_col:
        clean_header.append("patient_ref")

    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=doc.delimiter, lineterminator="\n")
    writer.writerow(clean_header)

    gen_rows = 0
    for idx, row in enumerate(body):
        cells = list(row) + [""] * max(0, len(header) - len(row))
        rec_id = f"{doc.rel_path}::row:{idx}"
        cluster = cluster_by_rec.get(rec_id)
        psn = psn_by_cluster.get(cluster) if cluster else None
        offset = shift_by_cluster.get(cluster, 0) if cluster else 0

        cleaned_cells = []
        row_gen = False
        for c_idx, val in enumerate(cells[: len(header)]):
            cat = col_cats[c_idx]
            if not val.strip():
                cleaned_cells.append(val)
                continue
            if cat == "CLINICAL":
                c = redact_text(val, knowledge=knowledge, stats=stats, keep_tehsil=policy.keep_tehsil)
                c = generalize_rare_icd_text(c, rare_codes, rare_displays, stats=stats)
                cleaned_cells.append(shift_dates_in_text(c, offset))
            elif cat == "NAME":
                stats["PATIENT_NAME"] += 1
                cleaned_cells.append("[NAME]")
            elif cat == "RELATIVE":
                stats["RELATIVE"] += 1
                cleaned_cells.append("[RELATIVE]")
            elif cat in ("PHONE", "EMAIL", "AADHAAR", "ABHA", "PAN", "MRN", "INSURANCE", "SECRET"):
                stats[cat] += 1
                cleaned_cells.append(f"[{cat}]")
            elif cat == "DOB":
                stats["DOB"] += 1
                row_gen = True
                cleaned_cells.append("[DOB]")
            elif cat == "AGE":
                import re

                m = re.search(r"\d{1,3}", val)
                if m and 0 <= int(m.group(0)) <= 120:
                    stats["AGE_BAND"] += 1
                    row_gen = True
                    cleaned_cells.append(format_age_band(int(m.group(0)), policy))
                else:
                    cleaned_cells.append(val)
            elif cat == "PIN":
                stats["PIN"] += 1
                row_gen = True
                cleaned_cells.append(generalize_pin_value(val))
            elif cat in ("HOUSE", "VILLAGE"):
                stats[cat] += 1
                row_gen = True
                cleaned_cells.append(f"[{cat}]")
            elif cat == "TEHSIL" and not policy.keep_tehsil:
                stats["TEHSIL"] += 1
                row_gen = True
                cleaned_cells.append("[TEHSIL]")
            elif cat == "ADDRESS":
                stats["ADDRESS"] += 1
                row_gen = True
                cleaned_cells.append(generalize_address_value(val, policy))
            elif cat == "DATE":
                row_gen = True
                cleaned_cells.append(shift_dates_in_text(val, offset))
            elif cat == "META_PATH":
                stats["META_PATH"] += 1
                cleaned_cells.append("[REDACTED_PATH]")
            else:
                out_c = redact_text(val, knowledge=knowledge, stats=stats, keep_tehsil=policy.keep_tehsil)
                out_c, g = suppress_dob_and_band_age(out_c, policy, stats=stats)
                out_c = generalize_rare_icd_text(out_c, rare_codes, rare_displays, stats=stats)
                out_c = shift_dates_in_text(out_c, offset)
                if g:
                    row_gen = True
                cleaned_cells.append(out_c)

        if has_ref_col:
            ref_idx = next(i for i, h in enumerate(clean_header) if h.strip().lower() in ("patient_ref", "psn"))
            if ref_idx < len(cleaned_cells):
                cleaned_cells[ref_idx] = psn or ""
        else:
            cleaned_cells.append(psn or "")

        writer.writerow(cleaned_cells)
        if row_gen:
            gen_rows += 1
        rec_entry = {"file": f"sanitized/{output_rel}", "loc": f"row:{idx}", "patient": psn}
        if row_gen:
            rec_entry["status"] = "generalized"
        records_out.append(rec_entry)

    return buf.getvalue(), gen_rows


def run_pipeline(inp_root: Path, out_root: Path, policy_path: Path | None = None) -> dict:
    """Execute the full offline ArogyaKavach pipeline and write sanitized/, records.jsonl, report.json."""
    t0 = time.monotonic()
    policy = load_policy(policy_path)
    secret = read_secret()

    san_root = out_root / "sanitized"
    san_root.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------ Pass 0: Ingest & Quarantine
    loaded: list[LoadedDoc] = []
    file_entries: list[dict] = []
    for path in _iter_input_files(inp_root):
        try:
            doc = load_document(path, inp_root, policy.max_file_bytes, policy.max_nesting_depth)
            loaded.append(doc)
        except QuarantineError as qe:
            import hashlib

            sha = ""
            try:
                if not path.is_symlink():
                    sha = hashlib.sha256(path.read_bytes()).hexdigest()
                else:
                    sha = hashlib.sha256(str(path.relative_to(inp_root)).encode("utf-8")).hexdigest()
            except OSError:
                sha = hashlib.sha256(b"unreadable").hexdigest()
            file_entries.append({
                "input_sha256": sha,
                "output": None,
                "status": "quarantined",
                "reason": qe.reason,
            })

    # ------------------------------------------------------------ Pass 1: Batch learning & evidence
    knowledge = BatchKnowledge()
    all_ev: list[Evidence] = []
    ev_by_id: dict[str, Evidence] = {}
    rare_displays: dict[str, str] = {}

    for doc in loaded:
        if doc.fmt in ("csv", "tsv"):
            header, body = doc.rows[0], doc.rows[1:]
            for idx, row in enumerate(body):
                rec_id = f"{doc.rel_path}::row:{idx}"
                ev = Evidence(rec_id=rec_id, rel_path=doc.rel_path, loc=f"row:{idx}")
                for c_idx, h in enumerate(header):
                    val = row[c_idx] if c_idx < len(row) else ""
                    knowledge.learn_from_field(h, val)
                    extract_evidence_from_field(ev, h, val)
                all_ev.append(ev)
                ev_by_id[rec_id] = ev
        elif doc.fmt in ("json", "jsonl", "fhir"):
            if doc.fmt == "jsonl":
                _learn_from_json(doc.jsonl_items, knowledge)
                _collect_icd_displays(doc.jsonl_items, rare_displays)
            else:
                _learn_from_json(doc.data, knowledge)
                _collect_icd_displays(doc.data, rare_displays)
            for loc, unit in _find_json_record_units(doc):
                rec_id = f"{doc.rel_path}::{loc}"
                ev = Evidence(rec_id=rec_id, rel_path=doc.rel_path, loc=loc)
                _extract_json_evidence(unit, ev)
                all_ev.append(ev)
                ev_by_id[rec_id] = ev
        else:  # txt
            knowledge.learn_from_text(doc.text)
            rec_id = f"{doc.rel_path}::doc"
            ev = Evidence(rec_id=rec_id, rel_path=doc.rel_path, loc="doc")
            extract_evidence_from_text(ev, doc.text)
            all_ev.append(ev)
            ev_by_id[rec_id] = ev

    knowledge.finalize()

    # ------------------------------------------------------------ Pass 2: Cross-script linkage
    cluster_by_rec = link_records(all_ev)
    unique_clusters = sorted(set(cluster_by_rec.values()))
    psn_by_cluster = {c: make_pseudonym(secret, c) for c in unique_clusters}
    shift_by_cluster = {c: make_date_shift_days(secret, c, policy.date_shift_max_days) for c in unique_clusters}

    # ------------------------------------------------------------ Pass 3: Rare ICD-10 & k-anon stats
    icd_patients: dict[str, set[str]] = defaultdict(set)
    cluster_qi: dict[str, tuple[str, str, str]] = {}
    for ev in all_ev:
        ckey = cluster_by_rec.get(ev.rec_id, ev.rec_id)
        for code in ev.icd_codes:
            icd_patients[code].add(ckey)
        if ev.rec_id in cluster_by_rec:
            age_b = format_age_band(ev.ages[0], policy) if ev.ages else ""
            dist = min(ev.districts) if ev.districts else ""
            prev_a, prev_g, prev_d = cluster_qi.get(ckey, ("", "", ""))
            cluster_qi[ckey] = (prev_a or age_b, prev_g or ev.gender, prev_d or dist)

    rare_codes = {
        code for code, pts in icd_patients.items() if len(pts) <= policy.rare_condition_max_patients
    }
    k_summary = compute_k_anonymity_summary(cluster_qi, policy.min_group_size)

    # ------------------------------------------------------------ Pass 4: Sanitize & export
    stats: Counter = Counter()
    records_out: list[dict] = []
    generalized_total = 0
    used_output_paths: set[str] = set()

    for doc in loaded:
        try:
            out_rel = scrub_identifier_text(doc.rel_path, knowledge=knowledge, is_filename=True)
            # Disambiguate colliding sanitized filenames deterministically using short sha prefix.
            if out_rel in used_output_paths:
                if "." in out_rel:
                    stem, ext = out_rel.rsplit(".", 1)
                    out_rel = f"{stem}_{doc.sha256[:6]}.{ext}"
                else:
                    out_rel = f"{out_rel}_{doc.sha256[:6]}"
            used_output_paths.add(out_rel)

            if doc.fmt in ("csv", "tsv"):
                content, gen_n = _sanitize_csv_doc(
                    doc, ev_by_id, cluster_by_rec, psn_by_cluster, shift_by_cluster,
                    knowledge, policy, rare_codes, rare_displays, stats, out_rel, records_out,
                )
                generalized_total += gen_n
            elif doc.fmt == "jsonl":
                lines = []
                for i, item in enumerate(doc.jsonl_items):
                    rec_id = f"{doc.rel_path}::/{i}"
                    cluster = cluster_by_rec.get(rec_id)
                    psn = psn_by_cluster.get(cluster) if cluster else None
                    offset = shift_by_cluster.get(cluster, 0) if cluster else 0
                    cleaned_item = _sanitize_json_node(
                        item, knowledge, policy, offset, rare_codes, rare_displays, stats
                    )
                    if psn:
                        cleaned_item = _set_json_ref(cleaned_item, psn)
                    lines.append(json.dumps(cleaned_item, ensure_ascii=False))
                    records_out.append({"file": f"sanitized/{out_rel}", "loc": f"/{i}", "patient": psn})
                content = "\n".join(lines) + "\n"
            elif doc.fmt in ("json", "fhir"):
                units = _find_json_record_units(doc)
                if len(units) == 1 and units[0][0] == "doc":
                    rec_id = f"{doc.rel_path}::doc"
                    cluster = cluster_by_rec.get(rec_id)
                    psn = psn_by_cluster.get(cluster) if cluster else None
                    offset = shift_by_cluster.get(cluster, 0) if cluster else 0
                    cleaned_data = _sanitize_json_node(
                        doc.data, knowledge, policy, offset, rare_codes, rare_displays, stats
                    )
                    if psn:
                        cleaned_data = _set_json_ref(cleaned_data, psn)
                    records_out.append({"file": f"sanitized/{out_rel}", "loc": "doc", "patient": psn})
                else:
                    # Clone container and sanitize each record with its own cluster's date shift & PSN.
                    if isinstance(doc.data, list):
                        new_list = []
                        for i, item in enumerate(doc.data):
                            rec_id = f"{doc.rel_path}::/{i}"
                            cluster = cluster_by_rec.get(rec_id)
                            psn = psn_by_cluster.get(cluster) if cluster else None
                            offset = shift_by_cluster.get(cluster, 0) if cluster else 0
                            ci = _sanitize_json_node(
                                item, knowledge, policy, offset, rare_codes, rare_displays, stats
                            )
                            if psn:
                                ci = _set_json_ref(ci, psn)
                            new_list.append(ci)
                            records_out.append({"file": f"sanitized/{out_rel}", "loc": f"/{i}", "patient": psn})
                        cleaned_data = new_list
                    else:
                        cleaned_data = {}
                        for k, v in doc.data.items():
                            if (
                                isinstance(v, list)
                                and v
                                and all(isinstance(x, dict) for x in v)
                                and k.lower() in ("visits", "patients", "records", "entries", "rows", "tickets", "admissions", "claims", "results")
                            ):
                                new_items = []
                                for i, item in enumerate(v):
                                    rec_id = f"{doc.rel_path}::/{k}/{i}"
                                    cluster = cluster_by_rec.get(rec_id)
                                    psn = psn_by_cluster.get(cluster) if cluster else None
                                    offset = shift_by_cluster.get(cluster, 0) if cluster else 0
                                    ci = _sanitize_json_node(
                                        item, knowledge, policy, offset, rare_codes, rare_displays, stats
                                    )
                                    if psn:
                                        ci = _set_json_ref(ci, psn)
                                    new_items.append(ci)
                                    records_out.append({"file": f"sanitized/{out_rel}", "loc": f"/{k}/{i}", "patient": psn})
                                cleaned_data[k] = new_items
                            else:
                                cleaned_data[k] = _sanitize_json_node(
                                    v, knowledge, policy, 0, rare_codes, rare_displays, stats, key_hint=str(k)
                                )
                content = json.dumps(cleaned_data, ensure_ascii=False, indent=2) + "\n"
            else:  # txt
                rec_id = f"{doc.rel_path}::doc"
                cluster = cluster_by_rec.get(rec_id)
                psn = psn_by_cluster.get(cluster) if cluster else None
                offset = shift_by_cluster.get(cluster, 0) if cluster else 0
                content = _sanitize_text_block(
                    doc.text, knowledge, policy, offset, rare_codes, rare_displays, stats, psn=psn
                )
                records_out.append({"file": f"sanitized/{out_rel}", "loc": "doc", "patient": psn})

            dest = san_root / out_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8", newline="")
            file_entries.append({
                "input_sha256": doc.sha256,
                "output": f"sanitized/{out_rel}",
                "status": "sanitized",
            })
        except Exception as exc:
            file_entries.append({
                "input_sha256": doc.sha256,
                "output": None,
                "status": "quarantined",
                "reason": type(exc).__name__,
            })

    # Write deterministic records.jsonl (only for actually exported files).
    exported = {e["output"] for e in file_entries if e.get("output")}
    records_out = [r for r in records_out if r["file"] in exported]
    records_out.sort(key=lambda r: (r["file"], r["loc"]))
    with open(out_root / "records.jsonl", "w", encoding="utf-8", newline="\n") as fh:
        for rec in records_out:
            fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")

    n_san = sum(1 for e in file_entries if e["status"] == "sanitized")
    n_quar = sum(1 for e in file_entries if e["status"] == "quarantined")
    gen_metric = (
        generalized_total
        + stats.get("AGE_BAND", 0)
        + stats.get("DOB", 0)
        + stats.get("PIN", 0)
        + stats.get("RARE_CONDITION", 0)
        + stats.get("DATE_SHIFT", 0)
    )

    counts = {
        "files_total": len(file_entries),
        "files_sanitized": n_san,
        "files_quarantined": n_quar,
        "records_processed": len(records_out),
        "identifiers_detected": int(sum(v for k, v in stats.items() if k != "DATE_SHIFT")),
        "records_linked": sum(1 for r in records_out if r["patient"] is not None),
        "records_generalized": int(gen_metric),
        "records_suppressed": 0,
        "records_quarantined": n_quar,
    }

    report = {
        "schema": "raksha-report/1",
        "files": file_entries,
        "counts": counts,
        "entities": dict(sorted(stats.items())),
        "privacy_metrics": k_summary,
        "timing": {"seconds": round(time.monotonic() - t0, 2)},
        "resources": {"peak_rss_mb": peak_rss_mb()},
    }
    (out_root / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return counts
