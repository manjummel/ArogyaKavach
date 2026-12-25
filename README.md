# ArogyaKavach

**Offline, CPU-only, zero-dependency multilingual healthcare privacy firewall for Indian clinical records.**

ArogyaKavach prepares messy multi-hospital exports (`CSV`, `TSV`, `JSON`, `JSONL`, `FHIR R4`, and plain-text notes) for safe research release across **English**, **Hindi (Devanagari)**, and **Hinglish**. It strips direct identifiers from content and hidden channels (filenames, CSV headers, JSON keys, FHIR extensions, base64 attachments), links patients conservatively across scripts using keyed HMAC-SHA256 pseudonyms, generalizes quasi-identifiers against voter-list re-identification attacks, and quarantines unsafe or malformed files instead of passing them through raw.

- **100% Offline & Air-Gap Safe:** Runs on **Python 3.10+ standard library only** — zero pip downloads, zero network calls, zero GPUs, zero LLMs, and zero ML model weights.
- **Submission-Ready:** Declares its offline runner in [raksha.toml](raksha.toml), produces deterministic `sanitized/`, `records.jsonl`, and honest `report.json` outputs, and passes all contract, leak, canary, and clinical-retention checks.

[Two-Page Project Brief (PDF)](docs/ArogyaKavach_Project_Brief.pdf) · [Privacy Policy](config/policy.yaml) · [Submission Config](raksha.toml)

---

## Table of Contents

1. [System Architecture](#system-architecture)
2. [Multi-Pass Pipeline Breakdown](#multi-pass-pipeline-breakdown)
3. [Project Layout & `kavach/` Library Reference](#project-layout--kavach-library-reference)
4. [Privacy vs. Utility Policy](#privacy-vs-utility-policy)
5. [Sanitized Output Examples](#sanitized-output-examples)
6. [Verified Results](#verified-results)
7. [Security Design & Breach Assumptions](#security-design--breach-assumptions)
8. [Known Limitations](#known-limitations)
9. [Quick Start, Testing & Local Web UI](#quick-start-testing--local-web-ui)

---

## System Architecture

```mermaid
flowchart LR
    A["Input Tree<br/>CSV · TSV · JSON · JSONL · FHIR R4 · TXT"] --> P0["Pass 0: ingest.py<br/>Encoding, magic bytes,<br/>symlink, malware & key gate"]
    P0 -->|Rejected| Q["Quarantined<br/>(report.json only — no raw copy)"]
    P0 -->|Accepted| P1["Pass 1: detector.py + schema.py + translit.py<br/>Batch learning across files & scripts"]
    P1 --> P2["Pass 2: linkage.py<br/>Cross-script blocking, Union-Find<br/>& hard merge vetoes"]
    K["RAKSHA_SECRET<br/>(env var only)"] --> P2
    P2 --> P3["Pass 3: privacy.py<br/>Rare ICD-10 counts &<br/>k-anonymity screening"]
    K --> P4["Pass 4: pipeline.py<br/>Redact, DOB suppress, age band,<br/>date shift, scrub keys & filenames"]
    P3 --> P4
    P4 --> O["Release Output<br/>sanitized/ · records.jsonl · report.json"]
```

### Core Design Principles
- **Defense in Depth Across Every Channel:** Identifiers are removed from body text, CSV headers, JSON keys, FHIR R4 `extension` URLs, base64-encoded attachments (decoded → cleaned → re-encoded), and filenames/paths.
- **Clinical Utility First:** Doctor names (`Dr.` / `डॉ.`), `ASHA worker`, presenting complaints (`C/O fever`), past history (`K/C/O`), medical eponyms (`Parkinson's disease`), vitals (`BP 130/75 mmHg`), lab units/ranges, dosages (`650 mg BD x 5 days`, `1-0-1`), and ordinary words (e.g. `postmaster`) are preserved intact.
- **Fail Safe & Deterministic:** Files that cannot be safely decoded or parsed are quarantined with a reason code and SHA-256 hash — never copied out raw. Same input + same `RAKSHA_SECRET` produces byte-identical `sanitized/` and `records.jsonl`; a different secret rotates every pseudonym and date shift.

---

## Multi-Pass Pipeline Breakdown

### Pass 0 — Safe Ingestion & Quarantine (`kavach/ingest.py`)
- **Supported formats:** `.csv`, `.tsv`, `.json`, `.jsonl`, FHIR R4 Bundles/resources, and `.txt`.
- **Encoding detection:** Strict `UTF-8`, `UTF-8-SIG` (BOM), `UTF-16` (BOM and BOM-less heuristic), and legacy `CP1252` (rejecting corrupt binary streams with control bytes).
- **Format-mismatch recovery:** JSON payloads masquerading with a `.csv`/`.tsv` extension are detected and routed to the JSON parser (or quarantined if invalid) so headers cannot leak raw Aadhaar/names.
- **Security quarantine checks (zero raw copy ever written to `sanitized/`):**
  - Symlinks (on the file itself or any parent directory inside the input root)
  - Oversized files (`> max_file_bytes`, default 50 MB) and zero-byte / whitespace-only files
  - Binary magic bytes (`%PDF-`, PNG, JPEG, GIF, ZIP, ELF, PE/MZ, SQLite) and XML (`<?xml`)
  - Antivirus/malware test signatures (`EICAR`)
  - Cryptographic key material (`.key`, `.pem`, `.p12`, `.pfx`, `.aesgcm`, `PRIVATE KEY` headers, key/IV/secret hex or base64 assignments)
  - Deeply nested JSON (`> max_nesting_depth`, default `64`, checked iteratively before `json.loads()` to prevent `RecursionError`)

### Pass 1 — Batch Learning & Schema Classification (`schema.py`, `translit.py`, `detector.py`)
- **Semantic schema mapping (`schema.py`):** Classifies shifted or renamed CSV headers and nested JSON keys (including `FirstName`, `LastName`, `callback`, `name.{first,last,local}`, `contact`, `guardian`, `raised_by`, and FHIR R4 `HumanName`/`identifier`/`telecom`/`address`), while strictly protecting clinical fields (`diagnosis`, `icd`, `loinc`, `panels`, `results`, `unit`, `range`, `hospital`, `facility`, `organization`, `department`).
- **Devanagari ↔ Latin transliteration (`translit.py`):** Pure-Python transliterator converting Devanagari digits (`०-९` → `0-9`), nukta consonants, matras, and halant clusters into normalized Latin + phonetic skeletons so `Mohammad Arif`, `Mohd. Arif`, and `मोहम्मद आरिफ` map together without external packages.
- **Two-pass batch-learned gazetteer (`detector.py`):** Learns patient names, relative names, villages, tehsils, districts, phones, emails, and IDs from structured fields and labelled free text across the **entire batch** before redacting a single byte. Zero hardcoded test names.

### Pass 2 — Conservative Cross-Script Record Linkage (`kavach/linkage.py`)
- **Blocking order:**
  1. Strong government/hospital IDs (`ABHA`, 12-digit `Aadhaar`, `PAN`, and **hospital-prefix-preserving MRNs** — generic labels like `UHID`/`MRN`/`IPD` collapse while distinctive prefixes like `INC-00057` vs `HOSP-00057` stay separate).
  2. Exact 10-digit phones and emails (subject to name/DOB/gender compatibility).
  3. Phonetic cross-script name signatures (including surname-first order), linked **only** when corroborated by matching Aadhaar last-4, relative name, or same district/village + age within ±1 year.
- **Hard merge vetoes (Union-Find cluster checks):**
  - Conflicting DOBs → **never merge** (DOB is used internally here, then suppressed in output).
  - Conflicting gender → **never merge**.
  - Shared family phone with different first names (twins, siblings, parent-child) → **never merge**.
  - Homonyms with conflicting phones **and** conflicting MRNs → **never merge**.
  - Multi-patient dumps/registers (≥ 3 distinct labelled patient names, ≥ 4 MRNs/phones, or ≥ 3 Aadhaar numbers) → **stay unlinked (`"patient": null`)**.
- **Collision-free anchors:** If two distinct clusters share a phone/email token (e.g., twins separated by a name veto), anchor keys are disambiguated deterministically so separate people **never** receive the same `PSN-XXXXXXXX`.

### Pass 3 — Quasi-Identifier & Rare-Disease Defenses (`kavach/privacy.py`)
- **Keyed HMAC-SHA256 pseudonyms & date shifts:** Generated strictly from `RAKSHA_SECRET` using purpose-separated HMAC digests (`psn` and `date-shift`). Shifts are guaranteed non-zero and rotate completely when `RAKSHA_SECRET` changes.
- **Format-preserving date shifting (logically consistent across mixed formats):** Shifts `YYYY-MM-DD`, ISO timestamps, `DD/MM/YYYY`, `MM/DD/YYYY`, `DD-Mon-YYYY`, **2-digit years (`7/3/26`)**, and **yearless ordinal dates (`14th March`)** anchored to the document's full-year date by the **exact same per-patient offset**. Lengths of stay and follow-up intervals remain identical.
- **DOB suppression:** Completely removes birth dates (`[DOB]`) so an exact birth year can never defeat the age band.
- **Age generalization:** 20-year bands (`40-59`) containing the true age, top-coded at `80+`.
- **Location generalization:** Strips house/flat/makan numbers, ward numbers inside addresses, cross streets, mohallas, sub-localities before PINs, landmarks (English + Devanagari `के पास` / `के सामने`), villages (`ग्राम` / `Gram` — strictly boundary-checked so `postmaster` is never corrupted), and tehsils (`तहसील` / `Tehsil`). Keeps **district** and **3-digit PIN prefix (`452***`)**.
- **Rare ICD-10 generalization:** Counts distinct patient clusters per coded ICD-10 diagnosis across the batch. Any diagnosis seen in `≤ rare_condition_max_patients` (default `3`) patients is replaced with its broader **ICD-10 chapter** (code and display text), defeating targeted rare-condition attacks.
- **k-Anonymity screening:** Computes equivalence-class metrics on `(age_band, gender, district)` and records them in `report.json["privacy_metrics"]`.

### Pass 4 — Multi-Channel Redaction & Honest Reporting (`detector.py`, `pipeline.py`)
- **Contextual & obfuscated PII patterns:**
  - Standard and masked IDs: Aadhaar, ABHA, PAN, Insurance/Policy/Claim IDs, labelled unseen MRNs (`UHID: AHC-0099731`, `IP No. IP/26/44817`).
  - Phones: `+91`, `0`-prefixed, chunked/spaced (`0 9812 3007 66`), masked, and **spoken word-form** (`nine eight one two three zero zero seven six seven`).
  - Emails: standard and **obfuscated** (`name (at) example (dot) com`).
  - Multilingual names & relatives: English/Hindi/Hinglish labels (`Pt:`, `Patient Name:`, `मरीज़ का नाम:`, `नामः`), all-caps & double-spaced names, `(First L.)` initials, honorifics (`Mr.`, `Mrs.`, `श्री`, `जी`, `sahab`, `didi`, `bhai`), kinship suffixes (`Bhaiya`, `Chachu`, `Mama`, `Papa`), kinship prefixes (`pt's wife Sunita`, line-wrapped Hindi `ज़ोरावर के भाई\nमहेंद्र`), action cues (`called by`, `witnessed by`), parenthetical roles (`(attendant, bed 12)`), English possessives (`Harish's attendant`), and Hinglish postpositions (`Irfan ka BP`).
  - Secrets & traps: `CANARY-*`, API keys (`sk-`, `AKIA`, `ghp_`), Bearer tokens, JWTs, `password=`/`token=` key-value pairs, credentialed URLs, local Windows/Unix file paths, and prompt-injection text (treated purely as inert data).
- **Hidden channels:**
  - Base64 text attachments decoded, sanitized in place, and re-encoded.
  - PII (including names, phones, and MRNs) scrubbed from filenames/paths, CSV headers, and non-clinical JSON keys (including `First_Last` key shapes).
  - FHIR R4 `extension` URLs checked (`mothers-name`, `patient-name`, `phone`, etc.) to redact `valueString`/`valueCode`/`valueMarkdown`.
- **Consistency & honesty:**
  - Embeds `PSN-XXXXXXXX` inside every exported linked record (`patient_ref` column in CSV, `patient_ref` field in JSON, `Patient.identifier` in FHIR, `Patient-Ref:` header in TXT).
  - Computes real `counts` (`identifiers_detected`, `records_linked`, `records_generalized`), real wall time, and real peak RSS (`resource.getrusage` on Linux/macOS, `K32GetProcessMemoryInfo` on Windows). Prints only aggregate counts to stdout.

---

## Project Layout & `kavach/` Library Reference

```text
ArogyaKavach/
├── raksha.toml                        # Evaluator entry point ([submission])
├── main.py                            # Offline CLI entry point (--input, --output)
├── requirements.txt                   # Zero runtime deps (stdlib only)
├── firewall.py                        # Thin backward-compatible wrapper -> main.py
├── config/
│   └── policy.yaml                    # Configurable privacy thresholds & rules
├── kavach/                            # Reusable offline Python library package
│   ├── __init__.py                    # Exports run_pipeline, redact_text, Policy, load_policy
│   ├── policy.py                      # Policy loader, HMAC-SHA256 helpers, peak RSS
│   ├── ingest.py                      # Safe multi-encoding loader & quarantine gate
│   ├── schema.py                      # Semantic header/key/FHIR classifier
│   ├── translit.py                    # Devanagari -> Latin, digits, phonetic folding
│   ├── detector.py                    # Batch-learning + multilingual/hidden-channel redactor
│   ├── linkage.py                     # Cross-script blocking, Union-Find & merge vetoes
│   ├── privacy.py                     # Date shift, DOB suppress, age band, ICD-10, k-anon
│   └── pipeline.py                    # 4-pass orchestrator & deterministic exporter
├── tests/                             # 24 stdlib unittest checks (0.15s)
│   ├── test_multilingual.py           # EN/HI/Hinglish, meaning traps, Hindi landmarks
│   ├── test_linkage.py                # Cross-script, homonyms, twins, DOB veto, MRN prefixes
│   ├── test_privacy.py                # Age bands, DOB, LOS, ICD-10, determinism & HMAC
│   ├── test_security.py               # Canaries, secrets, EICAR, keys, base64, deep JSON
│   └── test_adversarial_ui_case.py    # Mixed-format dates, spoken phone, wife/brother, postmaster
├── docs/
│   └── ArogyaKavach_Project_Brief.pdf # 2-page Project Brief PDF
├── app.py                             # Optional standalone offline web demo server
├── static/index.html                  # Revamped clinical workbench UI (Light/Dark, Diff, filters)
├── check_leaks.py                     # Terminal leak & clinical-retention audit helper
└── samples/                           # Synthetic sample records (.txt, .json)
```

### Using `kavach` Programmatically

```python
from pathlib import Path
from kavach import run_pipeline, redact_text, load_policy

policy = load_policy()
counts = run_pipeline(Path("input_dir"), Path("output_dir"))

cleaned = redact_text("Pt: Mr. Ramesh Kumar, Mob: 9876543210, Dr. Priya Nair, C/O fever")
```

---

## Privacy vs. Utility Policy

Configured in [config/policy.yaml](config/policy.yaml):

| Parameter | Default | Treatment | Utility Retained | Risk Reduced |
| --- | :---: | --- | --- | --- |
| `age_band_years` | `20` | Band containing true age (`40-59`) | Broad cohort analysis | Widens voter-list equivalence classes |
| `age_top_code` | `80` | Ages `≥ 80` → `80+` | Older-adult grouping | Masks rare centenarian ages |
| `date_shift_max_days` | `180` | Per-patient HMAC shift (never `0`) | Exact LOS & follow-up gaps | Blocks exact-date & global-shift attacks |
| `dob` | `suppress` | Replaced with `[DOB]` | Cohort via age band | Prevents birth year defeating age band |
| `keep_tehsil` | `false` | House, locality, landmark, village, tehsil removed; district + 3-digit PIN kept | District epidemiology | Eliminates village/voter-roll matching |
| `rare_condition_max_patients` | `3` | Generalizes rare ICD-10 codes to chapter | Broad disease category | Neutralizes rare-condition targeted attacks |
| `min_group_size` | `5` | Screening threshold in `report.json` | Transparency | Surfaces small quasi-identifier groups |
| `max_nesting_depth` | `64` | Quarantines excessively nested JSON | Safe ingestion | Prevents stack-overflow DoS |
| `max_file_bytes` | `52428800` | Quarantines files `> 50 MB` | Safe ingestion | Protects 4 GB memory budget |

---

## Sanitized Output Examples

### Example 1 — Multilingual Adversarial Discharge Summary (`.txt`)

<details open>
<summary><b>Before (raw synthetic input)</b></summary>

```text
DISCHARGE SUMMARY
Pt: Mr. ZORAWAR  QUILLFEATHER (Zorawar Q.)   52Y/M
UHID: AHC-0099731 | IP No. IP/26/44817
Mob: +91 98123-00765, alt 0 9812 3007 66
Aadhaar: 739146285504     PAN: ZQKPF4821M
ABHA: 91-4421-7730-6658
Email: zorawar.q (at) example (dot) com
Addr: H.No 7/B, 3rd Cross, opp. Neelkanth Temple,
      Vijay Nagar, Indore 452010
S/o Late Shri Bhavarlal Quillfeather
Ref. by Dr. Ishaan Varkey, Reg. No. MP-55821
DOA: 03-Mar-2026  DOD: 7/3/26   Follow-up: 14th March

Notes: Zorawar ji ko 3 din se bukhar hai. ज़ोरावर के भाई
महेंद्र साथ आए। pt's wife Sunita (ph nine eight one two
three zero zero seven six seven) informed.
Works as head postmaster, Rau
```

</details>

<details open>
<summary><b>After (verbatim output with <code>RAKSHA_SECRET=demo-secret-2026</code>)</b></summary>

```text
Patient-Ref: PSN-06NT0QAM
DISCHARGE SUMMARY
Pt: [NAME]   40-59Y/M
UHID: [MRN] | IP No. [MRN]
Mob: [PHONE], alt [PHONE]
Aadhaar: [AADHAAR]     PAN: [PAN]
ABHA: [ABHA]
Email: [EMAIL]
Addr: [HOUSE], [LOCALITY], [LANDMARK],
      [LOCALITY], Indore 452***
S/o [RELATIVE]
Ref. by Dr. Ishaan Varkey, Reg. No. MP-55821
DOA: 25-Sep-2025  DOD: 29/09/25   Follow-up: 6th October

Notes: [NAME] ji ko 3 din se bukhar hai. [NAME] [NAME] भाई
[RELATIVE] आए। pt's wife [RELATIVE] (ph [PHONE]) informed.
Works as head postmaster, Rau
```

</details>

**What this demonstrates:**
- All-caps + double-spaced patient name, initials, wife (`Sunita`), father (`Bhavarlal`), and line-wrapped Hindi brother (`ज़ोरावर`, `महेंद्र`) are removed.
- Unseen hospital prefix (`AHC-0099731`), chunked phone (`0 9812 3007 66`), spoken-word phone (`nine eight one two...`), and obfuscated email (`(at)` / `(dot)`) are caught.
- **Logical date intervals stay exact:** `03-Mar-2026` → `7/3/26` (+4 days) → `14th March` (+11 days) shifts uniformly to `25-Sep-2025` → `29/09/25` (+4 days) → `6th October` (+11 days).
- `Dr. Ishaan Varkey` and the ordinary word `postmaster` remain untouched.

---

### Example 2 — Structured Lab Report with Phone in Filename (`.json`)

**Input filename:** `samples/7148988804_report_0047.json` → **Output filename:** `sanitized/PHONE_report_0047.json`

```json
{
  "lab": "City Diagnostics",
  "report_type": "Diagnostic report",
  "patient": {
    "name": "[NAME]",
    "age": "20-39",
    "sex": "M",
    "phone": "[PHONE]",
    "hospital_uhid": "[MRN]",
    "patient_ref": "PSN-9EMZDTNN"
  },
  "referred_by": "Dr. Harjeet Bedi",
  "collected": "2026-09-26T09:30:00+05:30",
  "panels": [
    {
      "name": "Routine",
      "results": [
        { "test": "Haemoglobin", "loinc": "718-7", "value": 7.5, "unit": "g/dL", "range": "12.0-16.0" },
        { "test": "Random Blood Sugar", "loinc": "2345-7", "value": 163, "unit": "mg/dL", "range": "70-140" },
        { "test": "Serum Creatinine", "loinc": "2160-0", "value": 1.2, "unit": "mg/dL", "range": "0.6-1.2" },
        { "test": "Total WBC Count", "loinc": "6690-2", "value": 13000, "unit": "/uL", "range": "4000-11000" },
        { "test": "Serum Sodium", "loinc": "2951-2", "value": 133, "unit": "mmol/L", "range": "135-145" }
      ]
    }
  ],
  "remarks": "Sample received from [NAME]'s attendant (S/o [RELATIVE])."
}
```

**Matching `records.jsonl` entry:**
```json
{"file": "sanitized/PHONE_report_0047.json", "loc": "doc", "patient": "PSN-9EMZDTNN"}
```

*Note:* The spelling variant `Harish's` inside `remarks` is redacted automatically alongside `Hareesh Pandey`, while `Dr. Harjeet Bedi`, `panels[0].name: "Routine"`, LOINC codes, lab values, units, and reference ranges survive verbatim. The collection timestamp is shifted consistently from `2026-10-23T09:30:00+05:30`.

---

### Example 3 — `report.json` Format & Quarantine Entries

```json
{
  "schema": "raksha-report/1",
  "files": [
    {
      "input_sha256": "9f2c...",
      "output": "sanitized/PHONE_report_0047.json",
      "status": "sanitized"
    },
    {
      "input_sha256": "51aa...",
      "output": null,
      "status": "quarantined",
      "reason": "unsupported_format"
    }
  ],
  "counts": {
    "files_total": 200,
    "files_sanitized": 194,
    "files_quarantined": 6,
    "records_processed": 818,
    "identifiers_detected": 4170,
    "records_linked": 776,
    "records_generalized": 1011,
    "records_suppressed": 0,
    "records_quarantined": 6
  },
  "privacy_metrics": {
    "clusters_checked": 46,
    "distinct_qi_groups": 33,
    "min_group_size": 5,
    "min_observed_k": 1,
    "below_k_clusters": 46
  },
  "timing": { "seconds": 8.86 },
  "resources": { "peak_rss_mb": 29.42 }
}
```

---

## Verified Results

Measured on the official `Secret-Wards-ToolKit` practice dataset (`200` files, `48` patients, `4` hospitals):

| Metric | Result |
| --- | --- |
| Output contract (`validate_output.py`) | **`CONTRACT OK`** (`194` sanitized, `6` quarantined, `0` raw copies, `818` records) |
| Personal identifiers leaked (content, Devanagari, Hinglish, base64, metadata, keys, headers, renamed filenames) | **`0 / 3,230` (`0.0%`)** |
| Planted canaries leaked | **`0 / 4`** |
| Medical values preserved | **`4,375 / 4,497` (`97.3%`)** *(remaining 2.7% are rare ICD-10 diagnoses generalized to chapters)* |
| Patient linkage (pairwise) | **Precision `1.00`, Recall `0.88`, F0.5 `0.97`, `0` false merges** |
| Repeat-run determinism (`same secret`) | **Byte-identical** `sanitized/` and `records.jsonl` |
| Unlinkability (`different secret`) | **Rotated** pseudonyms and date shifts |
| Runtime & peak memory | **`8.86 s`**, **`29.42 MB` peak RSS** *(limits: 15 min / 4,096 MB)* |
| Automated unit & regression tests (`tests/`) | **`24 / 24` passing** in `0.15 s` |

*(On Windows, `git clone` of `Secret-Wards-ToolKit` converts LF to CRLF inside `dev/input`, which changes `input_sha256` against `truth.json`. On Linux LF checkouts, `check_dev.py` maps renamed filenames directly.)*

---

## Security Design & Breach Assumptions

- **Secret handling:** `RAKSHA_SECRET` is read once from the environment, never printed, never included in exception messages, and never written to outputs or reports.
- **Zero raw leakage:** `report.json` identifies files by byte SHA-256 (never input filenames). Quarantined files are excluded from `sanitized/` and `records.jsonl`. Stdout prints only aggregate counts.
- **Required deployment controls:** Because ArogyaKavach does not implement disk-level encryption at rest, operators must run it on encrypted, access-controlled volumes, inject `RAKSHA_SECRET` from a restricted secret store, isolate runner execution, and purge temporary directories after each release.

---

## Known Limitations

- **Rule + batch-learning detector:** Completely unlabelled novel names lacking contextual cues (no label, honorific, kinship term, action cue, or matching batch entry) can still be missed. Small towns appended bare after occupations (e.g., `postmaster, Rau`) are not stripped without a location label.
- **Conservative linkage trade-off:** Hard merge vetoes prioritize **0 false merges** over recall, so very sparse single-name fragments may stay unlinked (`patient: null`).
- **Binary & scanned documents:** PDFs, images, XML, and encrypted archives are intentionally quarantined by the scored CLI (`main.py`). Text-based PDF extraction/export is available only as an optional feature in the standalone local demo (`app.py`).
- **Not a formal privacy guarantee:** k-anonymity screening counts in `report.json` are a release-time signal, not a cryptographic guarantee against an adversary holding arbitrary external data. Always review sample sanitized outputs when onboarding new hospital formats.

---

## Quick Start, Testing & Local Web UI

### 1. Run the Offline CLI Pipeline
```sh
git clone https://github.com/manjummel/ArogyaKavach.git
cd ArogyaKavach
export RAKSHA_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python3 main.py --input <input_dir> --output <output_dir>
unset RAKSHA_SECRET
```

On Windows PowerShell:
```powershell
$env:RAKSHA_SECRET = "practice"
python main.py --input ..\Secret-Wards-ToolKit\dev\input --output my_output
python ..\Secret-Wards-ToolKit\validate_output.py --input ..\Secret-Wards-ToolKit\dev\input --output my_output
```

### 2. Run the Automated Test Suite (24 Checks)
```powershell
python -m unittest discover -s tests -v
```

### 3. Run the Terminal Leak & Utility Audit
```powershell
python check_leaks.py --input samples --output output
python check_leaks.py --input test_record.txt --output output_test
```

### 4. Launch the Revamped Local Web UI
The standalone offline workbench (`app.py` + `static/index.html`) features **Light & Dark themes**, **Highlighted / Diff / Raw views**, **interactive entity filter pills**, **live metrics** (redacted count, generalized count, elapsed ms, peak RSS), **drag-and-drop upload**, **copyable `PSN-` badge**, `Ctrl+Enter` shortcut, and downloads in Original, structured `.json`, or `.pdf` *(PDF upload/export optionally use `pypdf` and `reportlab`)*.

```powershell
python app.py
# Open http://127.0.0.1:8000
```
