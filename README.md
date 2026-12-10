# VulnSieve

**Goal:** cut vulnerability-alert noise. Dependency scanners flag every vulnerable
package you depend on. But many alerts don't matter, because your code never calls
the vulnerable function. VulnSieve will be an AI agent that does two jobs:

1. **Job 1:** read a security advisory and find the vulnerable functions (symbols).
2. **Job 2:** explore a project's code with read-only tools and decide whether those
   functions are actually reachable, with the call path as evidence.

**Why Go first:** Go is our measurement lab. The [Go vulnerability database](https://pkg.go.dev/vuln/)
lists the exact vulnerable symbols for each advisory, which gives ground truth for Job 1.
`govulncheck` gives reachability labels, which gives ground truth for Job 2. Later we apply
the agent to Python, where no such tool exists.

## Status: Phase 0 (data + evaluation design, no LLM code)

Phase 0 produced:

- A one-time, cached download of the official Go vuln DB (`vulndb.zip`, OSV format), with a
  manifest (sha256 + the DB's own `modified` timestamp) so every number can be traced to one snapshot.
- A parser that turns every advisory into a clean record (`data/processed/advisories.jsonl`)
  plus one row per symbol (`symbols.jsonl`). **Nothing is dropped.** Withdrawn, unreviewed and
  whole-package advisories are kept with flags. `job1_eligible` marks the ones usable for Job 1 scoring.
- A data-quality report and a Job 1 difficulty analysis: [`reports/REPORT.md`](reports/REPORT.md)
  (raw numbers in `reports/data_quality.json` and `reports/difficulty.json`).
- A time-based split tool (`vulnsieve.split`) that takes the cutoff as a parameter.
  The split itself is **not frozen yet** (see below).
- 44 pytest tests (parsing edge cases, symbol normalisation, difficulty matching, split, retry logic).

## Key numbers

All numbers below are copied from `reports/REPORT.md`, which `python -m vulnsieve.report`
generates. Snapshot: DB modified `2026-12-04T21:12:45Z`, downloaded `2026-12-10`.

| Metric | Count |
|---|---|
| Total advisories | 4889 |
| Reviewed / unreviewed | 1303 / 3586 |
| Withdrawn | 20 |
| With at least one symbol | 1084 |
| No package info at all | 3712 (3498 of them unreviewed) |
| Whole package affected (packages listed, no symbols) | 93 |
| Partial (some packages with symbols, some without) | 12 |
| Stdlib / third-party / mixed | 206 / 4662 / 21 |
| With goos/goarch restriction | 35 |
| **Job 1 eligible** (reviewed, not withdrawn, all packages have symbols) | **977** |
| Symbols per eligible advisory: median / mean / max | 4 / 15.69 / 680 |

Published by year (all / Job 1 eligible): 2021: 101/96, 2022: 192/179, 2023: 140/122,
2024: 1310/145, 2025: 743/85, 2026 (to Dec 4): 2403/350.

### Is Job 1 trivial? No.

We checked whether each vulnerable symbol is literally named in the advisory's summary + details.
"Exact" means the full name appears as a whole word. `Reader.Read`, `(*Reader).Read` and
`bufio.(*Reader).Read` all count as the same symbol.

| 977 Job 1 eligible advisories | Case-sensitive (main) | Case-insensitive |
|---|---|---|
| easy (every symbol named exactly) | 63 (6.4%) | 66 (6.8%) |
| mixed | 238 (24.4%) | 375 (38.4%) |
| hard (no symbol named, not even partly) | 676 (69.2%) | 536 (54.9%) |
| at least one symbol named exactly | 171 (17.5%) | 200 (20.5%) |

At symbol level, only 201 of 14,049 (1.4%) are named exactly. Stdlib advisories are easier
(15.0% easy) than third-party ones (4.7% easy). So Job 1 is mostly *not* copying names from
the text. The agent will usually need the fix commit or the source code to find the symbols.

### Back-fill check

744 advisories (15.2%) have a `published` year different from the year in their GO ID.
740 were published later than their ID year, for example 385 `GO-2022-*` and 261 `GO-2023-*`
IDs were published in 2024 (e.g. `GO-2022-0449`, published 2024-08-21). So `published` is the
date the entry entered this database, which is not always the date the bug became public.

## Evaluation split plan (not frozen in Phase 0)

- **Test set** = Job 1 eligible advisories published on or after a cutoff date. The cutoff must
  be after the training cutoff of the LLMs we use (free-tier Groq or Gemini, chosen in Phase 3),
  so the model cannot have memorised the answers.
- **Dev set** = 60 advisories for prompt tuning, never overlapping the test set. We never tune on the test set.
- **We will freeze the final split at the start of Phase 3, before any LLM call**, using
  `python -m vulnsieve.split --cutoff YYYY-MM-DD` (see [`splits/README.md`](splits/README.md)).

Candidate cutoffs (Job 1 eligible counts, from the report):

| Cutoff | Test pool (on/after) | Dev pool (before) | Dev pool, last 365 days | After-pool >= 210? |
|---|---|---|---|---|
| 2024-07-01 | 489 | 488 | 152 | yes |
| 2025-01-01 | 435 | 542 | 145 | yes |
| 2025-07-01 | 392 | 585 | 97 | yes |
| 2026-01-01 | 350 | 627 | 85 | yes |
| 2026-04-01 | 304 | 673 | 109 | yes |

**Caution about the dev set:** by default the dev set comes from *before* the cutoff. The model
may have seen those advisories in training, so **dev scores may be optimistic**. For every
candidate cutoff the after-cutoff pool has at least 210 advisories (150 test + 60 dev). So we
*can* take the dev set from after the cutoff instead (`--dev-source after`) and still keep at least 150 test advisories.

## How to run

Windows / Python 3.11:

```
py -3.11 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .

python -m vulnsieve.download     # once; cached in data/raw/ (use --refresh for a new snapshot)
python -m vulnsieve.parse        # -> data/processed/*.jsonl
python -m vulnsieve.report       # -> reports/
pytest
```

Every network call goes through `vulnsieve/http.py`: timeout, up to 5 attempts with
exponential backoff, retrying only connection errors, HTTP 429 and 5xx.
The zip is treated as untrusted. Members are read in memory and only `ID/GO-*.json` names are accepted.

## Project layout

```
src/vulnsieve/   http.py download.py parse.py difficulty.py split.py report.py
tests/           pytest tests + synthetic fixtures (tests/fixtures/*.json)
reports/         generated report (committed)
splits/          empty until Phase 3
data/raw/, data/processed/   gitignored; rebuild with the commands above
```

## Limitations (honest list)

- **Job 1 is evaluated only on reviewed advisories.** 73.3% of the DB is unreviewed, and almost all
  unreviewed entries (3498 of 3586) have no package/symbol info. Reviewed advisories may be written
  differently from unreviewed ones, so results may not carry over to all advisories.
- **The symbol lists probably include more than the "root" vulnerable function.** Some advisories
  list hundreds of symbols (max 680). We believe the Go team's tooling also lists exported functions
  that lead to the vulnerable code, which would partly explain the high "hard" rate. We have not
  verified this per advisory. This matters for how Job 1 should be scored (Phase 2 decision).
- **The difficulty check is a text heuristic.** Short names like `Get` or `Write` can match ordinary
  words (overcounting "exact"). Methods named without their type count only as "partial". We only search
  summary + details, not references or fix commits. Symbol-level percentages are dominated by
  advisories with very many symbols.
- **Dates:** `published` is when the entry entered the Go DB. Back-filled entries (744) make
  "published" later than disclosure for some advisories.
- **Alias-date leak (not handled yet):** a CVE/GHSA may have been public, and possibly in an LLM's
  training data, before its Go entry was published. A post-cutoff `published` date does not fully
  guarantee the model never saw the vulnerability. We will handle this in Phase 3, for example by using
  the earliest date across aliases.
- **One snapshot.** The DB changes over time, and entries are modified, added and withdrawn. Numbers are
  tied to the snapshot above. 2026 is a partial year (up to Dec 4).
- **Test fixtures are synthetic** (hand-written in the real format), not copies of real advisories.

## Credits and license of the data

Vulnerability data comes from the **Go Vulnerability Database** by the Go team, licensed under
**[CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/)**.
See <https://go.dev/security/vuln/database> for details. Source used: <https://vuln.go.dev/vulndb.zip>.
VulnSieve does not redistribute the raw database (`data/` is gitignored). The committed reports
contain only counts, advisory IDs and symbol labels derived from it.
