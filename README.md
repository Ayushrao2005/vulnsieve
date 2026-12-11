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

## Status

| Phase | What | State |
|---|---|---|
| 0 | Go vuln DB snapshot, data quality, Job 1 difficulty, split tool | done |
| 1 | **Job 2 ground truth**: 35 real Go repos labelled by govulncheck (no LLM code); Job 2 split frozen 2026-12-11 | done, see [Phase 1](#phase-1-job-2-reachability-ground-truth) |
| 2+ | the agent (free-tier Groq or Gemini) | not started |

## Phase 0: data + evaluation design (no LLM code)

Phase 0 produced:

- A one-time, cached download of the official Go vuln DB (`vulndb.zip`, OSV format), with a
  manifest (sha256 + the DB's own `modified` timestamp) so every number can be traced to one snapshot.
- A parser that turns every advisory into a clean record (`data/processed/advisories.jsonl`)
  plus one row per symbol (`symbols.jsonl`). **Nothing is dropped.** Withdrawn, unreviewed and
  whole-package advisories are kept with flags. `job1_eligible` marks the ones usable for Job 1 scoring.
- A data-quality report and a Job 1 difficulty analysis: [`reports/REPORT.md`](reports/REPORT.md)
  (raw numbers in `reports/data_quality.json` and `reports/difficulty.json`).
- A time-based split tool (`vulnsieve.split`) that takes the cutoff as a parameter.
  The Job 1 split itself is **not frozen yet** (see below).
- 44 pytest tests (parsing edge cases, symbol normalisation, difficulty matching, split, retry logic).
  Phase 1 adds 64 more (108 in total), including guards for the frozen Job 2 split.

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

## Job 1 evaluation split plan (not frozen yet)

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

## Phase 1: Job 2 reachability ground truth

**Question:** for a real project at a real commit, which vulnerability alerts point at code the
project actually reaches? We let the official tool **govulncheck** answer this for 35 open-source Go
projects, giving one label per (project @ commit, advisory, module):

| Label | Meaning |
|---|---|
| `required_only` | the module is in the dependency graph, but the vulnerable **package** is never imported |
| `imported_only` | the package is imported, but no vulnerable **function** is reachable |
| `called` | a vulnerable function is reachable from the project's code. govulncheck's call trace is saved as evidence |

Every number below is copied from [`reports/JOB2_REPORT.md`](reports/JOB2_REPORT.md), which
`python -m vulnsieve.job2.report` generates from `datasets/job2/`.

### How the repos were chosen (no hand-picking)

1. **One fixed GitHub search** (`language:Go`, 1000-30000 stars, not archived/fork/mirror/template,
   created before 2022, pushed since 2024, size ≤ 100 MB) → **2068 candidates**, saved in
   `datasets/job2/candidates.json` with the date they were listed.
2. Sort by name, **shuffle with seed 42**, walk the list. A repo must have a stable GitHub release published
   2022-01-01..2023-12-31 (we take the **latest** one) and a `go.mod` at the root at that commit.
   Older releases mean older dependencies, so more vulnerable modules.
3. **Stop rule fixed in advance:** stop at 35 successful scans or 70 draws, whichever comes first.
   Result: **35 ok after 68 draws** (22 skipped, 11 scans failed). Every draw, including skips and
   failures, is logged with its reason in `datasets/job2/repos.jsonl`.
4. We record the **commit SHA** the release points to (annotated tags are followed to the commit),
   and check that the clone's HEAD matches it.

### How a repo is scanned

- **govulncheck v1.11.0, pinned** (installed into `data/tools/bin/`; the run refuses any other version), Go 1.27.5.
- **Same DB snapshot as Phase 0:** `data/raw/vulndb.zip` is checked against its sha256 and extracted safely
  (only the 4892 expected file names; no `..`, absolute paths, symlinks or oversized files) to `data/vulndb/`, then
  used with `-db file:///...`. govulncheck itself reports `db_last_modified 2026-12-04T21:12:45Z`, the same as Phase 0.
- `govulncheck -format json ./...`. The label of a pair is the **highest** level among its findings
  (module < package < function). JSON mode already includes the full call trace.
- **Third-party advisories only.** Stdlib findings depend on the Go toolchain that *runs the analysis*
  (here go1.27.5), not on the project, so they are dropped and counted. In this run: **0**, because no
  advisory in our snapshot affects go1.27.5.
- **Cached and resumable:** one folder per (repo, commit) with the raw output and a `meta.json` written last.
  A re-run skips finished scans. Failures are cached too, except **network errors, which are always
  retried** (one scan failed because our own internet dropped, see below).

**How govulncheck chooses entry points** (read in its source, `internal/vulncheck/entries.go`, v1.11.0):
in a `main` package, only `main` and `init`. In **every other package matched by `./...`**, all
exported functions and methods (plus `init`). This also applies to the non-main packages inside an app.
So `called` means "reachable from `main` **or from any exported function** of the repo". The call graph
is built with CHA and then refined twice with VTA (`internal/vulncheck/utils.go`). Both are type-based
guesses about which function an interface or function-value call can reach.

### Safety for untrusted repos

We only **read and type-check** other people's code. The only programs that touch a clone are
`git clone` and `govulncheck` (plus `go list`, which loads packages the same way, to find `main` packages).
We never run `go build`, `go test`, `go generate` or project scripts. The scan environment
(`src/vulnsieve/job2/env.py`) removes the user's own `GO*`/`CGO_*`/`GIT_*` variables, then sets:

| Setting | Protects against |
|---|---|
| `CGO_ENABLED=0` | running a C compiler with flags the repo controls (`#cgo` lines) |
| `GOTOOLCHAIN=local` | a `toolchain` line in go.mod making Go download and run another Go version |
| `GOFLAGS=-mod=readonly` | Go editing go.mod/go.sum or quietly picking other dependency versions. A missing checksum is a failure instead |
| `GOPROXY=https://proxy.golang.org` (no `direct`), `GOVCS=*:off` | Go running git/hg/svn against servers named in the repo. Modules come only from the official proxy |
| `GOSUMDB=sum.golang.org`, `GONOSUMDB`/`GOPRIVATE`/`GOINSECURE` empty | unverified module downloads |
| `GOWORK=off`, `GOENV=off` | a `go.work` file in the repo, or personal Go settings, changing the result |
| `GOOS=linux GOARCH=amd64` | (correctness, not safety) on Windows Go would otherwise skip Linux-only files |

Git: shallow clone of the tag, no submodules, `core.symlinks=false`, `protocol.file.allow=never`, no LFS.
Clones live in `data/job2/repos/` (gitignored, outside `src/`). After each scan we check `git status`:
**all 46 scanned clones were unmodified right after their scan.** (Later, Windows Defender deleted one
exploit-code file, `conf/linux_kernel_exploit.go`, from the `cdk-team/CDK` clone. That was the antivirus, not our tools.) Go's module cache and build cache live in `data/job2/`
too, not in your home folder.

### Results

| | Count |
|---|---|
| Candidates / draws / scans attempted | 2068 / 68 / 46 |
| Scans ok / failed (failure rate) | **35 / 11 (23.9%)** |
| Repos kind: app / library | 29 / 6 |
| (repo, advisory, module) pairs | **1307** |
| Scoreable pairs (advisory has a symbol list for this module) | **1177** |
| Unique advisories / modules in scoreable pairs | 173 / 56 |

**Label counts, scoreable pairs.** (a) is everything. (b) keeps only pairs where the vulnerable package is
imported. (b) is the real Job 2 challenge, because "is the package imported?" alone already solves
`required_only`.

| | required_only | imported_only | called | total |
|---|---|---|---|---|
| (a) all scoreable | 734 (62.4%) | 152 (12.9%) | 291 (24.7%) | 1177 |
| (b) package imported | | 152 (34.3%) | 291 (65.7%) | 443 |

**Headline noise stat: only 24.7% of scoreable third-party alerts are `called`.** The other 75.3% are alerts
a plain dependency scanner would raise although govulncheck finds no path to a vulnerable function.
Of the 35 repos, 25 have at least one `called` pair, 23 have at least one `imported_only` pair, and 4 have
no scoreable pair at all. Call traces for `called` pairs are 2 to 30 frames long (median 6).

**By repo kind** (`app` = at least one `main` package under `./...`; `library` = none):

| Kind | Repos | required_only | imported_only | called |
|---|---|---|---|---|
| app | 29 | 695 | 138 | 290 |
| library | 6 | 39 | 14 | 1 |

Only 6 repos are libraries by this rule, because many "libraries" ship a small tool or example with a
`main` package (e.g. grule-rule-engine has `editor/cmd`). Library numbers are too small to compare.

**Why some pairs are not scoreable.** If an advisory has no symbol list for a module (`whole_package` or
`whole_module`), govulncheck treats **every** function as vulnerable, including each package's `init`,
which runs as soon as the package is imported. So for these, "imported" means "called". The data confirms
this: of 130 such pairs, **0** are `imported_only` (107 `called`, 23 `required_only`). They stay in the
dataset with `label_basis` set, but are excluded from scoring. (One whole-module pair had 2650 "vulnerable"
call traces, one per function in the module. For non-scoreable pairs, `pairs.jsonl` therefore stores only
the count, and the raw output stays in the gitignored scan cache.)

**Concentration (flagged).** Two modules dominate: **golang.org/x/net is 42.1%** and
**golang.org/x/crypto 29.6%** of scoreable pairs (both above our 25% flag). No single advisory is above 10%
(the largest, GO-2026-5024, is 2.3% and appears in 27 repos). 99 of the 173 advisories were published in 2026.
Scores on this dataset will mostly measure how well an agent handles x/net and x/crypto.

**Failures (not dropped).** 11 of 46 attempted scans failed:

| Reason | Scans | Notes |
|---|---|---|
| `load_type_error` | 6 | 5 of these show **cgo evidence**: the missing code lives in files with `import "C"`, e.g. SQLite, OpenGL, libgit2, BLAS bindings |
| `dep_incompatible_with_new_go` | 3 | old dependencies that newer Go rejects: old `golang.org/x/tools` (2 repos), `godeltaprof` linking into removed runtime internals (1) |
| `missing_go_sum_entry` | 1 | go.sum incomplete at that tag. `-mod=readonly` refuses to fix it |
| `blocked_by_antivirus` | 1 | Windows Defender quarantined an exploit-code file in `cdk-team/CDK` (a container pentest tool). Nothing was run |

One more scan (`botlabs-gg/yagpdb`) first failed because **our internet connection dropped** during module
download. That says nothing about the repo, so network errors are classified as such and always retried. It then scanned fine.
Because of this, the 35th success came at draw 68 instead of 69. That is the stop rule applied correctly.

**Cost (measured on a Windows laptop, 16 GB RAM):** scan time median 40 s, max 491 s, total about 58 min
for 46 scans. Peak RAM of govulncheck plus its child processes: median 1.2 GB, **max 6.3 GB**
(argocd-autopilot). Shallow clones 426 MB in total. Go module cache at the end: **9.8 GB** (in `data/job2/gomodcache`).

### Label spot-check (manual, 10 pairs)

Picked with a seed (5 `called`, 5 `imported_only`). Full notes: [`reports/job2_spotcheck.md`](reports/job2_spotcheck.md).
**8 agree, 1 unclear, 1 disagree.** All 5 `imported_only` labels held up. The problems are on the `called` side:

- In 3 of 5 `called` pairs, the trace govulncheck **shows** goes through a step that cannot happen at
  runtime (a `sync.Pool`'s `New` function, an `io.Reader` interface call, a cobra subcommand chosen by
  runtime arguments). govulncheck keeps one shortest trace per symbol, so a false short path can hide a
  true longer one. **When we later compare the agent's call path with govulncheck's, a mismatch is not
  automatically the agent's mistake.**
- One `called` label (argocd-autopilot, golang-jwt) is very likely a false positive in practice.
- One correct `called` label is true only because of `CGO_ENABLED=0` (pebble picks a different zstd
  library with cgo on).

The spot-check file ends with a step-by-step guide to re-check 3 pairs on GitHub at the exact commit.
**First pass done during the build; human re-check pending.**

### Job 2 dev/test split (FROZEN)

**Job 2 split frozen on 2026-12-11, before any model or baseline was run.** Files: `splits/job2_dev_repos.txt`,
`splits/job2_test_repos.txt`, `splits/job2_split_meta.json` (see [`splits/README.md`](splits/README.md)).

Group split **by repo**, so no repo appears in both. Pairs from one repo share code and modules, and tuning on
them would leak test answers. 10 dev / 25 test repos, seed 42 (`python -m vulnsieve.job2.split --freeze`):

| Side | Repos | required_only | imported_only | called |
|---|---|---|---|---|
| dev | 10 | 279 | 42 | 65 |
| test | 25 | 455 | 110 | 226 |

Dev repos: ClickHouse/clickhouse-go, go-playground/webhooks, gorse-io/gorse, Masterminds/sprig, mudler/edgevpn,
OT-CONTAINER-KIT/redis-operator, qor/qor, rapidloop/pgmetrics, shadowsocks/v2ray-plugin, temporalio/sdk-go.
The meta file stores the sha256 of `pairs.jsonl` and `repos.jsonl`. `tests/test_job2_split_frozen.py` fails if a
repo is in both sides or if the dataset's label counts change after the freeze.

### Plan for Phase 2 scoring (decided now, before any results)

golang.org/x/net and golang.org/x/crypto together are **71.6% of scoreable pairs**. One aggregate score would
mostly measure those two modules. So every Job 2 score will be reported:

1. overall (all scoreable pairs);
2. **per module** (with the number of pairs per module, so small modules are not over-read);
3. **with golang.org/x/net and golang.org/x/crypto excluded.**

Each also comes in the two views from the results above: (a) all scoreable pairs, and (b) imported_only vs called only.

### Phase 1 limitations

- **Labels are govulncheck's static analysis, not proof of exploitability.** `called` means "a path may
  exist". Interface and function-value calls are over-approximated (spot-check: 1 likely false positive and
  3 false displayed traces among 5 `called` pairs). `imported_only` can also be wrong if code is reached
  through reflection or `unsafe` tricks the analysis cannot see.
- **`CGO_ENABLED=0` biases the sample towards pure-Go projects.** 5 of the 11 failed scans show cgo evidence,
  and those projects (databases, graphics, git bindings) are missing. In successful scans, some labels describe
  the no-cgo build, which can differ from the build people really ship (spot-check pair 1).
- **Linux/amd64 only.** Code behind other build tags (windows, darwin, arm, custom tags) is not analysed.
- **Test files excluded** (govulncheck default). Labels describe production code only.
- **"Called" includes exported functions of every package** (see entry points above), not only paths from `main`.
- **Root module only.** Repos with several `go.mod` files are analysed only at the root.
- **Old repos, new Go.** We analyse 2022-2023 code with Go 1.27.5. 3 scans failed for this reason. Successful
  scans may still differ slightly from what the Go version of that time would have computed.
- **Concentration:** x/net + x/crypto make up 71.6% of scoreable pairs (843 of 1177).
- **One DB snapshot** (2026-12-04): advisories published after the repos' release dates are included on purpose
  (the code was vulnerable either way), but labels will change with a newer snapshot.
- **GitHub search changes over time.** The candidate list is saved with its date, so the sample can be redrawn
  from the file, but the same search today would return a slightly different list.
- **Small spot-check.** 10 pairs give observations, not error rates.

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

# Phase 1 (needs Go and the GitHub CLI `gh`, logged in; about 1 hour, ~10 GB of Go module cache)
python -m vulnsieve.job2.env --install   # pinned govulncheck v1.11.0 -> data/tools/bin/
python -m vulnsieve.job2.vulndb_local    # safe-extract the Phase 0 DB snapshot -> data/vulndb/
python -m vulnsieve.job2.run             # select + clone + scan; resumable -> datasets/job2/
python -m vulnsieve.job2.report          # -> reports/JOB2_REPORT.md, reports/job2.json
python -m vulnsieve.job2.spotcheck       # seeded sample -> reports/job2_spotcheck_sample.md
# (already done, do not re-run: python -m vulnsieve.job2.split --freeze  -> splits/job2_*)
pytest
```

`vulnsieve.job2.run --build-only` rebuilds the datasets from cached scans without network.

Every network call goes through `vulnsieve/http.py`: timeout, up to 5 attempts with
exponential backoff, retrying only connection errors, HTTP 429 and 5xx.
The zip is treated as untrusted. Members are read in memory and only `ID/GO-*.json` names are accepted.

## Project layout

```
src/vulnsieve/        http.py download.py parse.py difficulty.py split.py report.py
src/vulnsieve/job2/   env.py vulndb_local.py selection.py scan.py labels.py run.py report.py split.py spotcheck.py
tests/                pytest tests; fixtures in tests/fixtures/ (Phase 1: trimmed REAL govulncheck output)
datasets/job2/        candidates.json, repos.jsonl, pairs.jsonl, run_summary.json (committed)
reports/              generated reports + hand-written job2_spotcheck.md (committed)
splits/               Job 2 split (frozen 2026-12-11); Job 1 split comes in Phase 3
data/                 gitignored: raw/, processed/, vulndb/, tools/, job2/ (clones, Go caches, raw scans)
```

## Phase 0 limitations (honest list)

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

Phase 1 uses **govulncheck** (`golang.org/x/vuln`, BSD-3-Clause, by the Go team) as the labelling tool.
The Job 2 dataset references public GitHub repositories by name, tag and commit SHA. It stores labels and
call traces (function names, file paths and line numbers), not the projects' source code.
