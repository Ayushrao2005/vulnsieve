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
| 2 | **Job 2 scorer + non-LLM baselines** (B0-B3, no LLM code); TEST run once per method, logged | done, see [Phase 2](#phase-2-job-2-scorer-and-non-llm-baselines) |
| 3 | **Job 2 LLM agent**, DEV only. Done so far: Job 1 split frozen 2026-12-11 (before any LLM call), key setup + smoke test, agent built (offline tests), two 5-session DEV pilots per model (p1, p2), **full DEV run with p3** (flash-lite done; gpt-oss comparison running), **p4 built** (offline tests; DEV run next). No TEST run | in progress, see [Phase 3](#phase-3-job-2-llm-agent-in-progress-dev-only) |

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
  The Job 1 split was frozen at the start of Phase 3 (see below).
- 44 pytest tests (parsing edge cases, symbol normalisation, difficulty matching, split, retry logic).
  Phase 1 adds 64 more (108 in total), including guards for the frozen Job 2 split. Phase 2 adds 30 (138 in total). Phase 3 so far adds 163 (301 in total: 300 pass, 1 is skipped on Windows without symlink rights), including guards for the frozen Job 1 split and offline agent tests with a fake LLM (no network).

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

## Job 1 evaluation split (FROZEN)

**Frozen on 2026-12-11, at the start of Phase 3, before any LLM call.** Details and files: [`splits/README.md`](splits/README.md).

```
python -m vulnsieve.split --cutoff 2026-04-01 --dev-source after --alias-dates splits/job1_ghsa_dates.json
```

- **Test** = 237 Job 1 eligible advisories with effective date on/after **2026-04-01**. **Dev** = 60 advisories, also
  from after the cutoff (seed 42), never overlapping the test set. We never tune on the test set.
- **Alias-date rule (handles the Phase 0 "alias-date leak").** A vulnerability can be public as a GitHub advisory
  (GHSA), and so be in a model's training data, before the Go database publishes it. So the effective date is the
  **earliest of the Go `published` date and every GHSA alias's publish date** (fetched once with
  `python -m vulnsieve.alias_dates`, no LLM, saved in `splits/job1_ghsa_dates.json`). The leak is real: at a 2026-07-01
  cutoff, **68 of 234 advisories (29%)** were already public as a GHSA before the cutoff. At 2026-04-01 the rule moves
  **7** advisories (304 → 297). Without the rule, those would have leaked into the test set. CVE dates are not checked
  (we have no offline source for them); 7 of 308 GHSA IDs are not in GitHub's global database and keep their Go date.

**Model knowledge cutoffs (official pages, checked 2026-12-11):**

| Model (free tier) | Knowledge cutoff | Source |
|---|---|---|
| openai/gpt-oss-120b, gpt-oss-20b (Groq) | June 2024 | [gpt-oss paper §2.4](https://arxiv.org/html/2508.10925) |
| Llama 3.3 70B / 3.1 8B (not on our Groq free tier) | December 2023 | [Meta model cards](https://github.com/meta-llama/llama-models/blob/main/models/llama3_3/MODEL_CARD.md) |
| qwen/qwen3.8-27b (Groq) | not published | [HF card](https://huggingface.co/Qwen/Qwen3.8-27B) |
| gemini-3.5-flash-lite, 3.1-flash-lite, 3.6/3.8-flash, 4-hydrogen | **not published** | [Gemini model pages](https://aistudio.google.com/docs/models) |

**Why cutoff 2026-04-01 with dev from after (decided from pool sizes only, never from any model score).**
Options measured with the alias rule: 2026-07-01 with dev from after gives only 106 test (below our 150 minimum);
2026-07-01 with dev from before gives 166 test; **2026-04-01 with dev from after gives 237 test**.
Our Job 1 main model is gpt-oss-120b (cutoff June 2024), and both options are about 2 years after it, so the later
cutoff adds no safety for our model. 2026-04-01 gives a larger test set and a dev set from after the cutoff, so prompt
tuning on dev is memorisation-safe for gpt-oss as well.

> **Warning: Gemini publishes no knowledge cutoffs**, so no cutoff can prove that a Gemini model never saw these
> advisories. **Only gpt-oss Job 1 scores are memorisation-safe.** Any Gemini Job 1 score carries this warning.

`tests/test_job1_split_frozen.py` guards the freeze (no overlap, sizes, every ID's effective date >= cutoff, rebuild
from seed + the committed GHSA file, GHSA file and DB snapshot sha256 unchanged).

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
**First pass done during the build. Human re-check: Pair A verified by Ayush on GitHub on 2026-12-11
(all 5 steps matched); Pairs B and C still pending.**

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

## Phase 2: Job 2 scorer and non-LLM baselines

**Idea: build the scoreboard before the player.** Phase 2 adds (1) one scorer that every future method (these
baselines now, the LLM agent later) is scored with, and (2) simple methods without any LLM that the agent
must beat. Every number below is copied from [`reports/JOB2_BASELINES.md`](reports/JOB2_BASELINES.md), which
`python -m vulnsieve.job2.baselines_report` generates from the saved predictions and the test-run log.

### The task, stated honestly

- **The questions are the alerts a dependency scanner would raise.** A pair exists only because govulncheck
  found the vulnerable module in the repo's dependency graph. We score the 1177 scoreable pairs
  (386 on DEV in 9 repos, 791 on TEST in 22 repos; the other 4 repos have no scoreable pair).
- **Answer:** `called` or `not_called`. **Truth:** govulncheck's label, `called` vs (`required_only` + `imported_only`).
- **Oracle setting.** Every method is *given* the advisory's vulnerable packages and symbols (Job 1 ground truth,
  from the same DB snapshot govulncheck used). So these are Job 2 scores **assuming Job 1 is perfect**. Job 1's
  own mistakes will be measured separately and will lower the real end-to-end score.
- **No leakage.** Methods read only `datasets/job2/tasks.jsonl` (the questions + symbol lists, with every answer
  field removed) and the code. A test fails if a task contains an answer field or if the baseline code mentions
  the labels file or the scan folder.

### The scorer

`python -m vulnsieve.job2.score <predictions.jsonl> --split dev|test`. Predictions are JSONL lines with
`repo, commit_sha, advisory_id, module, prediction ("called"/"not_called"), evidence (optional)`.

- **A pair with no prediction counts as wrong** (a missed alert if the truth is `called`, a false alarm
  otherwise). Coverage is reported too. Duplicates, unknown pairs, wrong commits and bad values are rejected.
- **Metrics:** confusion matrix, precision, recall, F1, **F2**, the number of truly `called` pairs missed (the
  dangerous error), and **% of alerts removed** compared with "alert everything".
- **What F2 means, simply:** F1 treats a missed vulnerability and a false alarm as equally bad. F2 is the same kind
  of score but cares **more about recall**: missing a real `called` vulnerability hurts the score much more than
  raising one extra alert. We use F2 because a missed vulnerability is the worse error. (Formula:
  F2 = 5·P·R / (4·P + R).)
- **Views:** (a) all scoreable pairs; (b) only `imported_only` vs `called` (the hard part: "is the package
  imported?" alone already removes every `required_only`). **Slices:** overall, golang.org/x/net + x/crypto
  excluded (they are 71.6% of pairs), and per module with pair and repo counts (in the report).
- **Uncertainty: bootstrap over repos.** We build 2000 "fake test sets" by drawing repos at random (with
  replacement) and score each one. The middle 95% of those scores is the interval shown as [low, high]. We draw
  **repos, not pairs**, because pairs from one repo are not independent. They share code and dependencies, like many
  answers from the same student. Drawing pairs would pretend we have 791 independent tests and give intervals
  that are too narrow. For two methods we also compute the **difference on the same drawn repos** (paired).

### The baselines (no LLM)

| Method | How it decides `called` | Uses types? | Reachability? |
|---|---|---|---|
| **B0** alert everything | always | no | no |
| **B1** package imported | a vulnerable package is in the linux build (`go list -deps`, same safe env as Phase 1, offline) | no | no |
| **B2** text search | a call `pkg.F(` (or `.M(` for a method) appears in non-test Go files of the build, comments and strings removed. 3 variants, below | no | no |
| **B3** typed call-site search | the type checker resolves some call in the build to a vulnerable function or method | yes | no |

**B2 variants**, chosen on DEV only, by a rule fixed before any result: highest F2 in view (b), tie → fewer missed
`called` pairs. B2a = only the project's own packages; B2b = every package in the build that imports the vulnerable
package (dependencies included); B2c = like B2b, but a method only counts if the file also names its type.

| DEV, view (b) | F2 | Precision | Recall | Missed called |
|---|---|---|---|---|
| B2a (own code only) | 0.221 | 1.000 | 0.185 | 53 / 65 |
| **B2b (whole build) — chosen** | **0.901** | 0.822 | 0.923 | 5 / 65 |
| B2c (whole build, type named) | 0.744 | 0.839 | 0.723 | 18 / 65 |

B2a shows that **most vulnerable calls are not in the project's own code**: they happen inside its dependencies
(project → library → vulnerable function). Only B2b went to TEST.

**What B3 can and cannot see.** B3 (`tools/b3callsites`, a ~200-line Go program using `golang.org/x/tools/go/packages`
and `go/types` from the cached x/tools v0.54.0) loads the linux/no-cgo build and **only type-checks it, it never
builds or runs it**. For every call it asks the type checker "which function is this exactly?":
- **Sees:** `pkg.F(...)`, generic `pkg.F[T](...)`, dot imports, `x.M(...)` on a concrete type (pointer or value
  receiver, promoted methods too), `(*T).M(x)`. A common name like `Close` only counts if `x` really has the
  vulnerable type. Calls inside the vulnerable package itself do not count.
- **Does not see (on purpose):** calls through an **interface** (`r.Read()` where `r` is an `io.Reader`), calls
  through **function values** (`f := pkg.F; f()`, callbacks, func fields), and reflection.
- **Does not check reachability.** A call inside a dependency function that the project never uses still counts.

So B3 separates two questions that govulncheck answers together: **"does a call to the vulnerable function exist
anywhere?"** (B3) and **"can the program's entry points actually reach that call?"** (a call graph: govulncheck,
and later the agent). The gap between B3 and the labels shows how much reachability adds.

### Results

DEV (all methods, used only for choices and debugging), view (a) all scoreable pairs:

| DEV, 386 pairs, 65 called | Precision | Recall | F1 | F2 [95% CI] | Missed called | Alerts removed |
|---|---|---|---|---|---|---|
| B0 alert everything | 0.168 | 1.000 | 0.288 | 0.503 [0.305, 0.611] | 0 | 0.0% |
| B1 package imported | 0.607 | 1.000 | 0.756 | 0.886 [0.757, 0.948] | 0 | 72.3% |
| B2a text, own code | 1.000 | 0.185 | 0.312 | 0.221 [0.078, 0.346] | 53 | 96.9% |
| B2b text, whole build | 0.822 | 0.923 | 0.870 | 0.901 [0.806, 0.933] | 5 | 81.1% |
| B2c text, type named | 0.839 | 0.723 | 0.777 | 0.744 [0.634, 0.833] | 18 | 85.5% |
| B3 typed call sites | 0.829 | 0.892 | 0.859 | 0.879 [0.805, 0.919] | 7 | 81.9% |

**TEST (final; each method run once, on 2026-12-11, at commit `ee97a62`, logged in `results/job2/test_runs.jsonl`):**

| TEST, view (a): 791 pairs, 226 called | Precision | Recall | F1 | F2 [95% CI] | Missed called | Alerts removed |
|---|---|---|---|---|---|---|
| B0 alert everything | 0.286 | 1.000 | 0.444 | 0.667 [0.562, 0.741] | 0 / 226 | 0.0% |
| B1 package imported | 0.673 | 1.000 | 0.804 | **0.911** [0.869, 0.942] | 0 / 226 | 57.5% |
| B2b text, whole build | 0.857 | 0.903 | 0.879 | 0.893 [0.859, 0.923] | 22 / 226 | 69.9% |
| B3 typed call sites | 0.904 | 0.872 | 0.887 | 0.878 [0.849, 0.908] | 29 / 226 | 72.4% |

| TEST, view (b): 336 pairs (imported_only vs called) | Precision | Recall | F2 [95% CI] | Missed called | Alerts removed |
|---|---|---|---|---|---|
| B0 / B1 (same here: every pair is imported) | 0.673 | 1.000 | 0.911 [0.870, 0.942] | 0 / 226 | 0.0% |
| B2b | 0.857 | 0.903 | 0.893 [0.862, 0.924] | 22 / 226 | 29.2% |
| B3 | 0.904 | 0.872 | 0.878 [0.850, 0.909] | 29 / 226 | 35.1% |

With golang.org/x/net and x/crypto excluded (view (a), 236 pairs, 78 called): B1 F2 0.899, B2b 0.907
[0.839, 0.945] missing 4, B3 0.869 missing 9. Per-module tables are in the report.

**What this means:**

1. **"Package imported" (B1) is already a strong baseline.** It removes 57.5% of alerts on TEST and misses no
   `called` pair. That is all the `required_only` noise. It has the best TEST F2 (0.911).
2. **Looking for calls removes more noise, but starts missing real vulnerabilities.** B2b removes 69.9% and B3
   72.4% of alerts, but they miss 22 and 29 of 226 truly `called` pairs. Paired over the same repos, both have a
   lower F2 than B1, but the 95% intervals of the difference include 0 (B2b − B1: −0.018 [−0.062, +0.033];
   B3 − B1: −0.033 [−0.075, +0.019]). So on F2 we **cannot say** they beat B1, or that B1 beats them. The extra
   misses are clear, though (B2b +22 [+10, +36], B3 +29 [+14, +47]).
3. **B3 is more precise, B2b finds more.** B3 has fewer false alarms (precision 0.904 vs 0.857) but misses 7 more
   `called` pairs than B2b (+7 [+2, +13]). B2b's loose `.M(` matching sometimes "finds" interface calls that the
   type checker refuses to resolve, and govulncheck counts some of those as real.
4. **Why they fail (DEV error analysis, [`reports/job2_b2_errors.md`](reports/job2_b2_errors.md)):** 12 of B2b's 13
   DEV false alarms are **real calls** (B3 confirms them) inside dependency code that the project never reaches.
   That's the missing reachability, not common names like `Close`. All 5 misses go through an **interface or a
   function value** (`net/http` → http2's `RoundTripper`, `net.Listener.Accept`, `error.Error`), which neither
   text search nor B3 follows.
5. **The bar for the agent:** to be useful, it must keep B1's near-zero misses while removing much more than
   57.5% of alerts. That means following callers back to entry points (B2b/B3's false alarms) and following
   interfaces and function values (their misses).

**Cost (measured, Windows laptop, no network):** `go list -deps` median 1.8 s per TEST repo (max 25.7 s). B3:
median 6.5 s, max 69.0 s (argocd-autopilot), total 259 s for 22 TEST repos; peak RAM median 773 MB, max 2.4 GB;
0 package load errors. Text search takes seconds. The whole phase runs in about 10 minutes. (The DEV B3
timings in the report come from a second run with a warm Go build cache.)

### Dev/test discipline (how we can show we did not tune on test)

- Every variant choice and every bug fix happened on DEV. TEST was run **once per method**, from a clean git tree:
  `baselines test --final` refuses to run with uncommitted changes, refuses a B2 variant other than the
  one recorded in `results/job2/b2_choice.json`, and refuses a second run of a method unless a reason is given (and
  logged). Each run is logged with its UTC time, git commit and the sha256 of its predictions file. The report
  refuses a predictions file whose hash does not match the log.
- Git history order: code + DEV predictions (`f39cf09`) → B2 choice (`ee97a62`) → TEST run at `ee97a62`.
- **One bug was found and fixed on DEV before the choice:** B3 first skipped a calling package if it was the
  vulnerable package of *any* advisory in the repo (e.g. grpc's `internal/transport` calling x/net/http2). The rule
  is to skip only the target's *own* package. A fixture test now covers this.

### Phase 2 limitations

- **The truth is govulncheck, not runtime reality.** Its `called` label can be a false positive (spot-check: 1 likely
  and 1 unclear out of 5 `called` pairs), so some "false alarms" of B2b/B3 may be correct and precision is a
  pessimistic estimate. Its `imported_only` label can be wrong too (reflection, unusual dispatch).
- **Oracle symbols.** Scores assume Job 1 is solved perfectly.
- **Small and concentrated.** 22 TEST repos; x/net + x/crypto are 70% of TEST pairs (555 of 791). Intervals are wide,
  and per-module numbers with few repos are anecdotes. DEV has only 9 repos with pairs (65 `called`), so the B2
  choice itself is noisy.
- **Linux/amd64, `CGO_ENABLED=0`, non-test files, root module only**, the same as the Phase 1 labels. B1/B2/B3 look
  at exactly the build govulncheck analysed, so they share its blind spots.
- **B2 evidence names one symbol per line.** When a line matches two vulnerable symbols (e.g. `idna.ToASCII` and
  the method `Profile.ToASCII`), the evidence names the first in the list. Predictions are not affected.
- **F2 is our choice.** It weighs missed vulnerabilities more. Under F1, B2b and B3 would rank above B1 on TEST
  (0.879 and 0.887 vs 0.804). Both are reported for every method.

## Phase 3: Job 2 LLM agent (in progress, DEV only)

Phase 3 builds an LLM agent for Job 2 and tunes it on **DEV only**. TEST is never run in this phase (the runner refuses
`--split test`). Everything below is a small **pilot** on DEV, not a result.

### How the agent works (short)

- B1 first: pairs whose vulnerable package is not imported are answered by B1 (no LLM). The agent only sees the
  view-(b) pairs (package imported): 107 DEV pairs in 54 sessions (same repo + module, at most 4 advisories each).
- A code index (`tools/reachindex`, Go SSA from `golang.org/x/tools`) records local facts only: calls, interface
  calls, function values, conversions to interfaces. It does no reachability itself; following chains is the LLM's job.
- The LLM gets a "packet" (every place outside the vulnerable package that calls, may dispatch to, or uses a
  vulnerable symbol) and read-only, sandboxed tools (callers, function_info, implementations, conversions,
  entry_points, read_file, search_code). Repository text is untrusted: it is wrapped in random delimiters and a
  prompt-injection fixture is tested.
- **Fail-safe:** errors, budget stops, invalid JSON, or a `not_called` that code cannot verify all become `called`.
  A `not_called` must give a reason for EVERY packet item (checked by code). `contradicts_index` is an extra
  defence-in-depth layer: a `not_called` is overridden when the index itself shows an entry point calling a
  vulnerable symbol directly (a fooled model can write reasons, but cannot change the index).
- LLM confidence is often poorly calibrated; it is only used to rank answers for the DEV precision-recall curve.

### Models

| Role | Model | Why |
|---|---|---|
| Job 2 main | `gemini-3.5-flash-lite` (Google AI Studio free tier: 15 RPM, 250K TPM, 500 requests/day) | Groq's free tier allows only 200K tokens/day, so a TEST run would take about 20 days. The training cutoff matters less for Job 2: the reachability answer for a repo at a commit was never published. |
| Job 2 comparison (DEV only); Job 1 main in Phase 4 | `openai/gpt-oss-120b` on Groq (30 RPM, 8K TPM, 200K tokens/day) | Published training cutoff (June 2024). |
| Comparison fallback | `qwen/qwen3.8-27b` on Groq | Used only if more than 25% of gpt-oss's p2 pilot sessions fail with an LLM error (rule fixed before the p2 pilot). Not triggered. |

The model version the API reports is logged on every call; a change stops the run. Every pilot call reported the
requested version (no change).

**Comparison subset:** gpt-oss is compared on a seeded sample of 20 of the 84 DEV advisories that form one-advisory
sessions with a packet of at most 2,500 tokens (Groq's 8K tokens-per-minute limit caps each request). These are
**small-packet, likely easier pairs**, so the comparison does not represent the whole DEV set.

### Pilot rule (fixed before the first pilot)

flash-lite stays the main model unless more than 20% of its pilot sessions give invalid JSON at the first try, or
more than 20% of its tool calls are broken (bad JSON arguments or an unknown tool). Pilot accuracy is never used for
any choice. At most 4 DEV prompt versions; each pilot is logged in `results/job2/dev_runs.jsonl`.

### Prompt p1 failed the rule; what changed in p2

**p1 (DEV prompt version 1 of 4):** flash-lite gave invalid JSON at the first try in **2 of 5 sessions (40%)**, so it
**failed** the rule. Why: the model used the advisory's ID (`GO-...`) as the answer key instead of the packet key
(`A1`). Once this happened at the last allowed reply, so there was no reply left to repair it. gpt-oss: 4 of 5
sessions failed because Groq refused the model's own tool call (HTTP 400 `tool_use_failed` / `output_parse_failed`).

**p2 (DEV prompt version 2 of 4)** changed, after deciding that flash-lite stays main only if p2 passes the
**unchanged** rule on a **fresh** pilot (new seed 20261212, sessions disjoint from the p1 pilot):

1. The advisory ID is accepted as another name for its key (parsing only).
2. The answer is asked for at reply 7 of 8, so one reply is always left for a repair.
3. Tools accept both `Name` and `full/package/path.Name`; the tool-error rate is reported as its own metric.
4. The prompt says the model may call several tools in one reply and should batch independent lookups.
5. One short, invented example of a correct evidence chain (entry point first, vulnerable symbol last). If a
   `called` answer's chain fails the code check and a reply is left, one repair turn lists the problems; only the
   evidence is taken from that reply. Chain validity never changes a prediction.
6. Groq 400 tool-call parse errors: retry once; if it fails again, that session switches to a plain-JSON-in-text tool
   protocol (one fix attempt).

### p2 pilot (5 fresh sessions per model; measured by `python -m vulnsieve.agent.evaluate <run_id>`)

| Measure | gemini-3.5-flash-lite | gpt-oss-120b (comparison subset) |
|---|---|---|
| Sessions / advisories | 5 / 9 | 5 / 5 |
| LLM calls (failed) | 38 (0) | 42 (4 failed with Groq HTTP 400, then recovered) |
| **Invalid JSON at first try** | **0%** | 60% (3 of 5) |
| **Broken tool calls** | **0%** | 0% |
| Tool-error rate (wrong name, missing file, ...) | 22.5% (9 of 40) | 3.8% (1 of 26) |
| Tool calls per reply that had tool calls | 1.33 | 1.0 |
| Replies per session (mean / max) | 7.6 / 8 | 7.0 / 8 |
| Input tokens per session (mean) | 50,926 | 24,088 |
| Forced "answer now" (reply 7) | 100% | 80% |
| Older tool results elided to fit | 0% | 20% |
| Sessions ending in an LLM error | 0% | 0% |
| Sessions that switched to the text tool protocol | 0 | 4 of 5 |
| Fallback to `called`, by cause | 0 of 9 | 2 of 5 (invalid_json) |
| `called` chains valid: first try / after repair | 0/6 / 0/6 | 0/1 / 0/1 |
| Evidence steps that failed the check | 7 of 18 (38.9%) | 1 of 2 |
| **Rule result** | **passes** (main model rule) | comparison rule passes (0% < 25%): no switch to qwen |

**flash-lite stays the main model** (it passed the fixed rule with p2). Open problems seen in the pilot, not yet
fixed: flash-lite's evidence chains are never fully valid (mostly line numbers outside the named function); its
remaining tool errors are names that do not exist in the build. gpt-oss's invalid JSON comes from the text tool
protocol: empty replies, and several JSON objects in one reply.

Pilot accuracy (p2, 5 sessions, **not used for any choice**): flash-lite 9 advisories, TP 6, FP 0, FN 3, TN 0;
gpt-oss 5 advisories, TP 3, FP 0, FN 1, TN 1. Missing 3 of 9 `called` pairs is far above the 2%
operating-point limit, but 5 sessions say little; the operating point will be set on the full DEV run.

### Full DEV run with p3 (DEV prompt version 3 of 4)

**p3 changes** (decided after the p2 pilot; category-level, no extra pilot):

1. **Evidence chains are function names only.** Code finds each call site in the index and checks every link
   (static call, interface dispatch, function value). Reason: don't ask the LLM for facts the tools already know.
   In p2, most chain failures were made-up line numbers.
2. `callers` and `function_info` take a list of up to 10 functions per call.
3. Helpful tool errors: an unknown name gets up to 5 close existing names; a type name gets its list of methods.
4. 10 replies and 30 tool calls per session (answer asked at reply 9), because every p2 pilot session hit the
   8-reply cap.
5. Text tool protocol: only the first complete JSON object of a reply is read. gpt-oss gets `reasoning_effort` =
   `medium`. (Groq's API reference says medium is already the default; another Groq page disagrees, so it is set
   explicitly and recorded.)

Version 4 is kept in reserve for after this error analysis.

**Main model, all 54 DEV sessions (107 agent pairs)**, run `dev-p3-gemini-3.5-flash-lite`. Full report:
[`reports/JOB2_AGENT_DEV.md`](reports/JOB2_AGENT_DEV.md) (generated by `python -m vulnsieve.agent.report`).
Pipeline = B1 for every pair, then the agent for the pairs B1 marks `called`. 95% CIs resample repos.

| Method (DEV) | View | TP | FP | FN | TN | Precision | Recall | F2 [95% CI] | Missed called | Alerts removed |
|---|---|---|---|---|---|---|---|---|---|---|
| B1 | (a) all 386 pairs | 65 | 42 | 0 | 279 | 0.607 | 1.000 | 0.886 [0.757, 0.948] | 0 / 65 | 72.3% |
| B2b | (a) | 60 | 13 | 5 | 308 | 0.822 | 0.923 | 0.901 [0.806, 0.933] | 5 / 65 | 81.1% |
| agent, as answered | (a) | 62 | 10 | 3 | 311 | 0.861 | 0.954 | 0.934 [0.895, 0.974] | 3 / 65 | 81.3% |
| agent, operating point (amended rule, t = 0.01) | (a) | 65 | 15 | 0 | 306 | 0.812 | 1.000 | 0.956 [0.927, 0.987] | 0 / 65 | 79.3% |
| agent, original rule (t = 0.05) | (a) | 64 | 15 | 1 | 306 | 0.810 | 0.985 | 0.944 [0.901, 0.987] | 1 / 65 | 79.5% |
| B1 | (b) 107 imported pairs | 65 | 42 | 0 | 0 | 0.607 | 1.000 | 0.886 [0.778, 0.942] | 0 / 65 | 0.0% |
| B2b | (b) | 60 | 13 | 5 | 29 | 0.822 | 0.923 | 0.901 [0.818, 0.932] | 5 / 65 | 31.8% |
| agent, as answered | (b) | 62 | 10 | 3 | 32 | 0.861 | 0.954 | 0.934 [0.896, 0.970] | 3 / 65 | 32.7% |
| agent, operating point (amended rule, t = 0.01) | (b) | 65 | 15 | 0 | 27 | 0.812 | 1.000 | 0.956 [0.928, 0.986] | 0 / 65 | 25.2% |
| agent, original rule (t = 0.05) | (b) | 64 | 15 | 1 | 27 | 0.810 | 0.985 | 0.944 [0.901, 0.986] | 1 / 65 | 26.2% |

**Operating point.** The rule was amended on 2026-12-12, on DEV and before any TEST run.

- **Amended rule:** among thresholds that miss at most 1 of the 65 DEV view-(b) `called` pairs, choose the one with
  the highest F2. Ties go to fewer misses, then to the higher threshold.
- **Original rule (2026-12-11):** remove the most alerts while missing at most 1.
- **Reason for the amendment:** the original rule chose t = 0.05 over t = 0.01, which traded 1 real miss for 1 extra
  removed alert.
- **Result:** the amended rule gives t = 0.01 on P(called): a `not_called` answer only stands if its confidence is
  above 0.99. On DEV that is 0 misses and 25.2% of view-(b) alerts removed.
- Both thresholds are **chosen and measured on the same DEV pairs, so they are optimistic**; only TEST (Phase 4)
  can measure them fairly.
- **The threshold is fragile.** The model used only 6 different confidence values (0.8, 0.85, 0.9, 0.95, 0.99, 1.0),
  so the curve has few points and a small change in how the model states confidence can move many pairs.

**Paired repo bootstrap, view (b)** (A − B on the same resampled repos):

| A vs B | F2 diff [95% CI] | Missed-called diff | Alerts-removed diff [95% CI] |
|---|---|---|---|
| amended point vs B1 | +0.070 [+0.034, +0.175] | 0 | +25.2% [+13.9%, +48.8%] |
| amended point vs B2b | +0.055 [+0.008, +0.159] | −5 | −6.5% [−12.5%, −1.3%] |
| original-rule point vs B2b | +0.043 [−0.017, +0.159] | −4 | −5.6% [−11.7%, −0.8%] |
| as answered vs B2b | +0.033 [−0.023, +0.134] | −2 | +0.9% [−8.2%, +9.4%] |

**Honest reading:**

- **Against B2b, the agent's F2 gain is not significant on DEV.** As answered, and at the original rule's point, the
  interval crosses 0.
- At the amended point the interval is above 0, but that threshold was tuned on these same pairs. This is not
  evidence of a real gain, and only TEST can tell.
- DEV has only 8 repos with view-(b) pairs, so all intervals are wide.
- **Only 22 of 69 `called` evidence chains are valid.** The verdicts are often right, but the cited paths often are
  not.

**Reliability (measured):**

- 54 sessions, 419 LLM calls, 0 failed. The model version was the same on every call.
- Invalid JSON at first try 7.4%; broken tool calls 0%; tool-error rate 1.8% (p2 pilot: 22.5%).
- Forced answer-now at reply 9 in 55.6% of sessions.
- **Fallback to `called`: 2.8% (3 of 107, all invalid JSON)**, below the 30% flag.
- `called` chains valid: 21/69 at the first try, 22/69 after the repair turn.
- Evidence names not in the build: 5 of 396 (1.3%).

**Errors** (hand-written analysis: [`reports/job2_agent_dev_errors.md`](reports/job2_agent_dev_errors.md)):

- All 3 misses are high-confidence `not_called` answers on `golang.org/x/net`, where the real path goes through a
  **standard-library interface** (`io.Reader.Read`, `error.Error`, `http.RoundTripper`). In each, the vulnerable
  type becomes that interface inside the dependency, not in the repository. The fail-safe cannot catch this
  (every item had a reason).
- 9 of 10 false alarms cite a chain that fails the code check (mostly a link that does not exist). One has a
  chain that passes our check but govulncheck disagrees, so a valid chain is evidence, not proof.
- Neither chain validity nor confidence separates false alarms from true `called` answers. Requiring a valid chain
  would miss 38 real `called` pairs. The model used only 6 different confidence values.

### Pre-registered rule: p3 or p4 for TEST (written before the p4 run, 2026-12-12)

p4 (DEV prompt version 4 of 4, the last) replaces p3 for TEST **only if**, on DEV view (b) at its own operating
point (amended rule), **its F2 is higher AND its missed-called count is not higher** than p3's. Otherwise p3 goes to
TEST. p3's reference values: F2 0.956, 0 missed, at t = 0.01. Chain validity is reported but does not decide.

**Comparison with gpt-oss-120b on the 20-advisory subset:** the run is still in progress, limited by Groq's
200K tokens/day. It will be added when it completes. This comparison uses **p3**, also if p4 is selected for TEST.

### p4 (DEV prompt version 4 of 4, the last): what changed and what to expect

Built after the p3 error analysis. All 3 p3 misses went through a standard-library interface, and the type became
that interface inside the dependency, so the packet never showed it. p4 changes:

- **K block.** For each advisory, the packet now lists the interfaces that a vulnerable method's receiver type is
  converted to anywhere in the build (repository, dependencies, standard library, also inside the vulnerable
  package). It is one line per interface (A1-K1 ... A1-K8): the types, the first site and the number of sites. When it
  is true, the line also says "I.M is called through in the build", where M is a vulnerable method of a listed type.
  The order is fixed:
  1. a vulnerable method is called through the interface;
  2. the interface is called through at all;
  3. more sites first.

  At most 8 interfaces are shown, and the rest can be looked up with the tool. These are facts from the code
  index, not reachability.
- **Accountability.** A `not_called` answer must give one short reason per K entry, keyed like the items
  (A1-K1 ...). If one is missing, the code turns the answer into `called` (cause `missing_reason`). The reason for
  this rule: if the model can skip a fact silently, it will, and that is how the 3 misses happened.
- The `conversions` tool takes a list of types.
- **Chain repair may use tools.** It gets one round of tool calls, 2 extra replies, and at most 12 replies per
  session. A verdict change during repair is still ignored by design. So chain repair can only make chains valid.
  **It is not expected to reduce false alarms.**
- One wording change: p1-p3 had the example "type never converted to io.Reader". In p4 it is a neutral phrase,
  because new prompt text should not name interfaces from DEV misses.

Measured before the p4 run (no LLM call; `python -m vulnsieve.agent.packet_size` -> `reports/job2_p4_packet_size.json`,
tokens = characters / 4, 54 DEV sessions):

| | p3 | p4 |
|---|---|---|
| packet tokens, median | 1,048 | 1,204 |
| packet tokens, max | 9,533 | 10,548 |
| increase per session, median (max) | | +156 (+1,907) tokens, +14.9% (+85.7%) |
| system prompt tokens | 1,026 | 1,245 |

36 of 54 sessions get a K block, and 13 have more than 8 interfaces for some advisory. The larger answer format
(K reasons) was checked only with fake-LLM tests: such answers parse, and a missing or blank K reason gives `called`.
The real invalid-JSON rate will only be known after the run.

Offline check, not a result: on the 3 p3 misses, the K block lists the interface each miss went through
(net/http.RoundTripper as K2, error as K1, io.ReadCloser as K3; field `p3_misses_k_block` of the same JSON). This check looks at DEV misses, so p4 is tuned on
DEV. The ordering rule itself is general (it does not name any package).

p4 runs on gemini-3.5-flash-lite only (run_id `dev-p4-gemini-3.5-flash-lite`, logged as version 4). Then the
pre-registered rule above decides between p3 and p4.

### Phase 3 limitations (so far)

- Pilots are tiny (5 sessions); their rates have very wide uncertainty.
- The full DEV run is one run of one prompt version on 107 pairs from 8 repos. The operating point was tuned on
  these same pairs. The p3 changes were made after looking at DEV pilots (DEV is for tuning; TEST is untouched).
- The evidence-chain check uses our own index, which is more permissive than govulncheck's call graph.
- The Groq comparison only covers small-packet pairs (see above).
- Free-tier limits are as shown on the providers' pages on 2026-12-11 (`src/vulnsieve/agent/limits.py`).
- Conversions to the empty interface (`any`, `interface{}`) are not indexed, so neither the K block nor the
  `conversions` tool can show them.
- The K block shows at most 8 interfaces per advisory. The "called through" note uses an exact match of
  interface and method name, so it misses a value that moves from one interface to another (io.ReadCloser ->
  io.Reader). Only the positive fact is stated, never "not called through".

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

# Phase 3 (Job 1 split, frozen 2026-12-11; do not re-run, both commands refuse to overwrite)
# python -m vulnsieve.alias_dates --cutoff 2025-01-01   # GHSA publish dates via `gh` -> splits/job1_ghsa_dates.json
# python -m vulnsieve.split --cutoff 2026-04-01 --dev-source after --alias-dates splits/job1_ghsa_dates.json
# LLM keys: copy .env.example to .env and type your keys there (never commit .env), then:
python -m vulnsieve.llm.smoke   # one tiny call per provider; prints provider, reported model version, OK/FAIL
python -m vulnsieve.agent.index --split dev                       # code indexes for the DEV repos (no LLM)
python -m vulnsieve.agent.run --model gemini-3.5-flash-lite --groups pilot2 --dry-run   # sessions + packet sizes, no LLM
python -m vulnsieve.agent.run --model gemini-3.5-flash-lite --groups pilot2 --run-id <id>  # DEV only; resumes
#   add --prompt-version p3 to resume a p3 run (default p4); the runner refuses a resume with a different prompt
python -m vulnsieve.agent.packet_size                              # p3 vs p4 packet sizes on DEV, no LLM
python -m vulnsieve.agent.evaluate <run_id> [--log --dev-prompt-version-index N]          # measured summary

# Phase 2 (no network: uses the Phase 1 clones + Go module cache; about 10 min in total)
python -m vulnsieve.job2.tasks             # questions without answers -> datasets/job2/tasks.jsonl
python -m vulnsieve.job2.baselines dev     # all methods on DEV -> results/job2/predictions/dev/
python -m vulnsieve.job2.baselines choose  # B2 variant by the fixed DEV rule -> results/job2/b2_choice.json
# (already done, do not re-run: python -m vulnsieve.job2.baselines test --final --method B0 --method B1 --method B2b --method B3)
python -m vulnsieve.job2.baselines_report  # -> reports/JOB2_BASELINES.md, reports/job2_baselines.json
python -m vulnsieve.job2.score results/job2/predictions/dev/B1.jsonl --split dev   # score any predictions file
pytest
```

`vulnsieve.job2.run --build-only` rebuilds the datasets from cached scans without network.

Every network call goes through `vulnsieve/http.py`: timeout, up to 5 attempts with
exponential backoff, retrying only connection errors, HTTP 429 and 5xx.
The zip is treated as untrusted. Members are read in memory and only `ID/GO-*.json` names are accepted.

## Project layout

```
src/vulnsieve/        http.py download.py parse.py difficulty.py split.py report.py alias_dates.py (Phase 3)
src/vulnsieve/llm/    smoke.py (Phase 3: key check)
src/vulnsieve/agent/  index.py tasks.py tools.py llm.py limits.py packet.py prompt.py verify.py agent.py run.py evaluate.py report.py packet_size.py (Phase 3)
tools/reachindex/    the Go code indexer for the agent (go/ssa; local facts only)
src/vulnsieve/job2/   env.py vulndb_local.py selection.py scan.py labels.py run.py report.py split.py spotcheck.py
                      tasks.py score.py gotext.py baselines.py baselines_report.py   (Phase 2)
tools/b3callsites/   the B3 Go program (go/packages + go/types), ~200 lines
tests/                pytest tests; fixtures in tests/fixtures/ (Phase 1: trimmed REAL govulncheck output)
datasets/job2/        candidates.json, repos.jsonl, pairs.jsonl, run_summary.json, tasks.jsonl (committed)
results/job2/        predictions/{dev,test}/*.jsonl, b2_choice.json, test_runs.jsonl (committed)
reports/              generated reports + hand-written job2_spotcheck.md, job2_b2_errors.md (committed)
splits/               Job 2 split (frozen 2026-12-11); Job 1 split + GHSA dates (frozen 2026-12-11)
data/                 gitignored: raw/, processed/, vulndb/, tools/, job2/ (clones, Go caches, raw scans, golist/ and b3/ caches)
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
- **Alias-date leak (handled for GHSA in Phase 3):** a CVE/GHSA may have been public, and possibly in an LLM's
  training data, before its Go entry was published. The frozen Job 1 split uses the earliest of the Go and GHSA
  dates (see [Job 1 split](#job-1-evaluation-split-frozen)). CVE publish dates are still not checked.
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
Phase 2's B3 uses **golang.org/x/tools** (BSD-3-Clause, by the Go team).
The Job 2 dataset references public GitHub repositories by name, tag and commit SHA. It stores labels and
call traces (function names, file paths and line numbers), not the projects' source code.
