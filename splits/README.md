# splits/

## Job 2 (reachability): FROZEN

**Job 2 split frozen on 2026-12-11 (2026-12-11T13:37:16Z), before any model or baseline was run.**

Written once by `python -m vulnsieve.job2.split --freeze`, which refuses to overwrite an existing freeze.

| File | Content |
|---|---|
| `job2_dev_repos.txt` | 10 dev repos, one per line |
| `job2_test_repos.txt` | 25 test repos, one per line |
| `job2_split_meta.json` | seed (42), method, label counts per side, sha256 of `datasets/job2/pairs.jsonl` and `repos.jsonl`, DB snapshot, govulncheck and Go versions, freeze time |

The split is **by repo** (a group split). All pairs of one repo are on the same side, because pairs from the
same repo share code, call paths and modules. Tuning on some of them would leak answers for the others.

Scoreable label counts at freeze time:

| Side | Repos | required_only | imported_only | called |
|---|---|---|---|---|
| dev | 10 | 279 | 42 | 65 |
| test | 25 | 455 | 110 | 226 |

`tests/test_job2_split_frozen.py` fails if a repo is in both files, if the files no longer match the seed, or if
`pairs.jsonl` / `repos.jsonl` changed after the freeze (label counts or sha256). If it fails, find out what changed.
Do not edit the numbers to make it pass.

Rules: tune prompts and baselines only on dev. Run on test only for final, reported scores.

## Job 1 (vulnerable symbols): FROZEN

**Job 1 split frozen on 2026-12-11, at the start of Phase 3, before any LLM call.** Cutoff **2026-04-01**,
dev taken from **after** the cutoff, seed 42, with the alias-date rule:

```
python -m vulnsieve.alias_dates --cutoff 2025-01-01      # GHSA publish dates -> job1_ghsa_dates.json (no LLM)
python -m vulnsieve.split --cutoff 2026-04-01 --dev-source after --alias-dates splits/job1_ghsa_dates.json
```

| File | Content |
|---|---|
| `dev_ids.txt` | 60 dev advisories (for prompt tuning), all with effective date on/after the cutoff |
| `test_ids.txt` | 237 test advisories, effective date on/after the cutoff |
| `split_meta.json` | cutoff, seed, sizes, alias rule, the 7 IDs moved by it, sha256 of the GHSA file, DB snapshot (sha256 + `db_modified`) |
| `job1_ghsa_dates.json` | GitHub publish date of each GHSA alias (308 IDs; 7 not in GitHub's global database, those keep their Go date) |

**Alias-date rule.** A vulnerability can be public as a GitHub advisory (GHSA), and so be in a model's training
data, before its Go database entry is published. So an advisory's **effective date = earliest of its Go
`published` date and every GHSA alias's publish date**. This matters: at a 2026-07-01 cutoff, **68 of 234
advisories (29%)** were already public as a GHSA before the cutoff. At the chosen 2026-04-01 cutoff the rule moves
**7** (304 → 297 in the pool). Without the rule, those would have leaked into the test set.

**Why 2026-04-01 with dev from after (decided from pool sizes only, never from any model score):**

| Option | Test | Dev | Dev after the cutoff? |
|---|---|---|---|
| 2026-07-01, dev after | 106 (below the 150 minimum) | 60 | yes |
| 2026-07-01, dev before | 166 | 60 | no |
| **2026-04-01, dev after (chosen)** | **237** | **60** | **yes** |

- Our Job 1 main model is **openai/gpt-oss-120b**, knowledge cutoff **June 2024** ([gpt-oss paper, §2.4](https://arxiv.org/html/2508.10925)).
  Both options are about 2 years after it, so the later cutoff adds no safety for our model.
- **Gemini publishes no knowledge cutoffs** for its current models, so *no* cutoff can prove safety for Gemini.
  **Only gpt-oss Job 1 scores are memorisation-safe; any Gemini Job 1 score carries this warning.**
- 2026-04-01 gives a larger test set (237 vs 166) and a dev set from after the cutoff, so prompt tuning on dev
  is memorisation-safe for gpt-oss too.

Guards: `tests/test_job1_split_frozen.py` checks no overlap, sizes vs meta, every dev/test ID's effective date
>= cutoff, rebuild from seed + the committed GHSA file, and that the GHSA file and DB snapshot sha256 are unchanged.
`vulnsieve.split` refuses to overwrite an existing split (or to freeze one with fewer than 150 test advisories), and
`vulnsieve.alias_dates` refuses to rewrite the GHSA file once the split depends on it.
