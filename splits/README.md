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

## Job 1 (vulnerable symbols): NOT frozen yet

The final cutoff will be chosen, and the split frozen here, at the start of Phase 3,
before any LLM call, once the models (free-tier Groq or Gemini) and their training
cutoffs are known. Freeze it with:

```
python -m vulnsieve.split --cutoff YYYY-MM-DD            # dev from before the cutoff
python -m vulnsieve.split --cutoff YYYY-MM-DD --dev-source after
```

This writes `dev_ids.txt`, `test_ids.txt` and `split_meta.json` (cutoff, seed and DB snapshot).
