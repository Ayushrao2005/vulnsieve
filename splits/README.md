# splits/

Empty on purpose. **The Job 1 dev/test split is NOT frozen in Phase 0.**

The final cutoff will be chosen, and the split frozen here, at the start of Phase 3,
before any LLM call, once the models (free-tier Groq or Gemini) and their training
cutoffs are known. Freeze it with:

```
python -m vulnsieve.split --cutoff YYYY-MM-DD            # dev from before the cutoff
python -m vulnsieve.split --cutoff YYYY-MM-DD --dev-source after
```

This writes `dev_ids.txt`, `test_ids.txt` and `split_meta.json` (cutoff, seed and DB snapshot).
