# Improvements (not done)
- Run the red-team injection tests in LLM mode on more models; add adaptive attacks.
- Larger, independently authored evaluation set; held-out scenarios not co-designed with the rules.
- Learn/calibrate the confidence model on more data; consider isotonic calibration.
- Use real unlabeled-vs-labeled lookalike data for similarity calibration; richer structured features.
- Authentication and per-analyst identities (current identity is a labelled local simulation).
- Background-queue investigations to survive process restarts instead of reaping.
