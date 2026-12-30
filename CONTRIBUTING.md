# Contributing to thinkshield

Contributions are welcome—especially new reasoning-model delimiter formats, overthinking trap patterns, streaming SSE edge cases, and benign reasoning regression fixtures.

## Local Setup

```bash
git clone https://github.com/naufalandya/thinkshield.git
cd thinkshield
pip install -e ".[dev]"
python -m pytest -q
python benchmarks/run_benchmark.py
```

## Adding a New Rule

1. Register the rule in `src/thinkshield/domain/rules.py` (`RULE_CATALOG`) with a unique `THK-<CATEGORY>-<NNN>` ID.
2. Implement pure analysis in `domain/` and wire detection in `application/auditor.py` (and `stream_guard.py` if stream-enforceable).
3. Update `application/sanitizer.py` so closed-loop sanitization achieves `0` residual findings.
4. Add true-positive tests, benign zero-false-positive counterexamples, and a SARIF 2.1.0 reachability test in `tests/`.
5. Verify `python -m pytest -q` passes with zero warnings and zero Clean Architecture boundary violations.
