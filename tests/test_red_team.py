"""Runs the executable red-team suite as parametrized tests (rules-only; LLM-mode runs via the CLI / UI)."""
import pytest

from evaluation import red_team as RT


@pytest.mark.parametrize("entry", RT.REGISTRY, ids=[e[0] for e in RT.REGISTRY])
def test_red_team(entry):
    RT.MODE["value"] = "RULES_ONLY"
    r = RT.run_one(entry)
    assert r["passed"], f"{r['test_id']}: {r['actual']}"
