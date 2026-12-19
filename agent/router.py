"""LLM client (OpenRouter via the OpenAI SDK) + model router.

Routing NEVER decides approve/decline: it only picks which model writes/reasons.
Model A = lightweight, Model B = advanced, Model C = deterministic rules (no LLM).
Routes are labelled SIMULATED when ROUTER_SIMULATION=true or A and B resolve to the same model.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

from data.database import ROOT, load_settings

load_dotenv(ROOT / ".env")


class LLMUnavailable(Exception):
    """LLM outage / missing credentials / timeout after retries -> fallback branch."""


@dataclass
class Route:
    name: str                 # A | B | C
    model_id: str | None      # actual model identifier used (None for C)
    simulated: bool
    reason: str
    policy_version: str

    def label(self) -> str:
        if self.name == "C":
            return "C (rules, no LLM)"
        return f"{self.name} ({self.model_id}){' – SIMULATED route' if self.simulated else ''}"

    def to_dict(self):
        return asdict(self)


def env_cfg() -> dict:
    return dict(
        provider=os.environ.get("LLM_PROVIDER", ""), key=os.environ.get("LLM_API_KEY", ""),
        endpoint=os.environ.get("LLM_ENDPOINT", "https://openrouter.ai/api/v1"),
        default=os.environ.get("LLM_MODEL", ""), light=os.environ.get("LIGHTWEIGHT_MODEL") or os.environ.get("LLM_MODEL", ""),
        adv=os.environ.get("ADVANCED_MODEL") or os.environ.get("LLM_MODEL", ""),
        simulate=os.environ.get("ROUTER_SIMULATION", "false").strip().lower() == "true")


def llm_configured() -> bool:
    e = env_cfg()
    return bool(e["key"] and e["light"])


def select_route(initial_risk: int, amount_minor: int, conflicting: bool, llm_ok: bool, settings: dict | None = None) -> Route:
    s = (settings or load_settings())["router"]
    ver = s["policy_version"]
    e = env_cfg()
    if not llm_ok or not llm_configured():
        return Route("C", None, False, "LLM unavailable or not configured -> deterministic rules route", ver)
    reasons = []
    if initial_risk >= s["high_risk_initial"]:
        reasons.append(f"initial alert risk {initial_risk} >= {s['high_risk_initial']}")
    if amount_minor > s["high_amount_minor"]:
        reasons.append(f"amount {amount_minor} > {s['high_amount_minor']} minor units")
    if conflicting:
        reasons.append("conflicting evidence detected")
    simulated = e["simulate"] or e["light"] == e["adv"]
    if reasons:
        return Route("B", e["adv"], simulated, "; ".join(reasons), ver)
    return Route("A", e["light"], simulated, "standard complexity: low risk, normal amount, no conflicts", ver)


class LLMClient:
    """Thin wrapper: logging, timeouts, outage simulation. One instance per investigation."""

    def __init__(self, route: Route, investigation_id: str, deadline: float | None = None,
                 log_path: str | Path | None = None, sim_outage: bool = False):
        from openai import OpenAI
        e = env_cfg()
        self.route, self.inv, self.deadline = route, investigation_id, deadline
        self.sim_outage = sim_outage
        self.log_path = Path(log_path) if log_path else ROOT / load_settings()["paths"]["logs"] / "llm_calls.jsonl"
        self.calls: list[dict] = []
        self._client = OpenAI(api_key=e["key"] or "missing", base_url=e["endpoint"], max_retries=0) if e["key"] else None

    def chat(self, messages, *, purpose: str, temperature: float, tools=None, tool_choice=None,
             max_tokens: int = 1500, json_mode: bool = False):
        if self.sim_outage:
            self._log(purpose, 0, None, "SIMULATED_OUTAGE")
            raise LLMUnavailable("simulated LLM outage")
        if self._client is None or not self.route.model_id:
            raise LLMUnavailable("LLM credentials not configured")
        last = None
        for attempt in range(2):                       # 1 retry for transient failures
            remaining = None if self.deadline is None else self.deadline - time.monotonic()
            if remaining is not None and remaining < 2:
                raise LLMUnavailable("global deadline reached before LLM call")
            timeout = 40 if remaining is None else max(2, min(40, remaining))
            t0 = time.perf_counter()
            try:
                kw = dict(model=self.route.model_id, messages=messages, temperature=temperature,
                          max_tokens=max_tokens, timeout=timeout)
                if tools:
                    kw.update(tools=tools, tool_choice=tool_choice or "auto")
                if json_mode:
                    kw["response_format"] = {"type": "json_object"}
                r = self._client.chat.completions.create(**kw)
                ms = (time.perf_counter() - t0) * 1000
                u = getattr(r, "usage", None)
                self._log(purpose, ms, u, "OK", actual_model=getattr(r, "model", None))
                return r.choices[0].message
            except Exception as ex:                     # network, 5xx, 429, timeout
                last = ex
                self._log(purpose, (time.perf_counter() - t0) * 1000, None, f"ERROR:{type(ex).__name__}")
        raise LLMUnavailable(f"LLM call failed after retry: {type(last).__name__}")

    def _log(self, purpose, ms, usage, status, actual_model=None):
        rec = dict(timestamp=datetime.now(timezone.utc).isoformat(timespec="milliseconds"), investigation_id=self.inv,
                   purpose=purpose, route=self.route.name, routing_policy=self.route.policy_version,
                   route_reason=self.route.reason, configured_model=self.route.model_id, actual_model=actual_model,
                   simulated_route=self.route.simulated, latency_ms=round(ms, 1), status=status,
                   prompt_tokens=getattr(usage, "prompt_tokens", None), completion_tokens=getattr(usage, "completion_tokens", None))
        self.calls.append(rec)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
