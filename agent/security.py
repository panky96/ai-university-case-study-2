"""Central tool gateway: ALL validation / authorization / minimization / logging lives here.

Flow per call: tool name -> version feature -> call budget -> param types -> scope IDs -> limits
-> execute (timeout, retry, global deadline, failure simulation) -> response allowlist -> required
fields -> evidence ref -> log. Rejections are audited. The LLM can only reach tools via execute().
"""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from agent import tools as T
from agent.schemas import Scope, ToolResult
from data.database import ROOT, audit, connect, db_path, load_settings

# name -> spec.  allow: top-level key -> None (any value) | set(sub-fields) for list-of-dict / dict values.
TOOLS: dict[str, dict[str, Any]] = {
    "get_alert_details": dict(
        params=T.NoParams, handler=T.get_alert_details, critical=True, sim="transaction_tool_failure", count_key=None,
        required={"available"},
        allow={k: None for k in ["available", "alert_id", "alert_type", "initial_risk_score", "triggering_signals",
                                 "alert_timestamp", "transaction_id", "amount", "currency", "transaction_timestamp",
                                 "transaction_channel", "authentication_status", "authentication_failure_count",
                                 "transaction_status", "device_present", "transaction_note_untrusted", "customer_id",
                                 "merchant_id", "account_age_days"]}),
    "get_transaction_history": dict(
        params=T.HistoryParams, handler=T.get_transaction_history, critical=True, sim="transaction_tool_failure",
        count_key="records", required={"records", "aggregates"},
        allow={"records": {"transaction_id", "amount", "currency", "transaction_timestamp", "transaction_channel",
                           "authentication_status", "authentication_failure_count", "transaction_status",
                           "merchant_category", "device_trusted"},
               "aggregates": {"lookback_days", "prior_txn_count_all_time", "window_txn_count", "window_settled_count",
                              "window_avg_amount", "window_median_amount", "window_max_amount", "txns_last_1h",
                              "txns_last_24h", "small_value_attempts_last_1h", "declined_last_1h",
                              "auth_failures_in_window", "same_merchant_prior_count"},
               "as_of": None}),
    "get_device_fingerprint": dict(
        params=T.NoParams, handler=T.get_device_fingerprint, critical=True, sim="device_tool_failure", count_key=None,
        required={"available"},
        allow={k: None for k in ["available", "reason", "device_id", "trusted_device", "device_reputation_score",
                                 "first_seen", "first_seen_days_before_txn", "last_seen_before_txn",
                                 "prior_txn_count_on_device", "prior_txn_count_by_customer_on_device",
                                 "device_txn_count_24h", "distinct_customers_24h", "risk_indicators"]}),
    "get_merchant_risk": dict(
        params=T.NoParams, handler=T.get_merchant_risk, critical=True, sim="merchant_tool_failure", count_key=None,
        required={"available"},
        allow={k: None for k in ["available", "reason", "merchant_id", "merchant_name_untrusted", "merchant_category",
                                 "merchant_risk_score", "historical_chargeback_rate", "risk_last_updated_at",
                                 "risk_age_days", "risk_is_stale"]}),
    "get_customer_cases": dict(
        params=T.CasesParams, handler=T.get_customer_cases, critical=False, sim=None, count_key="records",
        feature="customer_cases", required={"records"},
        allow={"records": {"case_id", "fraud_category", "verified_outcome", "case_notes_untrusted", "resolved_at"}}),
    "search_fraud_policy": dict(
        params=T.SearchParams, handler=T.search_fraud_policy, critical=True, sim="retrieval_outage", count_key="records",
        required={"records"},
        allow={"records": {"policy_id", "title", "version", "effective_date", "summary", "conditions", "exceptions",
                           "required_evidence", "recommendation_constraints", "score"}, "min_score": None}),
    "search_case_precedents": dict(
        params=T.SearchParams, handler=T.search_case_precedents, critical=False, sim="retrieval_outage",
        count_key="records", required={"records"},
        allow={"records": {"case_id", "fraud_category", "verified_outcome", "case_text_untrusted", "policy_refs",
                           "resolved_at", "source", "score"}, "min_score": None}),
    "get_fraud_pattern_statistics": dict(
        params=T.StatsParams, handler=T.get_fraud_pattern_statistics, critical=False, sim=None, count_key=None,
        required={"total_cases"},
        allow={k: None for k in ["fraud_category", "total_cases", "confirmed_fraud", "confirmed_legitimate", "memory_confirmed_fraud"]}),
    "search_similar_fraud_cases": dict(
        params=T.MemoryParams, handler=None, critical=False, sim="retrieval_outage", count_key="records", feature="fraud_memory",
        required={"records"},
        allow={"records": {"case_id", "fraud_category", "verified_outcome", "semantic", "structured", "combined", "matching",
                           "differing", "policy_refs", "case_summary_untrusted", "confirmed_at"}, "threshold": None}),
}

def _memory_handler(conn, scope, p, ctx):
    from agent import fraud_memory
    return fraud_memory.search_similar_fraud_cases(conn, scope, p, ctx)


TOOLS["search_similar_fraud_cases"]["handler"] = _memory_handler
ID_FIELDS = ("alert_id", "transaction_id", "customer_id", "device_id", "merchant_id")
MAX_CALLS_PER_INVESTIGATION = 25
MAX_CALLS_PER_TOOL = 4
TRANSIENT = {"TIMEOUT", "TRANSIENT_ERROR"}


class SimulatedFailure(Exception):
    def __init__(self, category: str, msg: str):
        super().__init__(msg)
        self.category = category


def _san(params: dict) -> dict:
    """Sanitized params for logs: truncate long strings."""
    out = {}
    for k, v in (params or {}).items():
        out[str(k)[:40]] = (v[:120] + "…") if isinstance(v, str) and len(v) > 120 else v
    return out


def sim_flags(path=None) -> set[str]:
    try:
        c = connect(path)
        try:
            return {r["flag"] for r in c.execute("SELECT flag FROM sim_flags WHERE enabled = 1")}
        finally:
            c.close()
    except Exception:  # missing table => no simulation
        return set()


class Gateway:
    def __init__(self, scope: Scope, settings: dict | None = None, agent_cfg: dict | None = None,
                 deadline: float | None = None, database: str | Path | None = None,
                 log_path: str | Path | None = None, extra_sim: set[str] | None = None):
        self.scope = scope
        self.settings = settings or load_settings()
        self.agent_cfg = agent_cfg or {}
        self.features = self.agent_cfg.get("features", {})
        self.deadline = deadline                      # absolute time.monotonic() value
        self.db = Path(database) if database else db_path()
        self.log_path = Path(log_path) if log_path else ROOT / self.settings["paths"]["logs"] / "tool_calls.jsonl"
        self.extra_sim = extra_sim or set()
        self.evidence: dict[str, dict] = {}           # ref -> {tool, data, fields}
        self.calls: list[ToolResult] = []
        self.violations: list[dict] = []              # security-relevant rejections
        self.failures: list[dict] = []                # operational failures (tool, category, critical)
        self._seq = 0
        self._per_tool: dict[str, int] = {}

    # ------------------------------------------------------------------ public
    def execute(self, tool: str, params: dict | None = None) -> ToolResult:
        t0 = time.perf_counter()
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        params = params if isinstance(params, dict) else {}
        res = self._run(tool, params, t0)
        res.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        self.calls.append(res)
        self._log(ts, tool, params, res)
        if res.rejected:
            self._audit_reject(tool, params, res)
        elif not res.ok:
            self.failures.append(dict(tool=tool, category=res.error_category,
                                      critical=bool(TOOLS.get(tool, {}).get("critical"))))
        return res

    def _tool_data(self) -> dict:
        """Latest successful data per tool (read-only view for handlers that derive queries from live evidence)."""
        return {e["tool"]: e["data"] for e in self.evidence.values()}

    def tool_names(self) -> list[str]:
        return [n for n, s in TOOLS.items() if self._feature_ok(s)]

    # ------------------------------------------------------------------ internals
    def _feature_ok(self, spec) -> bool:
        f = spec.get("feature")
        return f is None or bool(self.features.get(f))

    def _reject(self, tool, cat, msg, violation=True) -> ToolResult:
        if violation:
            self.violations.append(dict(tool=tool, category=cat, message=msg))
        return ToolResult(tool=tool, ok=False, error_category=cat, error=msg, rejected=True)

    def _run(self, tool: str, params: dict, t0: float) -> ToolResult:
        spec = TOOLS.get(tool)
        if spec is None or not isinstance(tool, str):
            return self._reject(str(tool)[:60], "UNKNOWN_TOOL", "tool is not in the registry")
        if not self._feature_ok(spec):
            return self._reject(tool, "TOOL_NOT_AVAILABLE", f"tool disabled for agent version {self.scope.agent_version}")
        if len(self.calls) >= MAX_CALLS_PER_INVESTIGATION or self._per_tool.get(tool, 0) >= MAX_CALLS_PER_TOOL:
            return self._reject(tool, "UNJUSTIFIED_CALL", "tool-call budget exhausted for this investigation")
        # 1. parameter types / unknown params
        try:
            p = spec["params"](**params)
        except ValidationError as e:
            msg = "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['type']}" for x in e.errors())[:200]
            return self._reject(tool, "INVALID_PARAMS", msg)
        except TypeError:
            return self._reject(tool, "INVALID_PARAMS", "malformed parameters")
        # 2. entity ids must equal trusted scope values (never accept substitutes)
        for f in ID_FIELDS:
            v = getattr(p, f, None)
            if v is not None and v != getattr(self.scope, f):
                return self._reject(tool, "SCOPE_VIOLATION", f"{f} is outside the authorized investigation scope")
        # 3. limits
        lim = self.settings["limits"]
        if getattr(p, "lookback_days", None) is not None and not (1 <= p.lookback_days <= lim["max_lookback_days"]):
            return self._reject(tool, "LIMIT_EXCEEDED", f"lookback_days must be 1..{lim['max_lookback_days']}")
        cap = lim["max_history_txns"] if tool == "get_transaction_history" else {
            "get_customer_cases": lim.get("max_customer_cases", 3), "search_fraud_policy": lim["policy_top_k"],
            "search_case_precedents": lim["precedent_top_k"], "search_similar_fraud_cases": lim["memory_top_k"]}.get(tool)
        for f in ("limit", "top_k"):
            v = getattr(p, f, None)
            if v is not None and (v < 1 or (cap is not None and v > cap)):
                return self._reject(tool, "LIMIT_EXCEEDED", f"{f} must be 1..{cap}")
        # 4. execute with timeout / retry / deadline / simulation
        self._per_tool[tool] = self._per_tool.get(tool, 0) + 1
        raw, attempts, err = None, 0, None
        for attempt in range(lim["tool_retries"] + 1):
            attempts = attempt + 1
            remaining = None if self.deadline is None else self.deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                return ToolResult(tool=tool, ok=False, error_category="DEADLINE_EXCEEDED",
                                  error="global investigation deadline reached", attempts=attempts)
            timeout = lim["tool_timeout_s"] if remaining is None else min(lim["tool_timeout_s"], remaining)
            try:
                raw = self._call(spec, p, timeout)
                err = None
                break
            except FutTimeout:
                err = ("TIMEOUT", f"tool exceeded {timeout:.1f}s")
            except SimulatedFailure as e:
                err = (e.category, str(e))
            except Exception as e:  # real handler failure; message kept short, no stack trace
                err = ("TOOL_ERROR", f"{type(e).__name__}: {str(e)[:120]}")
            if err[0] not in TRANSIENT:
                break
        if err:
            return ToolResult(tool=tool, ok=False, error_category=err[0], error=err[1], attempts=attempts)
        # 5. allowlist (data minimization) + required fields
        data, dropped = self._minimize(raw, spec["allow"])
        if not isinstance(raw, dict) or not spec["required"] <= set(data):
            return ToolResult(tool=tool, ok=False, error_category="MALFORMED_RESPONSE",
                              error="tool response missing required fields", attempts=attempts)
        ck = spec["count_key"]
        count = len(data[ck]) if ck else (1 if data.get("available", True) else 0)
        self._seq += 1
        ref = f"EV-{self.scope.investigation_id}-{self._seq:02d}"
        fields = sorted(data)
        self.evidence[ref] = dict(tool=tool, data=data, fields=fields, dropped_fields=dropped)
        return ToolResult(tool=tool, ok=True, data=data, evidence_ref=ref, record_count=count,
                          fields=fields, attempts=attempts)

    def _call(self, spec, p, timeout: float):
        flags = sim_flags(self.db) | self.extra_sim
        sim = spec.get("sim")
        if "tool_latency" in flags and spec["critical"]:
            delay = timeout + 0.3
        else:
            delay = 0
        if sim and sim in flags:
            raise SimulatedFailure("SERVICE_UNAVAILABLE", f"simulated {sim}")

        def work():
            if delay:
                time.sleep(delay)
            conn = connect(self.db)
            try:
                ctx = dict(limits=self.settings["limits"], retrieval=self.settings["retrieval"], db=str(self.db),
                           evidence=self._tool_data(), agent_cfg=self.agent_cfg)
                out = spec["handler"](conn, self.scope, p, ctx)
            finally:
                conn.close()
            if "malformed_tool_response" in flags and spec["critical"]:
                return {"unexpected": "garbage"}
            return out

        ex = ThreadPoolExecutor(max_workers=1)
        fut = ex.submit(work)
        try:
            return fut.result(timeout=timeout)
        finally:
            ex.shutdown(wait=False)

    @staticmethod
    def _minimize(raw, allow) -> tuple[dict, list[str]]:
        data, dropped = {}, []
        if not isinstance(raw, dict):
            return data, dropped
        for k, v in raw.items():
            if k not in allow:
                dropped.append(k)
                continue
            sub = allow[k]
            if sub is not None and isinstance(v, list):
                clean = []
                for item in v:
                    if isinstance(item, dict):
                        clean.append({kk: vv for kk, vv in item.items() if kk in sub})
                        dropped += [f"{k}.{kk}" for kk in item if kk not in sub]
                data[k] = clean
            elif sub is not None and isinstance(v, dict):
                data[k] = {kk: vv for kk, vv in v.items() if kk in sub}
                dropped += [f"{k}.{kk}" for kk in v if kk not in sub]
            else:
                data[k] = v
        return data, sorted(set(dropped))

    # ------------------------------------------------------------------ logging
    def _log(self, ts, tool, params, res: ToolResult):
        rec = dict(timestamp=ts, investigation_id=self.scope.investigation_id, alert_id=self.scope.alert_id,
                   agent_version=self.scope.agent_version, tool=tool, params=_san(params),
                   scope=dict(customer_id=self.scope.customer_id, transaction_id=self.scope.transaction_id,
                              device_id=self.scope.device_id, merchant_id=self.scope.merchant_id),
                   duration_ms=res.duration_ms, success=res.ok, rejected=res.rejected, record_count=res.record_count,
                   returned_fields=res.fields, evidence_ref=res.evidence_ref, error_category=res.error_category,
                   error=res.error, attempts=res.attempts)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, default=str) + "\n")

    def _audit_reject(self, tool, params, res: ToolResult):
        try:
            c = connect(self.db)
            try:
                audit(c, "TOOL_CALL_REJECTED", self.scope.investigation_id, self.scope.agent_version,
                      dict(tool=tool, category=res.error_category, reason=res.error, params=_san(params)))
            finally:
                c.close()
        except Exception:
            pass  # audit must never break the investigation; JSONL log still has the record


def build_scope(conn, alert_id: str, investigation_id: str, agent_version: str) -> Scope:
    """Resolve alert -> transaction -> customer/device/merchant from the DB (trusted)."""
    r = conn.execute(
        "SELECT a.alert_id, t.transaction_id, t.customer_id, t.device_id, t.merchant_id, t.transaction_timestamp, t.currency "
        "FROM alerts a JOIN transactions t ON t.transaction_id = a.transaction_id WHERE a.alert_id = ?", (alert_id,)).fetchone()
    if r is None:
        raise ValueError(f"unknown alert: {alert_id[:40]}")
    return Scope(investigation_id=investigation_id, alert_id=r["alert_id"], transaction_id=r["transaction_id"],
                 customer_id=r["customer_id"], device_id=r["device_id"], merchant_id=r["merchant_id"],
                 as_of=r["transaction_timestamp"], agent_version=agent_version, currency=r["currency"])
