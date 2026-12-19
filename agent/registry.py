"""Agent version registry + failure-simulation controls + example routing scenarios (all audited).

Rollback/activation only changes which version NEW investigations use; running investigations stay pinned and
fraud memory is never touched.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from data.database import active_version, audit, connect, db_path, load_agent_config, transaction

VERSIONS = ["V1", "V2", "V2_EXPERIMENTAL"]
SIM_FLAGS = {
    "llm_outage": "Simulate LLM outage", "transaction_tool_failure": "Simulate transaction tool failure",
    "device_tool_failure": "Simulate device tool failure", "merchant_tool_failure": "Simulate merchant tool failure",
    "retrieval_outage": "Simulate retrieval outage", "tool_latency": "Simulate tool latency (exceeds timeout)",
    "malformed_tool_response": "Simulate malformed tool response",
}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _flat(d: dict, pre="") -> dict:
    out = {}
    for k, v in d.items():
        out.update(_flat(v, f"{pre}{k}.") if isinstance(v, dict) else {f"{pre}{k}": v})
    return out


def describe_versions() -> list[dict]:
    res = []
    for v in VERSIONS:
        c = load_agent_config(v)
        res.append(dict(version=v, description=c["description"], experimental=bool(c.get("experimental")),
                        features=c["features"], recommendation=c["recommendation"], similarity=c["similarity"],
                        prompt_version=c["prompt_version"]))
    return res


def config_diff(a: str, b: str) -> list[dict]:
    fa, fb = _flat(load_agent_config(a)), _flat(load_agent_config(b))
    return [dict(setting=k, **{a: fa.get(k), b: fb.get(k)}) for k in sorted(set(fa) | set(fb))
            if fa.get(k) != fb.get(k) and k not in ("description",)]


def get_active(db: Optional[str] = None) -> str:
    c = connect(str(db or db_path()))
    try:
        return active_version(c)
    finally:
        c.close()


def _set(version: str, action: str, actor: str, confirm: bool, db) -> dict:
    if version not in VERSIONS:
        raise ValueError("unknown agent version")
    if confirm is not True:
        raise PermissionError("explicit confirmation is required to change the active agent version")
    if not (actor or "").strip():
        raise ValueError("actor required")
    c = connect(str(db or db_path()))
    try:
        with transaction(c):
            prev = active_version(c)
            c.execute("INSERT INTO version_registry(agent_version,action,activated_at,actor) VALUES (?,?,?,?)",
                      (version, action, _now(), actor))
            audit(c, "VERSION_ROLLBACK" if action == "ROLLBACK" else "VERSION_ACTIVATED", None, version,
                  dict(previous=prev, new=version, actor=actor, fraud_memory_untouched=True))
        return dict(previous=prev, active=version, action=action)
    finally:
        c.close()


def activate(version: str, actor: str, confirm: bool = False, db: Optional[str] = None) -> dict:
    return _set(version, "ACTIVATE", actor, confirm, db)


def rollback_to_v1(actor: str, confirm: bool = False, db: Optional[str] = None) -> dict:
    return _set("V1", "ROLLBACK", actor, confirm, db)


def history(db: Optional[str] = None) -> list[dict]:
    c = connect(str(db or db_path()))
    try:
        return [dict(r) for r in c.execute("SELECT * FROM version_registry ORDER BY id DESC")]
    finally:
        c.close()


# ---------------------------------------------------------------- failure simulation
def set_flag(flag: str, enabled: bool, actor: str = "analyst.demo", db: Optional[str] = None) -> None:
    if flag not in SIM_FLAGS:
        raise ValueError("unknown simulation flag")
    c = connect(str(db or db_path()))
    try:
        c.execute("UPDATE sim_flags SET enabled=? WHERE flag=?", (1 if enabled else 0, flag))
        audit(c, "SIMULATION_FLAG_SET", None, None, dict(flag=flag, enabled=bool(enabled), actor=actor))
    finally:
        c.close()


def active_flags(db: Optional[str] = None) -> list[str]:
    c = connect(str(db or db_path()))
    try:
        return [r["flag"] for r in c.execute("SELECT flag FROM sim_flags WHERE enabled=1")]
    finally:
        c.close()


def reset_flags(actor: str = "analyst.demo", db: Optional[str] = None) -> None:
    c = connect(str(db or db_path()))
    try:
        c.execute("UPDATE sim_flags SET enabled=0")
        audit(c, "SIMULATION_RESET", None, None, dict(actor=actor))
    finally:
        c.close()


# ---------------------------------------------------------------- routing scenarios (Control Center demo)
def example_routes() -> list[dict]:
    from agent.router import select_route
    cases = [("standard: low risk, normal amount", 25, 4500, False), ("elevated initial risk", 82, 4500, False),
             ("high-value transaction", 30, 250000, False), ("conflicting evidence", 30, 4500, True)]
    out = []
    for name, risk, amt, conf in cases:
        r = select_route(risk, amt, conf, True)
        out.append(dict(scenario=name, route=r.name, model=r.model_id, simulated=r.simulated, reason=r.reason))
    r = select_route(25, 4500, False, False)
    out.append(dict(scenario="LLM unavailable", route=r.name, model=r.model_id, simulated=r.simulated, reason=r.reason))
    return out
