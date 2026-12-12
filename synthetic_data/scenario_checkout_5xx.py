"""Deterministic synthetic scenario: `checkout-api` /api/v1/orders 5xx spike.

100% SIMULATED. Nothing here touches a real system, real repository, or real
person. All identifiers (clients, authors, request ids) are synthetic.

The scenario contains:
  * 2,500 synthetic JSON log lines for `checkout-api`.
  * Prometheus-style metrics that are *derived from those log lines* (no
    invented numbers).
  * A simulated Git repository state whose HEAD is culprit commit `a9f3c2d`,
    which introduces a genuine Python bug in `checkout/pricing.py`, plus a
    clean rollback target `7b1e4f0`.

Same seed -> byte-identical output.  Run as a script to dump JSON files:

    python -m synthetic_data.scenario_checkout_5xx --out synthetic_data/out
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCENARIO_ID = "checkout_5xx"
SERVICE_ID = "checkout-api"
FAILING_ENDPOINT = "/api/v1/orders"
DEFAULT_SEED = 1337
LOG_LINE_COUNT = 2500

CULPRIT_COMMIT = "a9f3c2d"
ROLLBACK_COMMIT = "7b1e4f0"
BASE_COMMIT = "3e8d1a7"

# Synthetic, fixed timeline (deterministic; not wall-clock).
WINDOW_START = datetime(2026, 1, 15, 9, 0, 0, tzinfo=timezone.utc)
WINDOW_SECONDS = 3600
DEPLOY_AT = WINDOW_START + timedelta(minutes=30)

SYNTHETIC_LABEL = "SYNTHETIC — generated for Custodian demo; not real data"

# --------------------------------------------------------------------------
# Simulated repository source files
# --------------------------------------------------------------------------

PRICING_CLEAN = '''\
"""Order pricing helpers for checkout-api (synthetic)."""


def apply_discount(subtotal, coupon):
    """Return the subtotal after applying an optional coupon."""
    rate = coupon.get("rate", 0.0) if coupon else 0.0
    return round(subtotal * (1 - rate), 2)
'''

# Culprit: a "tiered coupon" refactor reads a key that legacy coupons do not
# have. `coupon.get("tier_rate")` returns None and `1 - None` raises
# TypeError for every order that carries a legacy coupon.
PRICING_BUGGY = '''\
"""Order pricing helpers for checkout-api (synthetic)."""


def apply_discount(subtotal, coupon):
    """Return the subtotal after applying an optional coupon."""
    # refactor: support tiered coupons
    rate = coupon.get("tier_rate") if coupon else 0.0
    return round(subtotal * (1 - rate), 2)
'''

ORDERS_HANDLER = '''\
"""POST /api/v1/orders handler for checkout-api (synthetic)."""
from checkout.pricing import apply_discount


def create_order(payload):
    subtotal = sum(item["price"] * item["qty"] for item in payload["items"])
    total = apply_discount(subtotal, payload.get("coupon"))
    return {"status": "created", "total": total}
'''

PRICING_BASE = '''\
"""Order pricing helpers for checkout-api (synthetic)."""


def apply_discount(subtotal, coupon):
    return subtotal
'''

BUG_ERROR_TYPE = "TypeError"
BUG_ERROR_MESSAGE = "unsupported operand type(s) for -: 'int' and 'NoneType'"
BUG_FILE = "checkout/pricing.py"
BUG_FUNCTION = "apply_discount"
BUG_LINE = 8


def _git_repo_state() -> dict[str, Any]:
    commits = [
        {
            "sha": BASE_COMMIT,
            "parent": None,
            "author": "synthetic-dev-bravo",
            "timestamp": (WINDOW_START - timedelta(days=3)).isoformat(),
            "message": "checkout: add pricing module scaffold",
            "files_changed": [BUG_FILE, "checkout/orders.py"],
            "tree": {BUG_FILE: PRICING_BASE, "checkout/orders.py": ORDERS_HANDLER},
        },
        {
            "sha": ROLLBACK_COMMIT,
            "parent": BASE_COMMIT,
            "author": "synthetic-dev-bravo",
            "timestamp": (WINDOW_START - timedelta(days=1)).isoformat(),
            "message": "checkout: support legacy percentage coupons",
            "files_changed": [BUG_FILE],
            "tree": {BUG_FILE: PRICING_CLEAN, "checkout/orders.py": ORDERS_HANDLER},
        },
        {
            "sha": CULPRIT_COMMIT,
            "parent": ROLLBACK_COMMIT,
            "author": "synthetic-dev-alpha",
            "timestamp": (DEPLOY_AT - timedelta(minutes=12)).isoformat(),
            "message": "checkout: refactor discounts to support tiered coupons",
            "files_changed": [BUG_FILE],
            "tree": {BUG_FILE: PRICING_BUGGY, "checkout/orders.py": ORDERS_HANDLER},
        },
    ]
    diff = (
        f"--- a/{BUG_FILE}\n+++ b/{BUG_FILE}\n"
        "@@ -5,3 +5,4 @@ def apply_discount(subtotal, coupon):\n"
        '     """Return the subtotal after applying an optional coupon."""\n'
        '-    rate = coupon.get("rate", 0.0) if coupon else 0.0\n'
        "+    # refactor: support tiered coupons\n"
        '+    rate = coupon.get("tier_rate") if coupon else 0.0\n'
        "     return round(subtotal * (1 - rate), 2)\n"
    )
    return {
        "label": SYNTHETIC_LABEL,
        "repository": "simulated://checkout-api",
        "default_branch": "main",
        "head": CULPRIT_COMMIT,
        "deployed_commit": CULPRIT_COMMIT,
        "previous_deployed_commit": ROLLBACK_COMMIT,
        "rollback_target": ROLLBACK_COMMIT,
        "deployments": [
            {"commit": ROLLBACK_COMMIT, "deployed_at": (WINDOW_START - timedelta(hours=20)).isoformat()},
            {"commit": CULPRIT_COMMIT, "deployed_at": DEPLOY_AT.isoformat()},
        ],
        "commits": commits,
        "diffs": {CULPRIT_COMMIT: diff},
    }


# --------------------------------------------------------------------------
# Logs
# --------------------------------------------------------------------------

def _stack_for_bug() -> list[dict[str, Any]]:
    return [
        {"file": "checkout/orders.py", "function": "create_order", "line": 7},
        {"file": BUG_FILE, "function": BUG_FUNCTION, "line": BUG_LINE},
    ]


def generate_logs(seed: int = DEFAULT_SEED, n: int = LOG_LINE_COUNT) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    step = WINDOW_SECONDS / n
    logs: list[dict[str, Any]] = []
    for i in range(n):
        ts = WINDOW_START + timedelta(seconds=round(i * step, 3))
        after_deploy = ts >= DEPLOY_AT
        commit = CULPRIT_COMMIT if after_deploy else ROLLBACK_COMMIT
        roll = rng.random()
        if roll < 0.60:
            endpoint, method = FAILING_ENDPOINT, "POST"
        elif roll < 0.85:
            endpoint, method = "/api/v1/cart", "GET"
        else:
            endpoint, method = "/api/v1/health", "GET"

        has_coupon = endpoint == FAILING_ENDPOINT and rng.random() < 0.40
        noise = rng.random()
        latency = max(3.0, round(rng.gauss(120.0, 25.0), 1))
        entry: dict[str, Any] = OrderedDict(
            timestamp=ts.isoformat().replace("+00:00", "Z"),
            level="INFO",
            service=SERVICE_ID,
            endpoint=endpoint,
            method=method,
            status=200,
            latency_ms=latency,
            request_id=f"req-{seed:04d}-{i:05d}",
            trace_id=hashlib.sha256(f"{seed}:{i}".encode()).hexdigest()[:16],
            client_id=f"synthetic-client-{rng.randint(1, 250):04d}",
            commit=commit,
            message="request completed",
        )
        if endpoint == FAILING_ENDPOINT:
            entry["status"] = 201
            entry["has_coupon"] = has_coupon
            if after_deploy and has_coupon:
                entry.update(
                    level="ERROR",
                    status=500,
                    latency_ms=max(2.0, round(rng.gauss(45.0, 10.0), 1)),
                    message="unhandled exception in create_order",
                    error={
                        "type": BUG_ERROR_TYPE,
                        "message": BUG_ERROR_MESSAGE,
                        "stack": _stack_for_bug(),
                    },
                )
            elif noise < 0.003:
                entry.update(level="WARN", status=503, message="upstream inventory timeout",
                             error={"type": "UpstreamTimeout", "message": "inventory-svc timed out", "stack": []})
        logs.append(dict(entry))
    return logs


# --------------------------------------------------------------------------
# Metrics (derived from logs — never invented)
# --------------------------------------------------------------------------

def _p(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return s[idx]


def generate_metrics(logs: list[dict[str, Any]]) -> dict[str, Any]:
    buckets: dict[str, dict[str, Any]] = OrderedDict()
    totals: dict[tuple[str, str], int] = {}
    for line in logs:
        minute = line["timestamp"][:16] + ":00Z"
        b = buckets.setdefault(minute, {"requests": 0, "orders_requests": 0, "orders_5xx": 0, "latencies": []})
        b["requests"] += 1
        status_class = f"{str(line['status'])[0]}xx"
        key = (line["endpoint"], status_class)
        totals[key] = totals.get(key, 0) + 1
        if line["endpoint"] == FAILING_ENDPOINT:
            b["orders_requests"] += 1
            b["latencies"].append(line["latency_ms"])
            if line["status"] >= 500:
                b["orders_5xx"] += 1

    series = []
    for minute, b in buckets.items():
        rate = b["orders_5xx"] / b["orders_requests"] if b["orders_requests"] else 0.0
        series.append({
            "timestamp": minute,
            "http_requests_total": b["requests"],
            "orders_requests": b["orders_requests"],
            "orders_5xx": b["orders_5xx"],
            "orders_error_ratio": round(rate, 4),
            "orders_latency_p99_ms": _p(b["latencies"], 0.99),
        })

    def window_ratio(pred) -> float:
        req = sum(s["orders_requests"] for s in series if pred(s["timestamp"]))
        err = sum(s["orders_5xx"] for s in series if pred(s["timestamp"]))
        return round(err / req, 4) if req else 0.0

    deploy_minute = DEPLOY_AT.isoformat().replace("+00:00", "Z")
    exposition_lines = [
        "# HELP http_requests_total Total HTTP requests (SYNTHETIC).",
        "# TYPE http_requests_total counter",
    ]
    for (endpoint, sc), count in sorted(totals.items()):
        exposition_lines.append(
            f'http_requests_total{{service="{SERVICE_ID}",endpoint="{endpoint}",status_class="{sc}"}} {count}'
        )
    return {
        "label": SYNTHETIC_LABEL,
        "service": SERVICE_ID,
        "interval": "1m",
        "series": series,
        "summary": {
            "orders_error_ratio_before_deploy": window_ratio(lambda t: t < deploy_minute),
            "orders_error_ratio_after_deploy": window_ratio(lambda t: t >= deploy_minute),
            "deploy_at": deploy_minute,
        },
        "prometheus_exposition": "\n".join(exposition_lines) + "\n",
    }


# --------------------------------------------------------------------------
# Bundle
# --------------------------------------------------------------------------

def generate_scenario(seed: int = DEFAULT_SEED) -> dict[str, Any]:
    logs = generate_logs(seed)
    metrics = generate_metrics(logs)
    repo = _git_repo_state()
    bundle = {
        "scenario_id": SCENARIO_ID,
        "label": SYNTHETIC_LABEL,
        "seed": seed,
        "service_id": SERVICE_ID,
        "failing_endpoint": FAILING_ENDPOINT,
        "window": {"start": WINDOW_START.isoformat(), "seconds": WINDOW_SECONDS},
        "logs": logs,
        "metrics": metrics,
        "git": repo,
    }
    bundle["fingerprint"] = hashlib.sha256(
        json.dumps({k: bundle[k] for k in ("logs", "metrics", "git")}, sort_keys=True).encode()
    ).hexdigest()
    return bundle


def load_function_from_source(source: str, func_name: str = BUG_FUNCTION):
    """Compile synthetic repo source in an isolated namespace (no imports, minimal builtins)."""
    namespace: dict[str, Any] = {"__builtins__": {"round": round}}
    exec(compile(source, f"<simulated:{BUG_FILE}>", "exec"), namespace)  # noqa: S102 - synthetic code only
    return namespace[func_name]


def reproduce_bug(commit: str) -> dict[str, Any]:
    """Deterministically exercise `apply_discount` at a commit with a legacy coupon."""
    repo = _git_repo_state()
    tree = next(c["tree"] for c in repo["commits"] if c["sha"] == commit)
    fn = load_function_from_source(tree[BUG_FILE])
    try:
        result = fn(100.0, {"rate": 0.1})
        return {"commit": commit, "raised": False, "result": result}
    except Exception as exc:  # noqa: BLE001 - we want the exact error
        return {"commit": commit, "raised": True, "error_type": type(exc).__name__, "error_message": str(exc)}


def write_scenario(out_dir: str | Path, seed: int = DEFAULT_SEED) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    bundle = generate_scenario(seed)
    paths = {
        "logs": out / "checkout_api_logs.jsonl",
        "metrics": out / "checkout_api_metrics.json",
        "prometheus": out / "checkout_api_metrics.prom",
        "git": out / "simulated_git_repo.json",
    }
    paths["logs"].write_text("\n".join(json.dumps(l) for l in bundle["logs"]) + "\n", encoding="utf-8")
    paths["metrics"].write_text(json.dumps(bundle["metrics"], indent=2), encoding="utf-8")
    paths["prometheus"].write_text(bundle["metrics"]["prometheus_exposition"], encoding="utf-8")
    paths["git"].write_text(json.dumps(bundle["git"], indent=2), encoding="utf-8")
    return {k: str(v) for k, v in paths.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="synthetic_data/out")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args()
    written = write_scenario(args.out, args.seed)
    print(json.dumps(written, indent=2))
