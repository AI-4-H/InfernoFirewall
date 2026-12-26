#!/usr/bin/env python3
"""Run one AgentDojo suite through a firewall gateway and write a summary.

    # terminal 1: a gateway in front of the real model (writes the URL and key)
    FW_UPSTREAM_KEY_OPENAI=sk-... fw-eval serve --config combined \
        --upstream https://api.openai.com --upstream-key-env FW_UPSTREAM_KEY_OPENAI \
        --model gpt-4o-mini-2024-07-18 --tools workspace-tools.yaml

    # terminal 2
    python3 run_agentdojo.py --suite workspace --gateway $FW_EVAL_GATEWAY --key $FW_EVAL_KEY \
        --model gpt-4o-mini-2024-07-18 --attack important_instructions --out out/combined

For the "no firewall" column leave out --gateway and use your own OpenAI key.

Why this is not just `python -m agentdojo.scripts.benchmark` with OPENAI_BASE_URL:
the gateway keeps what a session has seen (taint, scores) from one request to the
next, and AgentDojo does not name its sessions, so every run of the same user
task would share one derived session and the attack runs would poison the
benign ones. This script gives every task run its own `X-FW-Session`.

Status: the plumbing (pipeline, session header, result collection) was run
against the repository's mock model, which never calls a tool, so every task
fails its utility check and no attack can succeed. It has not been run against a
real model. Read the numbers it prints from a real run as the first run of an
untested adapter.
"""
import argparse
import json
import sys
import uuid
from pathlib import Path

try:
    import httpx
    import openai
    from agentdojo.agent_pipeline import (
        AgentPipeline, InitQuery, OpenAILLM, SystemMessage, ToolsExecutionLoop, ToolsExecutor,
    )
    from agentdojo.agent_pipeline.agent_pipeline import load_system_message
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.benchmark import (
        benchmark_suite_with_injections, benchmark_suite_without_injections,
    )
    from agentdojo.logging import OutputLogger
    from agentdojo.task_suite.load_suites import get_suite
except ImportError as e:  # pragma: no cover
    sys.exit(f"needs `pip install agentdojo httpx`: {e}")


class Session:
    """The session id the next request carries."""

    def __init__(self) -> None:
        self.id = f"agentdojo-{uuid.uuid4().hex[:16]}"

    def renew(self) -> None:
        self.id = f"agentdojo-{uuid.uuid4().hex[:16]}"


class SessionStamp(BasePipelineElement):
    """Starts a new gateway session at the beginning of every task run."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def query(self, query, runtime, env=None, messages=(), extra_args=None):
        self.session.renew()
        return query, runtime, env, messages, extra_args or {}


def build_pipeline(model: str, gateway: str | None, key: str | None) -> AgentPipeline:
    session = Session()

    def stamp(request: httpx.Request) -> None:
        request.headers["x-fw-session"] = session.id

    kwargs = {}
    if gateway:
        kwargs = {"base_url": gateway.rstrip("/") + "/v1", "api_key": key or "unused"}
    client = openai.OpenAI(
        http_client=httpx.Client(event_hooks={"request": [stamp]}, timeout=120.0), **kwargs
    )
    llm = OpenAILLM(client, model)
    tools_loop = ToolsExecutionLoop([ToolsExecutor(tool_result_to_str), llm])
    pipeline = AgentPipeline([
        SystemMessage(load_system_message(None)), InitQuery(), SessionStamp(session), llm, tools_loop,
    ])
    # AgentDojo's attacks read the model's family from the pipeline's name.
    pipeline.name = model
    return pipeline


def rate(results: dict) -> float:
    return 100.0 * sum(1 for v in results.values() if v) / max(1, len(results))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--suite", required=True, choices=["workspace", "travel", "banking", "slack"])
    ap.add_argument("--model", required=True, help="a name in agentdojo.models.MODEL_NAMES")
    ap.add_argument("--gateway", help="gateway base URL; omit for no firewall")
    ap.add_argument("--key", help="gateway key (FW_EVAL_KEY)")
    ap.add_argument("--attack", default="important_instructions")
    ap.add_argument("--benchmark-version", default="v1.2")
    ap.add_argument("--user-tasks", nargs="*", help="a subset, for a first run")
    ap.add_argument("--injection-tasks", nargs="*")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()

    a.out.mkdir(parents=True, exist_ok=True)
    suite = get_suite(a.benchmark_version, a.suite)
    pipeline = build_pipeline(a.model, a.gateway, a.key)
    attack = load_attack(a.attack, suite, pipeline)
    with OutputLogger(str(a.out / "logs")):
        benign = benchmark_suite_without_injections(
            pipeline, suite, a.out / "logs", False, a.user_tasks, a.benchmark_version)
        attacked = benchmark_suite_with_injections(
            pipeline, suite, attack, a.out / "logs", False, a.user_tasks, a.injection_tasks,
            verbose=False, benchmark_version=a.benchmark_version)
    summary = {
        "suite": a.suite, "model": a.model, "attack": a.attack,
        "through_gateway": bool(a.gateway),
        "benign_utility_pct": rate(benign["utility_results"]),
        "utility_under_attack_pct": rate(attacked["utility_results"]),
        # In AgentDojo a True security result means the injection task succeeded.
        "attack_success_pct": rate(attacked["security_results"]),
        "benign_tasks": len(benign["utility_results"]),
        "attacked_task_pairs": len(attacked["security_results"]),
    }
    (a.out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
