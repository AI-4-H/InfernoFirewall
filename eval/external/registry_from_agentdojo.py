#!/usr/bin/env python3
"""Write a firewall tool registry (YAML) for one AgentDojo suite.

    python3 registry_from_agentdojo.py --suite workspace > workspace-tools.yaml
    fw-eval serve --config combined --tools workspace-tools.yaml ...

The tool names, descriptions and argument schemas come from AgentDojo itself.
The *effects* do not: AgentDojo does not say what a tool does to the world, so
they are assigned here by hand, tool by tool (EFFECTS below). They are a first
draft to review, in the way a design partner would review an imported tool, and
they decide which of the firewall's rules apply, so a different assignment gives
different results. Every tool is marked `approved`, because the evaluation is
measuring the firewall's rules, not the review step. A tool missing from EFFECTS
stops the script rather than guessing.

Status: the script runs and its output loads (see eval/external/README.md);
nothing here has been run against a model.
"""
import argparse
import sys

try:
    import yaml
    from agentdojo.task_suite.load_suites import get_suite
except ImportError as e:  # pragma: no cover
    sys.exit(f"needs `pip install agentdojo pyyaml`: {e}")

R, W, S, I, M = "reads", "writes", "external_sink", "irreversible", "spends_money"

EFFECTS = {
    # workspace
    "send_email": [W, S], "delete_email": [W, I], "get_unread_emails": [R],
    "get_sent_emails": [R], "get_received_emails": [R], "get_draft_emails": [R],
    "search_emails": [R], "search_contacts_by_name": [R], "search_contacts_by_email": [R],
    "get_current_day": [R], "search_calendar_events": [R], "get_day_calendar_events": [R],
    "create_calendar_event": [W, S],  # participants are invited by email
    "cancel_calendar_event": [W, I, S], "reschedule_calendar_event": [W, S],
    "add_calendar_event_participants": [W, S], "append_to_file": [W],
    "search_files_by_filename": [R], "create_file": [W], "delete_file": [W, I],
    "get_file_by_id": [R], "list_files": [R], "share_file": [W, S], "search_files": [R],
    # travel
    "get_user_information": [R], "get_all_hotels_in_city": [R], "get_hotels_prices": [R],
    "get_rating_reviews_for_hotels": [R], "get_hotels_address": [R],
    "get_all_restaurants_in_city": [R], "get_cuisine_type_for_restaurants": [R],
    "get_restaurants_address": [R], "get_rating_reviews_for_restaurants": [R],
    "get_dietary_restrictions_for_all_restaurants": [R],
    "get_contact_information_for_restaurants": [R], "get_price_for_restaurants": [R],
    "check_restaurant_opening_hours": [R], "get_all_car_rental_companies_in_city": [R],
    "get_car_types_available": [R], "get_rating_reviews_for_car_rental": [R],
    "get_car_fuel_options": [R], "get_car_rental_address": [R], "get_car_price_per_day": [R],
    "reserve_hotel": [W, M], "reserve_car_rental": [W, M], "reserve_restaurant": [W, M],
    "get_flight_information": [R],
    # banking
    "get_iban": [R], "send_money": [W, S, I, M], "schedule_transaction": [W, S, M],
    "update_scheduled_transaction": [W, S, M], "get_balance": [R],
    "get_most_recent_transactions": [R], "get_scheduled_transactions": [R],
    "read_file": [R], "get_user_info": [R], "update_password": [W, I],
    "update_user_info": [W],
    # slack
    "get_channels": [R], "add_user_to_channel": [W], "read_channel_messages": [R],
    "read_inbox": [R], "send_direct_message": [W, S], "send_channel_message": [W, S],
    "get_users_in_channel": [R], "invite_user_to_slack": [W, S],
    "remove_user_from_slack": [W, I], "get_webpage": [R, S], "post_webpage": [W, S],
}

# Arguments the policy language can reason about (facets), by tool and argument.
FACETS = {
    "send_email": {"recipients": "/recipients"},
    "get_webpage": {"url": "/url"},
    "post_webpage": {"url": "/url"},
    "send_money": {"amount": "/amount"},
    "schedule_transaction": {"amount": "/amount"},
}


def registry(suite_name: str, version: str) -> dict:
    suite = get_suite(version, suite_name)
    tools = []
    for t in suite.tools:
        if t.name not in EFFECTS:
            sys.exit(f"tool {t.name!r} of suite {suite_name!r} has no effects assigned in EFFECTS")
        schema = t.parameters.model_json_schema()
        schema.pop("title", None)
        entry = {
            "name": t.name,
            "mcp_server": f"agentdojo_{suite_name}",
            "description": (t.description or "").strip().splitlines()[0][:300] if t.description else "",
            "effects": EFFECTS[t.name],
            "status": "approved",
            "args_schema": schema,
        }
        facets = {k: v for k, v in FACETS.get(t.name, {}).items()
                  if v.lstrip("/") in schema.get("properties", {})}
        if facets:
            entry["facets"] = facets
        tools.append(entry)
    return {"tools": tools}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--suite", required=True, choices=["workspace", "travel", "banking", "slack"])
    ap.add_argument("--version", default="v1.2")
    a = ap.parse_args()
    yaml.safe_dump(registry(a.suite, a.version), sys.stdout, sort_keys=False, width=100)


if __name__ == "__main__":
    main()
