#!/usr/bin/env python3
"""Connect a project to a hosted Provably MCP service; no engine is installed."""
import argparse
import datetime
import os
from .integrations.install import install, protocol_check
from .credential_proxy import exchange_setup_code, save_credentials, session_metadata, validate_login


def _reset_time(value):
    return datetime.datetime.fromtimestamp(int(value), datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def subscription_summary(metadata):
    if not metadata.get("plan_code"):
        return ""
    monthly_total = int(metadata["monthly_used"]) + int(metadata["monthly_remaining"])
    burst_total = int(metadata["burst_used"]) + int(metadata["burst_remaining"])
    return (
        f"Access: {metadata['plan_code']} {metadata.get('status', 'unknown')} | "
        f"{int(metadata['monthly_remaining'])}/{monthly_total} period credits remain, access ends {_reset_time(metadata['period_end'])} | "
        f"burst {int(metadata['burst_remaining'])}/{burst_total} credits remain, reset {_reset_time(metadata['burst_reset'])}"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default=".", help="project directory (default: current directory)")
    parser.add_argument("--client", choices=("cursor", "codex", "claude", "both", "all"), default="all")
    parser.add_argument("--url", default=os.environ.get("PROVABLY_MCP_URL"), help="hosted /mcp URL (or PROVABLY_MCP_URL)")
    args = parser.parse_args()
    if not args.url:
        parser.error("set PROVABLY_MCP_URL or pass --url")
    setup_code = os.environ.get("PROVABLY_SETUP_CODE", "")
    metadata = exchange_setup_code(args.url, setup_code) if setup_code else {}
    token = metadata.get("token") or os.environ.get("PROVABLY_BEARER", "")
    if not token:
        parser.error("set PROVABLY_SETUP_CODE or PROVABLY_BEARER for the one-time sign-in")
    validate_login(args.url, token)
    session = session_metadata(args.url, token)
    metadata = {**session, **metadata}
    credentials = save_credentials(args.url, token, metadata)
    os.environ["PROVABLY_CREDENTIALS"] = str(credentials)
    result = install(args.target, args.client, url=args.url, transport="uvx")
    print(f"Configured {result['client']} client(s): {len(result['changed'])} file(s) changed")
    protocol_check(args.target, args.client)
    print("PASS: hosted MCP initialize, tools/list, Java audit, coverage, and knowledge query")
    summary = subscription_summary(metadata)
    if summary:
        print(summary)
    print('Tell Codex or Claude Code: "secure this"')


if __name__ == "__main__":
    main()
