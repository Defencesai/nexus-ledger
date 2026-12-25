"""Command-line interface for nexus-ledger."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .compliance import ComplianceExporter
from .ledger import LedgerWriter, MerkleTree


def _parse_json_or_str(raw: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def cmd_append(args: argparse.Namespace) -> int:
    writer = LedgerWriter(args.ledger)
    meta = json.loads(args.meta) if args.meta else {}
    entry = writer.append(
        agent_id=args.agent,
        session_id=args.session,
        action=args.action,
        input_data=_parse_json_or_str(args.input),
        output_data=_parse_json_or_str(args.output),
        policy_decision=args.decision,
        metadata=meta,
    )
    if args.json:
        print(json.dumps(entry.to_dict(), indent=2))
    else:
        print(
            f"[OK] Appended index={entry.index} decision={entry.policy_decision} "
            f"entry_hash={entry.entry_hash[:16]}... prev={entry.prev_hash[:16]}..."
        )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    writer = LedgerWriter(args.ledger)
    result = writer.verify()
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    elif result.valid:
        print(
            f"[VERIFIED] {result.total_entries} entries intact | "
            f"head={result.head_hash[:16]}... | merkle_root={result.merkle_root[:16]}..."
        )
    else:
        print(
            f"[TAMPER DETECTED] index={result.broken_index} | reason={result.reason}",
            file=sys.stderr,
        )
    return 0 if result.valid else 1


def cmd_merkle_root(args: argparse.Namespace) -> int:
    writer = LedgerWriter(args.ledger)
    if not Path(args.ledger).exists():
        print(f"Ledger file not found: {args.ledger}", file=sys.stderr)
        return 1
    tree = writer.merkle_tree()
    payload: dict[str, Any] = {
        "leaf_count": tree.leaf_count,
        "merkle_root": tree.root,
    }
    if args.proof_index is not None:
        proof = tree.generate_proof(args.proof_index)
        payload["proof"] = proof.to_dict()
        payload["proof_verified"] = MerkleTree.verify_proof(proof, tree.root)

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Leaves:      {tree.leaf_count}")
        print(f"Merkle Root: {tree.root}")
        if args.proof_index is not None:
            print(
                f"Proof[{args.proof_index}]:   "
                f"verified={payload['proof_verified']} depth={len(payload['proof']['siblings'])}"
            )
    return 0


def cmd_export_audit(args: argparse.Namespace) -> int:
    writer = LedgerWriter(args.ledger)
    exporter = ComplianceExporter(writer)
    frameworks = [f.strip() for f in args.frameworks.split(",") if f.strip()] if args.frameworks else None
    if args.format == "json":
        report = exporter.export_json(args.out, frameworks=frameworks)
        print(
            f"[EXPORTED] JSON compliance bundle -> {args.out} "
            f"(events={report['summary']['total_events']}, valid={report['integrity']['valid']})"
        )
    else:
        exporter.export_markdown(args.out, frameworks=frameworks)
        print(f"[EXPORTED] Markdown compliance report -> {args.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nexus-ledger",
        description="Cryptographic Merkle-hash-chained flight ledger & compliance exporter for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_app = sub.add_parser("append", help="Append a hash-chained event to a ledger.")
    p_app.add_argument("--ledger", required=True, help="Path to JSONL ledger file.")
    p_app.add_argument("--agent", required=True, help="Agent identifier.")
    p_app.add_argument("--session", required=True, help="Session identifier.")
    p_app.add_argument("--action", required=True, help="Action or tool name.")
    p_app.add_argument("--input", default="{}", help="Input payload (JSON or string).")
    p_app.add_argument("--output", default="{}", help="Output payload (JSON or string).")
    p_app.add_argument(
        "--decision",
        default="ALLOW",
        choices=["ALLOW", "DENY", "REQUIRE_APPROVAL", "ESCALATE"],
        help="Policy decision.",
    )
    p_app.add_argument("--meta", default=None, help="Optional JSON metadata object.")
    p_app.add_argument("--json", action="store_true", help="Output JSON.")
    p_app.set_defaults(func=cmd_append)

    p_ver = sub.add_parser("verify", help="Verify hash chain integrity of a ledger.")
    p_ver.add_argument("--ledger", required=True, help="Path to JSONL ledger file.")
    p_ver.add_argument("--json", action="store_true", help="Output JSON.")
    p_ver.set_defaults(func=cmd_verify)

    p_mr = sub.add_parser("merkle-root", help="Compute Merkle root and optional inclusion proof.")
    p_mr.add_argument("--ledger", required=True, help="Path to JSONL ledger file.")
    p_mr.add_argument("--proof-index", type=int, default=None, help="Generate inclusion proof for index.")
    p_mr.add_argument("--json", action="store_true", help="Output JSON.")
    p_mr.set_defaults(func=cmd_merkle_root)

    p_exp = sub.add_parser("export-audit", help="Export SOC2 / ISO 42001 / EU AI Act evidence bundle.")
    p_exp.add_argument("--ledger", required=True, help="Path to JSONL ledger file.")
    p_exp.add_argument("--format", choices=["md", "json"], default="md", help="Output format.")
    p_exp.add_argument("--out", required=True, help="Destination file path.")
    p_exp.add_argument(
        "--frameworks",
        default="soc2,iso42001,eu_ai_act",
        help="Comma-separated frameworks (soc2,iso42001,eu_ai_act).",
    )
    p_exp.set_defaults(func=cmd_export_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
