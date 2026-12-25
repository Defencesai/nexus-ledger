"""End-to-end demo: Merkle-hash-chained flight ledger, tamper detection, and compliance export."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from nexus_ledger import ComplianceExporter, LedgerWriter, MerkleTree


def main() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        ledger_path = tmp / "agent_flight.jsonl"
        writer = LedgerWriter(ledger_path)

        # 1. Record autonomous agent actions
        events = [
            ("treasury-agent-01", "sess-901", "query_balance", {"account": "ops-usd"}, {"balance": 48200.0}, "ALLOW"),
            ("treasury-agent-01", "sess-901", "wire_transfer", {"to": "vendor-a", "usd": 1200.0}, {"tx": "TX-881"}, "ALLOW"),
            ("treasury-agent-01", "sess-901", "wire_transfer", {"to": "unknown-acct", "usd": 95000.0}, {"blocked": True}, "DENY"),
            ("compliance-agent-02", "sess-901", "flag_anomaly", {"tx_attempt": 95000.0}, {"ticket": "SEC-404"}, "ESCALATE"),
        ]
        for agent, sess, action, inp, out, dec in events:
            entry = writer.append(
                agent_id=agent,
                session_id=sess,
                action=action,
                input_data=inp,
                output_data=out,
                policy_decision=dec,
                metadata={"env": "production"},
            )
            print(f"Recorded [{entry.index}] {entry.action:15s} decision={entry.policy_decision:8s} hash={entry.entry_hash[:14]}...")

        # 2. Verify full hash chain & Merkle inclusion proof
        verification = writer.verify()
        tree = writer.merkle_tree()
        proof = tree.generate_proof(2)
        proof_ok = MerkleTree.verify_proof(proof, tree.root)
        print(f"\nChain Valid: {verification.valid} | Entries: {verification.total_entries}")
        print(f"Merkle Root: {tree.root}")
        print(f"Proof[2] Valid: {proof_ok} (siblings={len(proof.siblings)})")

        # 3. Export SOC2 / ISO 42001 / EU AI Act Markdown audit report
        audit_md = tmp / "compliance_report.md"
        exporter = ComplianceExporter(writer)
        exporter.export_markdown(audit_md)
        print(f"Compliance report written: {audit_md.name} ({audit_md.stat().st_size} bytes)")

        # 4. Demonstrate cryptographic tamper detection
        tampered_path = tmp / "tampered.jsonl"
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
        row = json.loads(lines[1])
        row["policy_decision"] = "DENY"  # attacker alters historical decision
        lines[1] = json.dumps(row)
        tampered_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        tamper_check = LedgerWriter(tampered_path).verify()
        print(f"\nTamper Test -> valid={tamper_check.valid} | broken_index={tamper_check.broken_index}")
        print(f"Reason: {tamper_check.reason}")


if __name__ == "__main__":
    main()
