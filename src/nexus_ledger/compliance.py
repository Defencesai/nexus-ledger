"""Compliance evidence exporter mapping agent flight ledgers to SOC2, ISO 42001, and EU AI Act."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ledger import LedgerEntry, LedgerWriter, MerkleTree, VerificationResult

SUPPORTED_FRAMEWORKS = ("soc2", "iso42001", "eu_ai_act")


@dataclass(frozen=True)
class FrameworkControlResult:
    framework: str
    control_id: str
    title: str
    status: str  # PASS | ATTENTION | FAIL
    evidence_summary: str
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": self.framework,
            "control_id": self.control_id,
            "title": self.title,
            "status": self.status,
            "evidence_summary": self.evidence_summary,
            "metrics": self.metrics,
        }


class ComplianceExporter:
    """Generates tamper-evident audit bundles for SOC2 CC7.2, ISO/IEC 42001, and EU AI Act Art. 12."""

    def __init__(self, ledger: LedgerWriter) -> None:
        self.ledger = ledger

    def build_report(
        self,
        frameworks: tuple[str, ...] | list[str] | None = None,
    ) -> dict[str, Any]:
        selected = tuple(
            f.strip().lower() for f in (frameworks or SUPPORTED_FRAMEWORKS) if f.strip()
        )
        unknown = [f for f in selected if f not in SUPPORTED_FRAMEWORKS]
        if unknown:
            raise ValueError(
                f"Unsupported compliance frameworks: {unknown}. Choose from {SUPPORTED_FRAMEWORKS}."
            )

        verification = self.ledger.verify()
        entries = self.ledger.read_entries() if self.ledger.path.exists() else []
        tree = MerkleTree([e.entry_hash for e in entries])

        decision_counts = Counter(e.policy_decision for e in entries)
        agent_ids = sorted({e.agent_id for e in entries})
        session_ids = sorted({e.session_id for e in entries})
        actions = Counter(e.action for e in entries)

        controls: list[FrameworkControlResult] = []
        if "soc2" in selected:
            controls.append(self._eval_soc2(entries, verification, decision_counts))
        if "iso42001" in selected:
            controls.append(self._eval_iso42001(entries, verification, agent_ids, session_ids))
        if "eu_ai_act" in selected:
            controls.append(self._eval_eu_ai_act(entries, verification, tree))

        sample_proofs: list[dict[str, Any]] = []
        if entries:
            sample_indices = sorted({0, len(entries) // 2, len(entries) - 1})
            for idx in sample_indices:
                sample_proofs.append(tree.generate_proof(idx).to_dict())

        generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        return {
            "report_schema": "defences.ai/nexus-ledger/compliance-bundle/v1",
            "generated_at": generated_at,
            "ledger_path": str(self.ledger.path),
            "integrity": verification.to_dict(),
            "summary": {
                "total_events": len(entries),
                "unique_agents": len(agent_ids),
                "agent_ids": agent_ids,
                "unique_sessions": len(session_ids),
                "policy_decisions": dict(decision_counts),
                "top_actions": dict(actions.most_common(10)),
            },
            "controls": [c.to_dict() for c in controls],
            "sample_merkle_proofs": sample_proofs,
        }

    def _eval_soc2(
        self,
        entries: list[LedgerEntry],
        verification: VerificationResult,
        decisions: Counter[str],
    ) -> FrameworkControlResult:
        denied = decisions.get("DENY", 0)
        escalated = decisions.get("ESCALATE", 0) + decisions.get("REQUIRE_APPROVAL", 0)
        if not verification.valid:
            status = "FAIL"
            summary = f"Ledger integrity failed: {verification.reason}"
        elif not entries:
            status = "ATTENTION"
            summary = "Ledger is cryptographically valid but contains zero monitored events."
        else:
            status = "PASS"
            summary = (
                f"Continuous tamper-evident monitoring verified across {len(entries)} events "
                f"({denied} denied, {escalated} escalated/approval-gated)."
            )
        return FrameworkControlResult(
            framework="SOC 2",
            control_id="CC7.2",
            title="System Monitoring & Anomaly Detection",
            status=status,
            evidence_summary=summary,
            metrics={
                "chain_intact": verification.valid,
                "events_monitored": len(entries),
                "denied_events": denied,
                "escalated_or_gated_events": escalated,
            },
        )

    def _eval_iso42001(
        self,
        entries: list[LedgerEntry],
        verification: VerificationResult,
        agent_ids: list[str],
        session_ids: list[str],
    ) -> FrameworkControlResult:
        all_have_hashes = all(bool(e.input_hash and e.output_hash) for e in entries)
        if not verification.valid or not all_have_hashes:
            status = "FAIL"
            summary = "AI operational logging failed cryptographic integrity or hash completeness."
        elif not entries:
            status = "ATTENTION"
            summary = "No AI operational events recorded yet."
        else:
            status = "PASS"
            summary = (
                f"Full AI lifecycle traceability recorded for {len(agent_ids)} agent(s) across "
                f"{len(session_ids)} session(s) with immutable input/output SHA-256 digests."
            )
        return FrameworkControlResult(
            framework="ISO/IEC 42001",
            control_id="Clause 9.1 / Annex A.6.2.6",
            title="AI System Event Logging & Operational Traceability",
            status=status,
            evidence_summary=summary,
            metrics={
                "unique_agents": len(agent_ids),
                "unique_sessions": len(session_ids),
                "input_output_hashes_complete": all_have_hashes,
                "merkle_root": verification.merkle_root,
            },
        )

    def _eval_eu_ai_act(
        self,
        entries: list[LedgerEntry],
        verification: VerificationResult,
        tree: MerkleTree,
    ) -> FrameworkControlResult:
        has_timestamps = all(bool(e.timestamp) for e in entries)
        if not verification.valid or not has_timestamps:
            status = "FAIL"
            summary = "Automatic record-keeping failed tamper-evidence or timestamp completeness."
        elif not entries:
            status = "ATTENTION"
            summary = "Ledger initialized; awaiting operational events for Article 12 retention."
        else:
            status = "PASS"
            summary = (
                f"Automatic event logging active from {verification.first_timestamp} to "
                f"{verification.last_timestamp}; Merkle root {tree.root[:16]}... anchors "
                f"{len(entries)} immutable decision records."
            )
        return FrameworkControlResult(
            framework="EU AI Act",
            control_id="Article 12",
            title="Record-Keeping & Automatic Event Logging",
            status=status,
            evidence_summary=summary,
            metrics={
                "period_start": verification.first_timestamp,
                "period_end": verification.last_timestamp,
                "immutable_records": len(entries),
                "merkle_root": tree.root,
            },
        )

    def export_json(
        self,
        output_path: str | Path,
        frameworks: tuple[str, ...] | list[str] | None = None,
    ) -> dict[str, Any]:
        report = self.build_report(frameworks=frameworks)
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return report

    def export_markdown(
        self,
        output_path: str | Path,
        frameworks: tuple[str, ...] | list[str] | None = None,
    ) -> str:
        report = self.build_report(frameworks=frameworks)
        integrity = report["integrity"]
        summary = report["summary"]
        status_badge = "VERIFIED INTACT" if integrity["valid"] else "INTEGRITY FAILURE"

        lines = [
            "# Autonomous Agent Compliance Evidence Report",
            "",
            f"- **Generated (UTC):** `{report['generated_at']}`",
            f"- **Ledger Source:** `{report['ledger_path']}`",
            f"- **Chain Status:** **{status_badge}**",
            f"- **Total Events:** {summary['total_events']}",
            f"- **Head Hash:** `{integrity['head_hash']}`",
            f"- **Merkle Root:** `{integrity['merkle_root']}`",
            "",
            "## Policy Decision Breakdown",
            "",
            "| Decision | Count |",
            "| --- | ---: |",
        ]
        for decision, count in sorted(summary["policy_decisions"].items()):
            lines.append(f"| `{decision}` | {count} |")
        if not summary["policy_decisions"]:
            lines.append("| *(none)* | 0 |")

        lines.extend([
            "",
            "## Framework Control Attestations",
            "",
            "| Framework | Control | Title | Status | Evidence Summary |",
            "| --- | --- | --- | --- | --- |",
        ])
        for ctrl in report["controls"]:
            lines.append(
                f"| {ctrl['framework']} | `{ctrl['control_id']}` | {ctrl['title']} "
                f"| **{ctrl['status']}** | {ctrl['evidence_summary']} |"
            )

        if report["sample_merkle_proofs"]:
            lines.extend([
                "",
                "## Sample Merkle Inclusion Proofs",
                "",
                "| Leaf Index | Entry Hash | Proof Depth | Root Anchor |",
                "| ---: | --- | ---: | --- |",
            ])
            for proof in report["sample_merkle_proofs"]:
                lines.append(
                    f"| {proof['leaf_index']} | `{proof['entry_hash'][:16]}...` "
                    f"| {len(proof['siblings'])} | `{proof['root'][:16]}...` |"
                )

        lines.extend([
            "",
            "---",
            "*Generated by [nexus-ledger](https://defences.ai) — Cryptographic Flight Ledger for Autonomous Agents.*",
            "",
        ])
        markdown = "\n".join(lines)
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(markdown, encoding="utf-8")
        return markdown
