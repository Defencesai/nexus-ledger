"""Comprehensive test suite for nexus-ledger."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nexus_ledger import (
    GENESIS_HASH,
    ComplianceExporter,
    LedgerWriter,
    MerkleProof,
    MerkleTree,
    sha256_canonical,
)
from nexus_ledger.cli import main as cli_main


def test_append_and_verify_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "flight.jsonl"
    writer = LedgerWriter(ledger)
    e0 = writer.append(
        agent_id="agent-a",
        session_id="s1",
        action="search_docs",
        input_data={"q": "soc2"},
        output_data={"hits": 3},
        policy_decision="ALLOW",
    )
    e1 = writer.append(
        agent_id="agent-a",
        session_id="s1",
        action="delete_db",
        input_data={"db": "prod"},
        output_data={"blocked": True},
        policy_decision="DENY",
    )

    assert e0.index == 0
    assert e0.prev_hash == GENESIS_HASH
    assert e1.index == 1
    assert e1.prev_hash == e0.entry_hash
    assert e0.input_hash == sha256_canonical({"q": "soc2"})

    res = writer.verify()
    assert res.valid is True
    assert res.total_entries == 2
    assert res.head_hash == e1.entry_hash


def test_resume_existing_ledger(tmp_path: Path) -> None:
    ledger = tmp_path / "resume.jsonl"
    w1 = LedgerWriter(ledger)
    e0 = w1.append(agent_id="a", session_id="s", action="step1", input_data=1, output_data=2)

    w2 = LedgerWriter(ledger)
    e1 = w2.append(agent_id="a", session_id="s", action="step2", input_data=3, output_data=4)
    assert e1.index == 1
    assert e1.prev_hash == e0.entry_hash
    assert w2.verify().valid is True


def test_invalid_policy_decision_raises(tmp_path: Path) -> None:
    writer = LedgerWriter(tmp_path / "bad.jsonl")
    with pytest.raises(ValueError, match="Invalid policy_decision"):
        writer.append(
            agent_id="a",
            session_id="s",
            action="x",
            input_data={},
            output_data={},
            policy_decision="MAYBE",
        )


def test_tamper_detection_modified_field(tmp_path: Path) -> None:
    ledger = tmp_path / "tamper.jsonl"
    writer = LedgerWriter(ledger)
    for i in range(4):
        writer.append(agent_id="a", session_id="s", action=f"act-{i}", input_data=i, output_data=i)

    lines = ledger.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[2])
    row["action"] = "act-2-forged"
    lines[2] = json.dumps(row)
    ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = LedgerWriter(ledger).verify()
    assert res.valid is False
    assert res.broken_index == 2
    assert "Entry hash mismatch" in (res.reason or "")


def test_tamper_detection_deleted_entry(tmp_path: Path) -> None:
    ledger = tmp_path / "deleted.jsonl"
    writer = LedgerWriter(ledger)
    for i in range(3):
        writer.append(agent_id="a", session_id="s", action=f"act-{i}", input_data=i, output_data=i)

    lines = ledger.read_text(encoding="utf-8").splitlines()
    del lines[1]
    ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = LedgerWriter(ledger).verify()
    assert res.valid is False
    assert res.broken_index == 1
    assert "Index discontinuity" in (res.reason or "")


def test_merkle_tree_proofs_various_sizes() -> None:
    assert MerkleTree([]).root == GENESIS_HASH

    for count in (1, 2, 3, 5, 8):
        hashes = [sha256_canonical(f"leaf-{i}") for i in range(count)]
        tree = MerkleTree(hashes)
        assert len(tree.root) == 64
        for idx in range(count):
            proof = tree.generate_proof(idx)
            assert MerkleTree.verify_proof(proof, tree.root) is True

        # Forged proof must fail
        bad = MerkleProof(
            leaf_index=0,
            entry_hash=sha256_canonical("forged"),
            leaf_hash=tree.generate_proof(0).leaf_hash,
            siblings=tree.generate_proof(0).siblings,
            root=tree.root,
        )
        assert MerkleTree.verify_proof(bad, tree.root) is False


def test_compliance_export_json_and_markdown(tmp_path: Path) -> None:
    ledger = tmp_path / "audit.jsonl"
    writer = LedgerWriter(ledger)
    writer.append(agent_id="fin-1", session_id="s1", action="read_ledger", input_data={}, output_data={}, policy_decision="ALLOW")
    writer.append(agent_id="fin-1", session_id="s1", action="wire_funds", input_data={}, output_data={}, policy_decision="DENY")

    exporter = ComplianceExporter(writer)
    json_out = tmp_path / "bundle.json"
    md_out = tmp_path / "bundle.md"

    report = exporter.export_json(json_out)
    md = exporter.export_markdown(md_out)

    assert json_out.exists()
    assert md_out.exists()
    assert report["integrity"]["valid"] is True
    assert len(report["controls"]) == 3
    assert all(c["status"] == "PASS" for c in report["controls"])
    assert "SOC 2" in md
    assert "ISO/IEC 42001" in md
    assert "EU AI Act" in md
    assert "VERIFIED INTACT" in md


def test_cli_end_to_end_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ledger = tmp_path / "cli.jsonl"
    out_md = tmp_path / "audit.md"
    out_json = tmp_path / "audit.json"

    assert cli_main([
        "append", "--ledger", str(ledger), "--agent", "ops-1", "--session", "s9",
        "--action", "deploy", "--input", '{"env":"staging"}', "--output", '{"ok":true}',
        "--decision", "ALLOW",
    ]) == 0
    assert cli_main([
        "append", "--ledger", str(ledger), "--agent", "ops-1", "--session", "s9",
        "--action", "drop_prod", "--decision", "DENY",
    ]) == 0
    assert cli_main(["verify", "--ledger", str(ledger)]) == 0
    assert cli_main(["merkle-root", "--ledger", str(ledger), "--proof-index", "1", "--json"]) == 0
    captured = capsys.readouterr().out
    assert '"proof_verified": true' in captured

    assert cli_main(["export-audit", "--ledger", str(ledger), "--format", "md", "--out", str(out_md)]) == 0
    assert cli_main(["export-audit", "--ledger", str(ledger), "--format", "json", "--out", str(out_json)]) == 0
    assert out_md.exists() and out_json.exists()

    # Tamper and verify non-zero exit code
    ledger.write_text('{"index":0,"agent_id":"x","session_id":"s","action":"a","input_hash":"0","output_hash":"0","policy_decision":"ALLOW","timestamp":"2026-01-01T00:00:00Z","prev_hash":"' + GENESIS_HASH + '","entry_hash":"deadbeef"}\n', encoding="utf-8")
    assert cli_main(["verify", "--ledger", str(ledger)]) == 1
