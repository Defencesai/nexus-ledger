# nexus-ledger

**Cryptographic Merkle-Hash-Chained Flight Ledger & Compliance Evidence Exporter for Autonomous Agents.**

Built by [Defences.ai](https://defences.ai) — zero external runtime dependencies, pure Python standard library.

---

## Why `nexus-ledger`?

Autonomous AI agents execute tool calls, move funds, query sensitive databases, and mutate production systems. Standard application logs can be silently edited or truncated. `nexus-ledger` gives every agent a **tamper-evident cryptographic flight recorder** with:

- **Append-Only SHA-256 Hash Chain:** Every entry links `prev_hash -> entry_hash` over canonical JSON and hashes both inputs and outputs (`input_hash`, `output_hash`) without storing raw PII/secrets in plaintext.
- **RFC 6962 Domain-Separated Merkle Tree:** Compute a single 32-byte Merkle root over thousands of actions and generate/verify logarithmic-size inclusion proofs (`generate_proof`, `verify_proof`).
- **One-Command Compliance Evidence Bundles:** Automatically maps ledger integrity and policy decisions to **SOC 2 CC7.2**, **ISO/IEC 42001 (Clause 9.1 / Annex A.6.2.6)**, and **EU AI Act Article 12** in JSON and audit-ready Markdown.
- **Zero Runtime Dependencies:** 100% Python stdlib (`hashlib`, `json`, `os.fsync`, `argparse`).

---

## Architecture

```mermaid
flowchart LR
    A[Autonomous Agent] -->|action + input/output + decision| B[LedgerWriter]
    B -->|SHA-256 canonical hash + prev_hash| C[(Append-Only JSONL Ledger)]
    C --> D[Chain Verifier]
    C --> E[MerkleTree Builder]
    E -->|Inclusion Proofs + Root Anchor| F[ComplianceExporter]
    D -->|Integrity Attestation| F
    F --> G[SOC 2 CC7.2 / ISO 42001 / EU AI Act Art. 12]
```

---

## Quick Start

```bash
pip install -e .
```

### Python API

```python
from nexus_ledger import ComplianceExporter, LedgerWriter, MerkleTree

writer = LedgerWriter("flight.jsonl")
writer.append(
    agent_id="treasury-01",
    session_id="sess-901",
    action="wire_transfer",
    input_data={"to": "vendor-a", "usd": 1200.0},
    output_data={"tx": "TX-881"},
    policy_decision="ALLOW",
)

assert writer.verify().valid
tree = writer.merkle_tree()
proof = tree.generate_proof(0)
assert MerkleTree.verify_proof(proof, tree.root)

ComplianceExporter(writer).export_markdown("audit_report.md")
```

### CLI Usage & Real Output

```bash
nexus-ledger append --ledger flight.jsonl --agent treasury-01 --session s1 \
  --action wire_transfer --input '{"usd":1200}' --output '{"tx":"TX-881"}' --decision ALLOW
nexus-ledger append --ledger flight.jsonl --agent treasury-01 --session s1 \
  --action wire_transfer --input '{"usd":95000}' --output '{"blocked":true}' --decision DENY
nexus-ledger verify --ledger flight.jsonl
nexus-ledger merkle-root --ledger flight.jsonl --proof-index 1
nexus-ledger export-audit --ledger flight.jsonl --format md --out audit_report.md
```

```text
[OK] Appended index=0 decision=ALLOW entry_hash=0e59db1173b7d753... prev=0000000000000000...
[OK] Appended index=1 decision=DENY entry_hash=f0efff6b069557f8... prev=0e59db1173b7d753...
[VERIFIED] 2 entries intact | head=f0efff6b069557f8... | merkle_root=2985d0023bd47aa4...
Leaves:      2
Merkle Root: 2985d0023bd47aa40a94a76e0dcc59bd449995f59fb543960dc430e3b266a170
Proof[1]:   verified=True depth=1
[EXPORTED] Markdown compliance report -> audit_report.md
```

---

## Running Tests & Demo

```bash
PYTHONPATH=src pytest -v
PYTHONPATH=src python3 examples/demo_ledger.py
```

---

## License

Apache-2.0 — Copyright 2026 [Defences.ai](https://defences.ai).

---

## Enterprise, Nexus Pro Packs & Compliance

This repository ships the **Apache-2.0 open-core single-node engine**. For production multi-agent fleets and regulated enterprises, **Defences.ai** offers:

- **Nexus Runtime Pro:** Fleet-wide policy orchestration, distributed kill-switches, RBAC/SSO, and real-time SIEM/SOAR streaming.
- **Compliance & Audit Export Packs:** Automated evidence bundles mapped to **SOC2, ISO 42001, NIST AI RMF, and the EU AI Act**.
- **Enterprise Threat & Red-Team Feeds:** 250+ adversarial OWASP Agentic attack probes and continuous prompt/MCP threat signatures.

**Explore Defences.ai:** [https://defences.ai](https://defences.ai) · **Enterprise & Security Lab:** [info@defences.ai](mailto:info@defences.ai)
