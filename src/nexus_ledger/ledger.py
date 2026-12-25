"""Append-only SHA-256 hash-chained flight ledger and RFC 6962-style Merkle tree."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
VALID_DECISIONS = frozenset({"ALLOW", "DENY", "REQUIRE_APPROVAL", "ESCALATE"})


def sha256_canonical(data: Any) -> str:
    """Return a deterministic SHA-256 hex digest over canonical JSON."""
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    else:
        raw = json.dumps(
            data,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _merkle_leaf_hash(hex_digest: str) -> str:
    """Domain-separated leaf hash (0x00 || bytes) to prevent second-preimage attacks."""
    return hashlib.sha256(b"\x00" + bytes.fromhex(hex_digest)).hexdigest()


def _merkle_node_hash(left_hex: str, right_hex: str) -> str:
    """Domain-separated internal node hash (0x01 || left || right)."""
    return hashlib.sha256(
        b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    ).hexdigest()


@dataclass(frozen=True)
class LedgerEntry:
    """Single immutable, hash-chained record in an agent flight ledger."""

    index: int
    agent_id: str
    session_id: str
    action: str
    input_hash: str
    output_hash: str
    policy_decision: str
    timestamp: str
    prev_hash: str
    entry_hash: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def payload_for_hashing(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "action": self.action,
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
            "policy_decision": self.policy_decision,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "metadata": self.metadata,
        }

    def compute_hash(self) -> str:
        return sha256_canonical(self.payload_for_hashing())

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "action": self.action,
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
            "policy_decision": self.policy_decision,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LedgerEntry":
        return cls(
            index=int(data["index"]),
            agent_id=str(data["agent_id"]),
            session_id=str(data["session_id"]),
            action=str(data["action"]),
            input_hash=str(data["input_hash"]),
            output_hash=str(data["output_hash"]),
            policy_decision=str(data["policy_decision"]),
            timestamp=str(data["timestamp"]),
            prev_hash=str(data["prev_hash"]),
            entry_hash=str(data["entry_hash"]),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass(frozen=True)
class VerificationResult:
    """Result of verifying an entire hash-chained flight ledger."""

    valid: bool
    total_entries: int
    first_timestamp: str | None
    last_timestamp: str | None
    head_hash: str
    merkle_root: str
    broken_index: int | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "total_entries": self.total_entries,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "head_hash": self.head_hash,
            "merkle_root": self.merkle_root,
            "broken_index": self.broken_index,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class MerkleProof:
    """Cryptographic inclusion proof for a single ledger entry in a MerkleTree."""

    leaf_index: int
    entry_hash: str
    leaf_hash: str
    siblings: tuple[tuple[str, str], ...]
    root: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "entry_hash": self.entry_hash,
            "leaf_hash": self.leaf_hash,
            "siblings": [{"position": pos, "hash": digest} for pos, digest in self.siblings],
            "root": self.root,
        }


class MerkleTree:
    """Binary SHA-256 Merkle tree with domain-separated hashing and inclusion proofs."""

    def __init__(self, entry_hashes: list[str]) -> None:
        self._entry_hashes = list(entry_hashes)
        self._levels: list[list[str]] = []
        if not entry_hashes:
            self._root = GENESIS_HASH
            return

        current = [_merkle_leaf_hash(h) for h in entry_hashes]
        self._levels.append(current)
        while len(current) > 1:
            next_level: list[str] = []
            for i in range(0, len(current), 2):
                left = current[i]
                right = current[i + 1] if i + 1 < len(current) else current[i]
                next_level.append(_merkle_node_hash(left, right))
            self._levels.append(next_level)
            current = next_level
        self._root = current[0]

    @property
    def root(self) -> str:
        return self._root

    @property
    def leaf_count(self) -> int:
        return len(self._entry_hashes)

    def generate_proof(self, index: int) -> MerkleProof:
        """Generate an inclusion proof for the entry at `index`."""
        if index < 0 or index >= len(self._entry_hashes):
            raise IndexError(f"Leaf index {index} out of range (0..{len(self._entry_hashes) - 1})")

        siblings: list[tuple[str, str]] = []
        idx = index
        for level in self._levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1 if idx + 1 < len(level) else idx
                siblings.append(("right", level[sib_idx]))
            else:
                siblings.append(("left", level[idx - 1]))
            idx //= 2

        return MerkleProof(
            leaf_index=index,
            entry_hash=self._entry_hashes[index],
            leaf_hash=self._levels[0][index],
            siblings=tuple(siblings),
            root=self._root,
        )

    @staticmethod
    def verify_proof(proof: MerkleProof, expected_root: str | None = None) -> bool:
        """Verify that a MerkleProof hashes cleanly up to the expected root."""
        target_root = expected_root or proof.root
        computed = _merkle_leaf_hash(proof.entry_hash)
        if computed != proof.leaf_hash:
            return False
        for position, sibling_hash in proof.siblings:
            if position == "left":
                computed = _merkle_node_hash(sibling_hash, computed)
            elif position == "right":
                computed = _merkle_node_hash(computed, sibling_hash)
            else:
                return False
        return computed == target_root


class LedgerWriter:
    """Append-only JSONL flight ledger with SHA-256 hash chaining and tamper verification."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._next_index = 0
        self._head_hash = GENESIS_HASH
        if self.path.exists() and self.path.stat().st_size > 0:
            entries = self.read_entries()
            if entries:
                last = entries[-1]
                self._next_index = last.index + 1
                self._head_hash = last.entry_hash

    def append(
        self,
        *,
        agent_id: str,
        session_id: str,
        action: str,
        input_data: Any,
        output_data: Any,
        policy_decision: str = "ALLOW",
        metadata: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> LedgerEntry:
        """Append a single cryptographically chained event to the ledger."""
        decision = policy_decision.upper()
        if decision not in VALID_DECISIONS:
            raise ValueError(
                f"Invalid policy_decision {policy_decision!r}. Expected one of {sorted(VALID_DECISIONS)}."
            )

        ts = timestamp or _utc_now_iso()
        in_hash = sha256_canonical(input_data)
        out_hash = sha256_canonical(output_data)
        meta = dict(metadata or {})

        draft = LedgerEntry(
            index=self._next_index,
            agent_id=agent_id,
            session_id=session_id,
            action=action,
            input_hash=in_hash,
            output_hash=out_hash,
            policy_decision=decision,
            timestamp=ts,
            prev_hash=self._head_hash,
            entry_hash="",
            metadata=meta,
        )
        entry_hash = draft.compute_hash()
        entry = LedgerEntry(
            index=draft.index,
            agent_id=draft.agent_id,
            session_id=draft.session_id,
            action=draft.action,
            input_hash=draft.input_hash,
            output_hash=draft.output_hash,
            policy_decision=draft.policy_decision,
            timestamp=draft.timestamp,
            prev_hash=draft.prev_hash,
            entry_hash=entry_hash,
            metadata=draft.metadata,
        )

        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry.to_dict(), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())

        self._next_index += 1
        self._head_hash = entry.entry_hash
        return entry

    def read_entries(self) -> list[LedgerEntry]:
        """Load all entries from the JSONL ledger file."""
        if not self.path.exists():
            return []
        entries: list[LedgerEntry] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line_num, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    data = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Corrupted JSON on line {line_num}: {exc}") from exc
                entries.append(LedgerEntry.from_dict(data))
        return entries

    def merkle_tree(self) -> MerkleTree:
        """Build a MerkleTree over all entry hashes in the ledger."""
        entries = self.read_entries()
        return MerkleTree([e.entry_hash for e in entries])

    def verify(self) -> VerificationResult:
        """Verify sequential indices, prev_hash continuity, and SHA-256 entry hashes."""
        if not self.path.exists():
            return VerificationResult(
                valid=False,
                total_entries=0,
                first_timestamp=None,
                last_timestamp=None,
                head_hash=GENESIS_HASH,
                merkle_root=GENESIS_HASH,
                broken_index=None,
                reason=f"Ledger file not found: {self.path}",
            )

        try:
            entries = self.read_entries()
        except ValueError as exc:
            return VerificationResult(
                valid=False,
                total_entries=0,
                first_timestamp=None,
                last_timestamp=None,
                head_hash=GENESIS_HASH,
                merkle_root=GENESIS_HASH,
                broken_index=0,
                reason=str(exc),
            )

        if not entries:
            return VerificationResult(
                valid=True,
                total_entries=0,
                first_timestamp=None,
                last_timestamp=None,
                head_hash=GENESIS_HASH,
                merkle_root=GENESIS_HASH,
            )

        expected_prev = GENESIS_HASH
        for expected_idx, entry in enumerate(entries):
            if entry.index != expected_idx:
                return VerificationResult(
                    valid=False,
                    total_entries=len(entries),
                    first_timestamp=entries[0].timestamp,
                    last_timestamp=entries[-1].timestamp,
                    head_hash=entries[-1].entry_hash,
                    merkle_root=MerkleTree([e.entry_hash for e in entries]).root,
                    broken_index=expected_idx,
                    reason=f"Index discontinuity: expected {expected_idx}, found {entry.index}",
                )
            if entry.prev_hash != expected_prev:
                return VerificationResult(
                    valid=False,
                    total_entries=len(entries),
                    first_timestamp=entries[0].timestamp,
                    last_timestamp=entries[-1].timestamp,
                    head_hash=entries[-1].entry_hash,
                    merkle_root=MerkleTree([e.entry_hash for e in entries]).root,
                    broken_index=entry.index,
                    reason=(
                        f"Chain break at index {entry.index}: "
                        f"prev_hash {entry.prev_hash[:12]}... != expected {expected_prev[:12]}..."
                    ),
                )
            recomputed = entry.compute_hash()
            if entry.entry_hash != recomputed:
                return VerificationResult(
                    valid=False,
                    total_entries=len(entries),
                    first_timestamp=entries[0].timestamp,
                    last_timestamp=entries[-1].timestamp,
                    head_hash=entries[-1].entry_hash,
                    merkle_root=MerkleTree([e.entry_hash for e in entries]).root,
                    broken_index=entry.index,
                    reason=(
                        f"Entry hash mismatch at index {entry.index}: "
                        f"recorded {entry.entry_hash[:12]}... != recomputed {recomputed[:12]}..."
                    ),
                )
            expected_prev = entry.entry_hash

        tree = MerkleTree([e.entry_hash for e in entries])
        return VerificationResult(
            valid=True,
            total_entries=len(entries),
            first_timestamp=entries[0].timestamp,
            last_timestamp=entries[-1].timestamp,
            head_hash=entries[-1].entry_hash,
            merkle_root=tree.root,
        )
