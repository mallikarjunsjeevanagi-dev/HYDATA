"""Sequence-number-based replay attack detection for TrustMesh."""

from __future__ import annotations

from dataclasses import dataclass


class ReplayAttackError(Exception):
    """Raised when an incoming message reuses or regresses a sequence number."""


@dataclass(frozen=True)
class ReplayCheckResult:
    """Outcome of a monotonic sequence number verification."""

    accepted: bool
    received_seq_num: int
    last_seq_num: int
    reason: str


def check_replay(received_seq_num: int, last_seq_num: int) -> ReplayCheckResult:
    """Enforce strictly monotonic per-device sequence numbers.

    Any message with seq_num <= last_seq_num is rejected as a replay or out-of-order
    duplicate packet.
    """
    if isinstance(received_seq_num, bool) or not isinstance(received_seq_num, int):
        return ReplayCheckResult(
            accepted=False,
            received_seq_num=-1,
            last_seq_num=last_seq_num,
            reason="Sequence number must be an integer.",
        )

    if received_seq_num < 1:
        return ReplayCheckResult(
            accepted=False,
            received_seq_num=received_seq_num,
            last_seq_num=last_seq_num,
            reason=f"Invalid sequence number {received_seq_num}; must be >= 1.",
        )

    if received_seq_num <= last_seq_num:
        return ReplayCheckResult(
            accepted=False,
            received_seq_num=received_seq_num,
            last_seq_num=last_seq_num,
            reason=(
                f"Replay attack detected: received seq_num={received_seq_num} "
                f"<= last accepted seq_num={last_seq_num}."
            ),
        )

    return ReplayCheckResult(
        accepted=True,
        received_seq_num=received_seq_num,
        last_seq_num=last_seq_num,
        reason="Sequence number is fresh.",
    )
