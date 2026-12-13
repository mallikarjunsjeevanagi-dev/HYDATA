"""Unit tests for sequence-number-based replay attack detection."""

from backend.security.replay_detection import check_replay


def test_monotonic_sequence_accepted():
    res = check_replay(received_seq_num=1, last_seq_num=0)
    assert res.accepted is True

    res2 = check_replay(received_seq_num=5, last_seq_num=4)
    assert res2.accepted is True


def test_duplicate_or_older_sequence_rejected():
    dup = check_replay(received_seq_num=4, last_seq_num=4)
    assert dup.accepted is False
    assert "Replay attack detected" in dup.reason

    older = check_replay(received_seq_num=2, last_seq_num=4)
    assert older.accepted is False


def test_non_positive_or_invalid_sequence_rejected():
    assert check_replay(0, 0).accepted is False
    assert check_replay(-3, 0).accepted is False
    assert check_replay(True, 0).accepted is False  # type: ignore[arg-type]
