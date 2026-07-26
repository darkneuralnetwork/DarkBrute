from datetime import datetime

from darkbrute.authorization import enforce_maintenance_window


def test_window_disabled_always_allowed():
    allowed, reason = enforce_maintenance_window(
        enabled=False, start="22:00", end="04:00", outside_acknowledged=False,
        now=datetime(2026, 7, 13, 12, 0))
    assert allowed and "disabled" in reason


def test_inside_window_allowed():
    allowed, _ = enforce_maintenance_window(
        enabled=True, start="22:00", end="04:00", outside_acknowledged=False,
        now=datetime(2026, 7, 13, 23, 0))
    assert allowed


def test_outside_window_blocked_without_ack():
    allowed, reason = enforce_maintenance_window(
        enabled=True, start="22:00", end="04:00", outside_acknowledged=False,
        now=datetime(2026, 7, 13, 12, 0))
    assert not allowed
    assert "outside maintenance window" in reason


def test_outside_window_allowed_with_ack():
    allowed, reason = enforce_maintenance_window(
        enabled=True, start="22:00", end="04:00", outside_acknowledged=True,
        now=datetime(2026, 7, 13, 12, 0))
    assert allowed and "acknowledged" in reason
