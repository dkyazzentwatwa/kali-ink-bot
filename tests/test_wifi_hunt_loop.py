"""Tests for the autonomous WiFi hunt tick and the active-op scope guard."""

import pytest

from core.heartbeat import Heartbeat, HeartbeatConfig
from core.personality import Personality, Mood
from core.mode_manager import ModeManager, OperationMode


class _FakeDB:
    def __init__(self, stats):
        self._stats = stats

    def get_stats(self):
        return self._stats


class _FakeDisplay:
    def __init__(self):
        self.hunt = {}

    def set_hunt_stats(self, **kwargs):
        self.hunt.update(kwargs)


@pytest.mark.asyncio
async def test_hunt_tick_disabled_is_noop():
    p = Personality(name="T")
    db = _FakeDB({"targets": 5, "handshakes": 2, "handshakes_cracked": 0})
    hb = Heartbeat(p, wifi_db=db, config=HeartbeatConfig(enable_wifi_hunt=False))
    assert await hb._behavior_wifi_hunt_tick() is None


@pytest.mark.asyncio
async def test_hunt_tick_pushes_stats_and_narrates_new_handshake():
    p = Personality(name="T")
    display = _FakeDisplay()
    db = _FakeDB({"targets": 5, "handshakes": 2, "handshakes_cracked": 0})
    hb = Heartbeat(
        p, display_manager=display, wifi_db=db,
        config=HeartbeatConfig(enable_wifi_hunt=True),
    )

    # First tick primes counters (no narration) but still pushes stats.
    assert await hb._behavior_wifi_hunt_tick() is None
    assert display.hunt["networks"] == 5
    assert display.hunt["handshakes"] == 2
    assert display.hunt["hunting"] is True

    # A new handshake lands -> narration + excited mood.
    db._stats["handshakes"] = 3
    msg = await hb._behavior_wifi_hunt_tick()
    assert msg is not None and "handshake" in msg.lower()
    assert p.mood.current == Mood.EXCITED


@pytest.mark.asyncio
async def test_hunt_tick_narrates_crack():
    p = Personality(name="T")
    db = _FakeDB({"targets": 5, "handshakes": 3, "handshakes_cracked": 0})
    hb = Heartbeat(p, wifi_db=db, config=HeartbeatConfig(enable_wifi_hunt=True))

    await hb._behavior_wifi_hunt_tick()  # prime
    db._stats["handshakes_cracked"] = 1
    msg = await hb._behavior_wifi_hunt_tick()
    assert msg is not None and "crack" in msg.lower()
    assert p.mood.current == Mood.COOL


@pytest.mark.asyncio
async def test_scope_allowlist_blocks_out_of_scope_deauth():
    mm = ModeManager(
        default_mode=OperationMode.WIFI_ACTIVE,
        scope_allowlist=["AA:BB:CC:DD:EE:FF"],
    )
    ok, msg = await mm.wifi_deauth("11:22:33:44:55:66")
    assert ok is False
    assert "scope" in msg.lower()


@pytest.mark.asyncio
async def test_deauth_requires_active_mode():
    mm = ModeManager(default_mode=OperationMode.WIFI_PASSIVE)
    ok, msg = await mm.wifi_deauth("AA:BB:CC:DD:EE:FF")
    assert ok is False
    assert "active" in msg.lower()
