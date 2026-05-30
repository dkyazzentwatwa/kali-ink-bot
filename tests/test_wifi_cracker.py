"""Tests for the offline WiFi handshake cracker."""

import os

import pytest

from core.wifi_cracker import WiFiCracker, CrackResult, _AIRCRACK_KEY_RE
from core.wifi_db import WiFiDB, CaptureType


@pytest.fixture
def db(temp_data_dir):
    return WiFiDB(db_path=os.path.join(temp_data_dir, "wifi.db"))


@pytest.fixture
def cracker(db):
    return WiFiCracker(db=db, wordlist="/nonexistent/wordlist.txt")


def test_aircrack_key_regex():
    out = "Some noise\n\n                 KEY FOUND! [ hunter2 ]\n\nMaster Key ..."
    m = _AIRCRACK_KEY_RE.search(out)
    assert m and m.group(1) == "hunter2"


def test_tools_available_shape(cracker):
    tools = cracker.tools_available()
    assert set(tools) == {"aircrack-ng", "hashcat", "hcxpcapngtool"}
    assert all(isinstance(v, bool) for v in tools.values())


def test_wordlist_missing(cracker):
    assert cracker.wordlist_path() is None
    assert cracker.wordlist_path("/also/missing") is None


@pytest.mark.asyncio
async def test_crack_missing_handshake(cracker):
    result = await cracker.crack_handshake(999)
    assert isinstance(result, CrackResult)
    assert not result.cracked
    assert "not found" in result.error


@pytest.mark.asyncio
async def test_crack_missing_capture_file(cracker, db):
    hs = db.save_handshake(
        target_id=1, bssid="AA:BB:CC:DD:EE:FF",
        capture_type=CaptureType.HANDSHAKE if hasattr(CaptureType, "HANDSHAKE") else list(CaptureType)[0],
        file_path="/nope/missing.pcap", ssid="TestNet",
    )
    result = await cracker.crack_handshake(hs.id)
    assert not result.cracked
    assert "capture file missing" in result.error


@pytest.mark.asyncio
async def test_crack_success_marks_db(cracker, db, temp_data_dir, monkeypatch):
    # Create a dummy capture file and a real wordlist so we reach the tool stage.
    cap = os.path.join(temp_data_dir, "cap.pcap")
    open(cap, "w").close()
    wl = os.path.join(temp_data_dir, "words.txt")
    with open(wl, "w") as f:
        f.write("hunter2\n")
    cracker.wordlist = wl

    hs = db.save_handshake(
        target_id=1, bssid="AA:BB:CC:DD:EE:FF",
        capture_type=list(CaptureType)[0],
        file_path=cap, ssid="TestNet",
    )

    # Pretend aircrack-ng exists and found the key.
    monkeypatch.setattr("core.wifi_cracker.shutil.which", lambda name: "/usr/bin/" + name)

    async def fake_run(args, timeout):
        return 0, "KEY FOUND! [ hunter2 ]", ""

    monkeypatch.setattr(cracker, "_run", staticmethod(fake_run))

    result = await cracker.crack_handshake(hs.id)
    assert result.cracked
    assert result.password == "hunter2"

    # DB should now reflect the cracked handshake.
    refreshed = db.get_handshake(hs.id)
    assert refreshed.cracked
    assert refreshed.password == "hunter2"


@pytest.mark.asyncio
async def test_crack_tool_missing_is_honest(cracker, db, temp_data_dir, monkeypatch):
    cap = os.path.join(temp_data_dir, "cap.pcap")
    open(cap, "w").close()
    wl = os.path.join(temp_data_dir, "words.txt")
    with open(wl, "w") as f:
        f.write("x\n")
    cracker.wordlist = wl

    hs = db.save_handshake(
        target_id=1, bssid="AA:BB:CC:DD:EE:FF",
        capture_type=list(CaptureType)[0], file_path=cap,
    )

    monkeypatch.setattr("core.wifi_cracker.shutil.which", lambda name: None)
    result = await cracker.crack_handshake(hs.id)
    assert not result.cracked
    assert "not installed" in result.error
