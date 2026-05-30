"""
Kali Ink Bot - WiFi Handshake Cracker

Offline cracking pipeline for captured WPA/WPA2 handshakes and PMKIDs.

Reads captured handshakes from the WiFi database, runs them against a
wordlist with aircrack-ng (or hashcat mode 22000), and records recovered
keys back into the database.

This is a *local, offline* operation against handshakes the user has already
captured from networks they are authorized to test. It never touches the radio.

External tools (install via apt on Kali, not pip):
- aircrack-ng       (primary cracker, .cap/.pcap)
- hcxpcapngtool     (convert pcapng -> hashcat 22000 format)
- hashcat           (GPU/CPU cracker, mode 22000)
"""

import asyncio
import logging
import re
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .rate_limiter import OperationType, RateLimiter
from .wifi_db import Handshake, WiFiDB

logger = logging.getLogger(__name__)

DEFAULT_WORDLIST = "/usr/share/wordlists/rockyou.txt"

# aircrack-ng prints e.g.:  KEY FOUND! [ password123 ]
_AIRCRACK_KEY_RE = re.compile(r"KEY FOUND!\s*\[\s*(.*?)\s*\]")


@dataclass
class CrackResult:
    """Outcome of a single crack attempt."""
    handshake_id: int
    bssid: str
    ssid: Optional[str]
    cracked: bool
    password: Optional[str] = None
    elapsed_sec: float = 0.0
    tool: str = "aircrack-ng"
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "handshake_id": self.handshake_id,
            "bssid": self.bssid,
            "ssid": self.ssid,
            "cracked": self.cracked,
            "password": self.password if self.cracked else None,
            "elapsed_sec": round(self.elapsed_sec, 1),
            "tool": self.tool,
            "error": self.error,
        }


class WiFiCracker:
    """Offline WPA/WPA2/PMKID cracker backed by the WiFi database."""

    def __init__(
        self,
        db: Optional[WiFiDB] = None,
        wordlist: str = DEFAULT_WORDLIST,
        rate_limiter: Optional[RateLimiter] = None,
        default_timeout: int = 1800,
    ):
        self.db = db or WiFiDB()
        self.wordlist = wordlist
        self.rate_limiter = rate_limiter
        self.default_timeout = default_timeout

    # ------------------------------------------------------------------
    # Tool / wordlist availability
    # ------------------------------------------------------------------

    def tools_available(self) -> Dict[str, bool]:
        """Report which cracking tools are installed on this system."""
        return {
            "aircrack-ng": shutil.which("aircrack-ng") is not None,
            "hashcat": shutil.which("hashcat") is not None,
            "hcxpcapngtool": shutil.which("hcxpcapngtool") is not None,
        }

    def wordlist_path(self, override: Optional[str] = None) -> Optional[str]:
        """Resolve the wordlist path, returning None if it does not exist."""
        path = override or self.wordlist
        return path if path and Path(path).expanduser().exists() else None

    # ------------------------------------------------------------------
    # Cracking
    # ------------------------------------------------------------------

    async def crack_handshake(
        self,
        handshake_id: int,
        wordlist: Optional[str] = None,
        timeout: Optional[int] = None,
        tool: str = "aircrack-ng",
    ) -> CrackResult:
        """
        Attempt to crack a single stored handshake.

        Args:
            handshake_id: ID of the handshake in the WiFi database
            wordlist: Override wordlist path (defaults to configured wordlist)
            timeout: Max seconds before giving up
            tool: "aircrack-ng" (default) or "hashcat"
        """
        hs = self.db.get_handshake(handshake_id)
        if hs is None:
            return CrackResult(handshake_id, "", None, False, error="handshake not found")

        if hs.cracked:
            return CrackResult(
                handshake_id, hs.bssid, hs.ssid, True,
                password=hs.password, tool="cached",
            )

        cap = Path(hs.file_path).expanduser()
        if not cap.exists():
            return CrackResult(
                handshake_id, hs.bssid, hs.ssid, False,
                error=f"capture file missing: {hs.file_path}",
            )

        wl = self.wordlist_path(wordlist)
        if wl is None:
            return CrackResult(
                handshake_id, hs.bssid, hs.ssid, False,
                error=f"wordlist not found: {wordlist or self.wordlist}",
            )

        # Throttle cracking jobs (CPU intensive on a Pi)
        if self.rate_limiter is not None:
            allowed, _, reset_in = self.rate_limiter.check(OperationType.CRACK_JOB)
            if not allowed:
                return CrackResult(
                    handshake_id, hs.bssid, hs.ssid, False,
                    error=f"crack rate limit reached, retry in {int(reset_in)}s",
                )
            self.rate_limiter.record(OperationType.CRACK_JOB, amount=1)

        timeout = timeout or self.default_timeout
        if tool == "hashcat":
            result = await self._crack_with_hashcat(hs, cap, wl, timeout)
        else:
            result = await self._crack_with_aircrack(hs, cap, wl, timeout)

        # Persist a successful crack
        if result.cracked and result.password:
            try:
                self.db.mark_handshake_cracked(
                    handshake_id, result.password, result.elapsed_sec
                )
            except Exception:
                logger.exception("Failed to persist cracked handshake %s", handshake_id)

        return result

    async def crack_all_uncracked(
        self,
        wordlist: Optional[str] = None,
        timeout: Optional[int] = None,
        limit: int = 10,
    ) -> List[CrackResult]:
        """Crack all uncracked handshakes (up to `limit`)."""
        pending = self.db.list_handshakes(cracked=False, limit=limit)
        results: List[CrackResult] = []
        for hs in pending:
            results.append(
                await self.crack_handshake(hs.id, wordlist=wordlist, timeout=timeout)
            )
        return results

    # ------------------------------------------------------------------
    # Tool backends
    # ------------------------------------------------------------------

    async def _crack_with_aircrack(
        self, hs: Handshake, cap: Path, wordlist: str, timeout: int
    ) -> CrackResult:
        if shutil.which("aircrack-ng") is None:
            return CrackResult(
                hs.id, hs.bssid, hs.ssid, False, tool="aircrack-ng",
                error="aircrack-ng not installed (apt install aircrack-ng)",
            )

        start = time.time()
        # -a2 WPA, -b target BSSID, -w wordlist, batch (non-interactive)
        args = [
            "aircrack-ng", "-a", "2", "-b", hs.bssid,
            "-w", wordlist, str(cap),
        ]
        rc, out, err = await self._run(args, timeout)
        elapsed = time.time() - start

        if rc == -2:
            return CrackResult(
                hs.id, hs.bssid, hs.ssid, False, elapsed_sec=elapsed,
                tool="aircrack-ng", error=f"timed out after {timeout}s",
            )

        match = _AIRCRACK_KEY_RE.search(out)
        if match:
            return CrackResult(
                hs.id, hs.bssid, hs.ssid, True, password=match.group(1),
                elapsed_sec=elapsed, tool="aircrack-ng",
            )

        return CrackResult(
            hs.id, hs.bssid, hs.ssid, False, elapsed_sec=elapsed,
            tool="aircrack-ng",
            error=None if rc == 0 else (err.strip()[:200] or "key not in wordlist"),
        )

    async def _crack_with_hashcat(
        self, hs: Handshake, cap: Path, wordlist: str, timeout: int
    ) -> CrackResult:
        if shutil.which("hashcat") is None:
            return CrackResult(
                hs.id, hs.bssid, hs.ssid, False, tool="hashcat",
                error="hashcat not installed (apt install hashcat)",
            )
        if shutil.which("hcxpcapngtool") is None:
            return CrackResult(
                hs.id, hs.bssid, hs.ssid, False, tool="hashcat",
                error="hcxpcapngtool not installed (apt install hcxtools)",
            )

        start = time.time()
        hash_file = cap.with_suffix(".22000")

        # Convert capture -> hashcat 22000 format
        rc, _, err = await self._run(
            ["hcxpcapngtool", "-o", str(hash_file), str(cap)], timeout=60
        )
        if rc != 0 or not hash_file.exists() or hash_file.stat().st_size == 0:
            return CrackResult(
                hs.id, hs.bssid, hs.ssid, False, elapsed_sec=time.time() - start,
                tool="hashcat",
                error=f"hcxpcapngtool produced no hash: {err.strip()[:160]}",
            )

        # Crack (mode 22000 = WPA-PBKDF2-PMKID+EAPOL)
        rc, out, err = await self._run(
            ["hashcat", "-m", "22000", "--quiet", str(hash_file), wordlist],
            timeout,
        )
        elapsed = time.time() - start
        if rc == -2:
            return CrackResult(
                hs.id, hs.bssid, hs.ssid, False, elapsed_sec=elapsed,
                tool="hashcat", error=f"timed out after {timeout}s",
            )

        # Recover the cracked password via --show
        rc2, show_out, _ = await self._run(
            ["hashcat", "-m", "22000", "--show", str(hash_file), wordlist],
            timeout=60,
        )
        password = None
        for line in show_out.splitlines():
            # 22000 --show format: hash:...:password  (password is last field)
            if ":" in line:
                password = line.rsplit(":", 1)[-1].strip()
        if password:
            return CrackResult(
                hs.id, hs.bssid, hs.ssid, True, password=password,
                elapsed_sec=elapsed, tool="hashcat",
            )

        return CrackResult(
            hs.id, hs.bssid, hs.ssid, False, elapsed_sec=elapsed,
            tool="hashcat", error="key not in wordlist",
        )

    @staticmethod
    async def _run(args: List[str], timeout: int):
        """Run a subprocess; return (rc, stdout, stderr). rc=-2 on timeout."""
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return -1, "", f"command not found: {args[0]}"
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            return -2, "", "timed out"
        return proc.returncode, stdout.decode(errors="replace"), stderr.decode(errors="replace")
