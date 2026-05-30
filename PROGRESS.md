# Kali Ink Bot - Status

**Identity:** "A pwnagotchi with a brain" - an autonomous WiFi/Bluetooth hunting
device for Raspberry Pi with an e-ink display, where an AI companion narrates and
analyzes your captures. Kali pentest tooling is a cleaned-up secondary feature.

This file reflects the **current** state of the project (it was previously wildly
out of date). For the architecture guide see `CLAUDE.md`; for users see `README.md`.

---

## What works today

### WiFi hunting (centerpiece)
- **Adapter management** (`core/wifi_adapter.py`): detects wireless interfaces,
  identifies monitor/injection-capable chipsets (Atheros/Realtek/MediaTek USB,
  Broadcom internal). Prefers an **external USB adapter** so the Pi's built-in
  `wlan0` stays free for connectivity. Monitor mode is enabled via iw/airmon-ng/
  Nexmon and **verified** afterwards (`iw dev` shows `type monitor`).
- **Hunting** (`core/wifi_hunter.py`): talks to bettercap's REST API for live AP/
  client discovery, channel survey, handshake + PMKID capture, and deauth.
- **Storage** (`core/wifi_db.py`): SQLite store for targets, handshakes/PMKIDs,
  deauth log, evil-twin alerts, and clients.
- **Cracking** (`core/wifi_cracker.py`): offline cracking of stored handshakes/
  PMKIDs with aircrack-ng (primary) or hashcat mode 22000 (via hcxpcapngtool),
  rate-limited, honest about missing tools, writing recovered keys back to the DB.
- **Autonomous hunt loop** (`core/heartbeat.py`): when `heartbeat.enable_wifi_hunt`
  is on, refreshes the e-ink footer with live capture stats and narrates new
  handshakes/cracks (mood flips to excited/cool).
- **Authorized-use guard** (`core/mode_manager.py`): active deauth requires
  `wifi_active` mode *and* (optionally) an in-scope BSSID allowlist.
- **MCP tools** (`mcp_servers/wifi.py`): adapters, scan, targets, clients,
  handshakes, deauth, capture_pmkid, survey, mode switch, evil-twins, stats,
  and `wifi_crack` / `wifi_crack_status`.

### Bluetooth hunting
- `core/bluetooth_hunter.py` + `mcp_servers/bluetooth.py`: Classic and BLE
  scanning via hcitool/bleak, JSON device cache.

### AI companion
- `core/personality.py`: mood state machine driving the e-ink face; persona is a
  WiFi/BT hunting analyst (narrates handshakes/PMKIDs/cracks) with pentest tools
  as a secondary skill, and an authorized-use reminder.
- `core/brain.py`: multi-provider AI (Anthropic -> OpenAI -> Gemini -> Ollama)
  with token budgeting and conversation persistence.

### Pentest tooling (secondary)
- Real: nmap/nikto/hydra/sqlmap wrappers (`core/kali_tools.py`), DNS/WHOIS recon
  (`core/recon.py`), engagement + scope + findings (`core/engagement.py`),
  report generation (`core/report_generator.py`), `mcp_servers/kali.py`.
- Honest stubs: Metasploit exploit/session flows return an explicit
  "not implemented in this MVP" status - they never fake success.

### Tasks, scheduler, focus, display
- Task manager, cron-style scheduler, Pomodoro focus, and the Pwnagotchi-style
  e-ink UI all work (see `CLAUDE.md`).

---

## Removed (do not reintroduce)
- **Gamification**: XP, leveling, prestige, achievements, and the play commands
  (`/walk /dance /exercise /pet /rest /energy /level /prestige`). The companion
  keeps moods but is not a Tamagotchi.
- **Social/Conservatory**: dreams, fish, telegrams, postcards, gossip/zeroconf,
  and the unused Ed25519 `Identity`.
- **Crypto-watcher**: BTC price / portfolio / watchlist display fields.

---

## Known gaps / future work
- Capture validation (verify a `.pcap` actually contains a 4-way EAPOL/PMKID with
  tshark/hcxpcapngtool before marking complete) is not yet wired in.
- `wifi.cracking.auto_crack` config exists but auto-cracking during a hunt is not
  yet driven from the hunt loop.
- Full Metasploit RPC integration remains out of scope (honest stub).
- Live radio behavior can only be validated on real hardware (see README).

---

## Testing
- `pip install -r requirements.txt -r requirements-dev.txt` then `pytest`.
- The suite is green and runs without hardware (radio interactions are mocked).
