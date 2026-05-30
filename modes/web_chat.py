"""
Project Inkling - Web Chat Mode

Local web UI for phone/browser access to the Inkling.
Runs a Bottle server on http://inkling.local:8081
"""

import asyncio
import json
import os
import select
import threading
import inspect
import hashlib
import hmac
import secrets
import time
from pathlib import Path
from typing import Optional, Dict, Any
from queue import Queue
from collections import defaultdict

from bottle import Bottle, request, response, static_file, template, redirect

# WebSocket and PTY support for terminal
try:
    from geventwebsocket import WebSocketError
    from geventwebsocket.handler import WebSocketHandler
    from gevent.pywsgi import WSGIServer
    import ptyprocess
    WEBSOCKET_AVAILABLE = True
except ImportError as e:
    WEBSOCKET_AVAILABLE = False
    import sys
    print(f"⚠️  WebSocket dependencies missing: {e}", file=sys.stderr)
    print("   Install with: pip install gevent gevent-websocket ptyprocess", file=sys.stderr)

from core.brain import Brain, AllProvidersExhaustedError, QuotaExceededError
from core.display import DisplayManager
from core.personality import Personality
from core.commands import COMMANDS, get_command, get_commands_by_category
from core.tasks import TaskManager, Task, TaskStatus, Priority
from core.crypto import Identity
from core.memory import MemoryStore
from core.focus import FocusManager
from core.kali_tools import KaliToolManager
from core.pentest_db import PentestDB, Target, ScanRecord, Vulnerability, Scope, Severity, ScanType
from core.recon import ReconEngine

# Command handlers
from modes.web.commands.play import PlayCommands
from modes.web.commands.info import InfoCommands
from modes.web.commands.session import SessionCommands
from modes.web.commands.tasks import TaskCommands
from modes.web.commands.system import SystemCommands
from modes.web.commands.scheduler import SchedulerCommands
from modes.web.commands.display import DisplayCommands
from modes.web.commands.utilities import UtilityCommands
from modes.web.commands.focus import FocusCommands
from modes.web.commands.pentest import PentestCommands
from modes.web.commands.wifi import WiFiCommands
from modes.web.commands.bluetooth import BluetoothCommands


# Template loading
TEMPLATE_DIR = Path(__file__).parent / "web" / "templates"


def _load_template(name: str) -> str:
    """Load template from file."""
    template_path = TEMPLATE_DIR / name
    if not template_path.exists():
        raise FileNotFoundError(f"Template not found: {template_path}")
    return template_path.read_text()


# HTML template for the web UI
HTML_TEMPLATE = _load_template("main.html")


# Settings page template
SETTINGS_TEMPLATE = _load_template("settings.html")


TASKS_TEMPLATE = _load_template("tasks.html")

LOGIN_TEMPLATE = _load_template("login.html")


FILES_TEMPLATE = _load_template("files.html")

SCANS_TEMPLATE = _load_template("scans.html")

VULNS_TEMPLATE = _load_template("vulns.html")

TERMINAL_TEMPLATE = _load_template("terminal.html")

WIFI_TEMPLATE = _load_template("wifi.html")


class WebChatMode:
    """
    Web-based chat mode using Bottle.

    Provides a mobile-friendly web UI for interacting with the Inkling.
    """

    def __init__(
        self,
        brain: Brain,
        display: DisplayManager,
        personality: Personality,
        task_manager: Optional[TaskManager] = None,
        memory_store: Optional[MemoryStore] = None,
        focus_manager: Optional[FocusManager] = None,
        scheduler=None,
        identity: Optional[Identity] = None,
        config: Optional[Dict] = None,
        host: str = "0.0.0.0",
        port: int = 8081,
    ):
        self.brain = brain
        self.display = display
        self.personality = personality
        self.task_manager = task_manager
        self.memory_store = memory_store
        self.focus_manager = focus_manager
        self.scheduler = scheduler
        self.identity = identity
        self.host = host
        self.port = port

        # Authentication setup
        self._config = config or {}
        self._web_password = self._config.get("network", {}).get("web_password", "")
        if not self._web_password:
            self._web_password = os.environ.get("SERVER_PW", "")
        self._auth_enabled = bool(self._web_password)
        # Generate a secret key for signing cookies (persistent per session)
        self._secret_key = secrets.token_hex(32)

        # Rate limiting for login attempts
        self._login_attempts: Dict[str, list] = defaultdict(list)
        self._login_max_attempts = 5
        self._login_window_seconds = 300  # 5 minutes

        # Detect HTTPS (ngrok always uses HTTPS)
        ngrok_config = self._config.get("network", {}).get("ngrok", {})
        self._use_secure_cookies = ngrok_config.get("enabled", False)

        self._app = Bottle()
        self._running = False
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._message_queue: Queue = Queue()
        web_cfg = self._config.get("web", {})
        ble_cfg = self._config.get("ble", {})
        self._allow_web_bash = web_cfg.get("allow_bash", ble_cfg.get("allow_bash", True))
        self._bash_timeout_seconds = web_cfg.get(
            "command_timeout_seconds", ble_cfg.get("command_timeout_seconds", 8)
        )
        self._bash_max_output_bytes = web_cfg.get(
            "max_output_bytes", ble_cfg.get("max_output_bytes", 8192)
        )

        # Import faces from UI module
        # Use Unicode faces for web (better appearance), with ASCII fallback
        from core.ui import FACES, UNICODE_FACES
        self._faces = {**FACES, **UNICODE_FACES}  # Unicode takes precedence

        # Set display mode
        self.display.set_mode("WEB")

        # Initialize command handlers
        self._play_cmds = PlayCommands(self)
        self._info_cmds = InfoCommands(self)
        self._session_cmds = SessionCommands(self)
        self._task_cmds = TaskCommands(self)
        self._system_cmds = SystemCommands(self)
        self._scheduler_cmds = SchedulerCommands(self)
        self._display_cmds = DisplayCommands(self)
        self._utility_cmds = UtilityCommands(self)
        self._focus_cmds = FocusCommands(self)
        self._pentest_cmds = PentestCommands(self)
        self._wifi_cmds = WiFiCommands(self)
        self._bluetooth_cmds = BluetoothCommands(self)

        self._setup_routes()

    def _create_auth_token(self) -> str:
        """Create a signed authentication token."""
        # Simple HMAC-based token
        message = f"authenticated:{secrets.token_hex(16)}"
        signature = hmac.new(
            self._secret_key.encode(),
            message.encode(),
            hashlib.sha256
        ).hexdigest()
        return f"{message}|{signature}"

    def _verify_auth_token(self, token: str) -> bool:
        """Verify an authentication token."""
        if not token:
            return False
        try:
            message, signature = token.rsplit("|", 1)
            expected_signature = hmac.new(
                self._secret_key.encode(),
                message.encode(),
                hashlib.sha256
            ).hexdigest()
            return hmac.compare_digest(signature, expected_signature)
        except Exception:
            return False

    def _check_auth(self) -> bool:
        """Check if the user is authenticated."""
        if not self._auth_enabled:
            return True  # Auth disabled, allow access

        token = request.get_cookie("auth_token")
        return self._verify_auth_token(token)

    def _require_auth(self):
        """Decorator/check that requires authentication for page routes."""
        if not self._check_auth():
            return redirect("/login")
        return None

    def _require_api_auth(self):
        """Check authentication for API routes. Returns error JSON or None."""
        if not self._check_auth():
            response.status = 401
            response.content_type = "application/json"
            return json.dumps({"error": "Authentication required"})
        return None

    def _get_mode_manager(self):
        """Get or create mode manager instance."""
        if not hasattr(self, '_mode_manager'):
            from core.mode_manager import ModeManager, OperationMode
            modes_cfg = self._config.get("modes", {})
            default_mode_str = modes_cfg.get("default", "pentest")
            try:
                default_mode = OperationMode(default_mode_str)
            except ValueError:
                default_mode = OperationMode.PENTEST
            auto_switch = modes_cfg.get("auto_switch_on_adapter", True)
            self._mode_manager = ModeManager(
                default_mode=default_mode,
                auto_switch_on_adapter=auto_switch,
            )
        return self._mode_manager

    @staticmethod
    def _safe_resolve_path(base_dir: str, path: str) -> Optional[str]:
        """Safely resolve a path within a base directory.
        Uses realpath to resolve symlinks and commonpath for containment check.
        Returns the resolved path or None if it escapes the base directory.
        """
        try:
            base_real = os.path.realpath(base_dir)
            full_path = os.path.realpath(os.path.normpath(os.path.join(base_real, path)))
            if os.path.commonpath([base_real, full_path]) != base_real:
                return None
            return full_path
        except (ValueError, OSError):
            return None

    def _check_rate_limit(self, ip: str) -> bool:
        """Check if IP is rate-limited for login. Returns True if allowed."""
        now = time.time()
        # Prune old attempts outside window
        self._login_attempts[ip] = [
            t for t in self._login_attempts[ip]
            if now - t < self._login_window_seconds
        ]
        return len(self._login_attempts[ip]) < self._login_max_attempts

    def _record_login_attempt(self, ip: str):
        """Record a failed login attempt."""
        self._login_attempts[ip].append(time.time())

    def _build_command_palette(self) -> list[dict]:
        """Build command palette data from the shared command registry."""
        category_titles = {
            "info": "Info",
            "personality": "Personality",
            "tasks": "Tasks",
            "scheduler": "Scheduler",
            "system": "System",
            "display": "Display",
            "play": "Play",
            "session": "Session",
        }
        command_examples = {
            "task": "/task Review pentest findings",
            "done": "/done <task_id>",
            "cancel": "/cancel <task_id>",
            "delete": "/delete <task_id>",
            "find": "/find keyword",
            "ask": "/ask What should we scan next?",
            "face": "/face happy",
            "schedule": "/schedule list",
            "bash": "/bash uname -a",
            "focus": "/focus start",
            "tools": "/tools profiles",
        }
        category_order = [
            "info", "personality", "tasks", "scheduler", "system",
            "display", "play", "session",
        ]

        categories = get_commands_by_category()
        groups: list[dict] = []
        for category in category_order:
            commands = categories.get(category, [])
            if not commands:
                continue
            group_commands: list[dict] = []
            for cmd in commands:
                # Web handlers mirror the SSH handler name with a leading underscore
                # (e.g. registry handler "cmd_web_scan" -> web method "_cmd_web_scan").
                # Deriving from cmd.name would break for dashed names like "web-scan".
                handler_name = f"_{cmd.handler}"
                if not hasattr(self, handler_name):
                    continue
                if cmd.requires_brain and not self.brain:
                    continue
                if cmd.requires_api and not getattr(self, "api_client", None):
                    continue

                group_commands.append(
                    {
                        "label": cmd.name,
                        "description": cmd.description,
                        "command": f"/{cmd.name}",
                        "example": command_examples.get(cmd.name, f"/{cmd.name}"),
                        "needs_input": cmd.name in command_examples,
                    }
                )

            if group_commands:
                groups.append(
                    {
                        "name": category_titles.get(category, category.title()),
                        "commands": group_commands,
                    }
                )

        # Add high-value pentest subcommands as first-class quick actions.
        groups.append(
            {
                "name": "Kali",
                "commands": [
                    {
                        "label": "tools",
                        "description": "Show baseline Kali readiness",
                        "command": "/tools",
                        "example": "/tools",
                        "needs_input": False,
                    },
                    {
                        "label": "profiles",
                        "description": "List modular Kali groups",
                        "command": "/tools profiles",
                        "example": "/tools profiles",
                        "needs_input": False,
                    },
                    {
                        "label": "profile status",
                        "description": "Check selected profile groups",
                        "command": "/tools profile web,passwords",
                        "example": "/tools profile web,passwords",
                        "needs_input": True,
                    },
                    {
                        "label": "install mix",
                        "description": "Generate apt install command",
                        "command": "/tools install web,vulnerability,passwords,information-gathering",
                        "example": "/tools install web,vulnerability,passwords,information-gathering",
                        "needs_input": True,
                    },
                ],
            }
        )
        return groups

    def _build_dashboard_snapshot(self) -> dict:
        """Gather a lightweight web dashboard snapshot."""
        from core import system_stats
        from core.wifi_utils import get_current_wifi, is_btcfg_running

        stats = system_stats.get_all_stats()
        focus = self.focus_manager.get_display_snapshot() if self.focus_manager else {"focus_active": False}

        wifi_connected = False
        wifi_ssid = ""
        wifi_signal = 0
        try:
            wifi = get_current_wifi()
            wifi_connected = wifi.connected
            wifi_ssid = wifi.ssid or ""
            wifi_signal = wifi.signal_strength or 0
        except Exception:
            pass

        pentest_cfg = self._config.get("pentest", {})
        tool_manager = KaliToolManager(
            data_dir=pentest_cfg.get("data_dir", "~/.inkling/pentest"),
            package_profile=pentest_cfg.get("package_profile", "pi-headless-curated"),
            required_tools=pentest_cfg.get("required_tools"),
            optional_tools=pentest_cfg.get("optional_tools"),
            enabled_profiles=pentest_cfg.get("enabled_profiles"),
        )
        tools = tool_manager.get_tools_status(refresh=False)

        return {
            "system": {
                "cpu": stats.get("cpu", 0),
                "memory": stats.get("memory", 0),
                "temperature": stats.get("temperature", 0),
                "uptime": stats.get("uptime", "--:--:--"),
            },
            "wifi": {
                "connected": wifi_connected,
                "ssid": wifi_ssid,
                "signal": wifi_signal,
                "btcfg_running": is_btcfg_running(),
            },
            "tools": {
                "package_profile": tools.get("package_profile"),
                "enabled_profiles": tools.get("enabled_profiles", []),
                "required_missing_count": len(tools.get("required_missing", [])),
                "optional_missing_count": len(tools.get("optional_missing", [])),
                "installed_count": len(tools.get("installed", [])),
            },
            "focus": {
                "active": bool(focus.get("focus_active")),
                "phase": focus.get("focus_phase", ""),
                "remaining_sec": focus.get("focus_remaining_sec", 0),
            },
            "control": {
                "command_count": sum(len(group["commands"]) for group in self._build_command_palette()),
                "bash_enabled": bool(self._allow_web_bash),
            },
        }

    def _setup_routes(self) -> None:
        """Set up Bottle routes."""

        @self._app.route("/login")
        def login_page():
            """Show login page."""
            if self._check_auth():
                return redirect("/")
            return template(LOGIN_TEMPLATE, error=None)

        @self._app.route("/login", method="POST")
        def login_post():
            """Handle login form submission."""
            ip = request.remote_addr or "unknown"

            # Rate limiting
            if not self._check_rate_limit(ip):
                return template(LOGIN_TEMPLATE, error="Too many attempts. Try again later.")

            password = request.forms.get("password", "")

            if hmac.compare_digest(password, self._web_password):
                # Correct password
                response.set_cookie("auth_token", self._create_auth_token(),
                                   max_age=86400 * 7,  # 7 days
                                   httponly=True,
                                   secure=self._use_secure_cookies,
                                   samesite="Strict")
                return redirect("/")
            else:
                # Wrong password — record attempt
                self._record_login_attempt(ip)
                return template(LOGIN_TEMPLATE, error="Invalid password")

        @self._app.route("/logout")
        def logout():
            """Log out and clear session."""
            response.delete_cookie("auth_token")
            return redirect("/login")

        @self._app.route("/")
        def index():
            auth_check = self._require_auth()
            if auth_check:
                return auth_check
            command_groups = self._build_command_palette()
            try:
                dashboard = self._build_dashboard_snapshot()
            except Exception as e:
                print(f"[Web] Dashboard snapshot error: {e}")
                dashboard = {}
            return template(
                HTML_TEMPLATE,
                name=self.personality.name,
                face=self._get_face_str(),
                status=self.personality.get_status_line(),
                thought=self.personality.last_thought or "",
                command_groups=command_groups,
                dashboard=dashboard,
            )

        @self._app.route("/settings")
        def settings_page():
            auth_check = self._require_auth()
            if auth_check:
                return auth_check
            return template(
                SETTINGS_TEMPLATE,
                name=self.personality.name,
                face=self._get_face_str(),
                traits=self.personality.traits.to_dict(),
                status=self.personality.get_status_line(),
                thought=self.personality.last_thought or "",
            )

        @self._app.route("/tasks")
        def tasks_page():
            auth_check = self._require_auth()
            if auth_check:
                return auth_check
            return template(
                TASKS_TEMPLATE,
                name=self.personality.name,
                face=self._get_face_str(),
                status=self.personality.get_status_line(),
                thought=self.personality.last_thought or "",
            )

        @self._app.route("/files")
        def files_page():
            auth_check = self._require_auth()
            if auth_check:
                return auth_check

            # Check if SD card storage is available
            sd_available = False
            sd_config = self._config.get("storage", {}).get("sd_card", {})
            if sd_config.get("enabled", False):
                sd_path = sd_config.get("path")
                if sd_path == "auto":
                    from core.storage import get_sd_card_path
                    sd_available = get_sd_card_path() is not None
                else:
                    from core.storage import is_storage_available
                    sd_available = is_storage_available(sd_path) if sd_path else False

            return template(
                FILES_TEMPLATE,
                name=self.personality.name,
                face=self._get_face_str(),
                sd_available=sd_available,
                status=self.personality.get_status_line(),
                thought=self.personality.last_thought or "",
            )

        @self._app.route("/api/chat", method="POST")
        def chat():
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"
            data = request.json or {}
            message = data.get("message", "").strip()

            if not message:
                return json.dumps({"error": "Empty message"})

            # Handle commands
            if message.startswith("/"):
                result = self._handle_command_sync(message)
                return json.dumps(result)

            # Handle chat
            result = self._handle_chat_sync(message)
            return json.dumps(result)

        @self._app.route("/api/command", method="POST")
        def command():
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"
            data = request.json or {}
            cmd = data.get("command", "").strip()

            if not cmd:
                return json.dumps({"error": "Empty command"})

            result = self._handle_command_sync(cmd)
            return json.dumps(result)

        @self._app.route("/api/state")
        def state():
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"
            return json.dumps({
                "face": self._get_face_str(),
                "status": self.personality.get_status_line(),
                "mood": self.personality.mood.current.value,
                "thought": self.personality.last_thought or "",
                "focus": self.focus_manager.get_display_snapshot() if self.focus_manager else {"focus_active": False},
            })

        @self._app.route("/api/dashboard")
        def dashboard_state():
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"
            try:
                return json.dumps(self._build_dashboard_snapshot())
            except Exception as e:
                print(f"[Web] Dashboard API error: {e}")
                return json.dumps({})

        @self._app.route("/api/settings", method="GET")
        def get_settings():
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            # Get AI config from Brain
            ai_config = {
                "primary": self.brain.config.get("primary", "anthropic"),
                "anthropic": {
                    "model": self.brain.config.get("anthropic", {}).get("model", "claude-3-haiku-20240307"),
                },
                "openai": {
                    "model": self.brain.config.get("openai", {}).get("model", "gpt-4o-mini"),
                },
                "gemini": {
                    "model": self.brain.config.get("gemini", {}).get("model", "gemini-2.0-flash-exp"),
                },
                "ollama": {
                    "model": self.brain.config.get("ollama", {}).get("model", "qwen3-coder-next"),
                },
                "budget": {
                    "daily_tokens": self.brain.budget.daily_limit,
                    "max_tokens": self.brain.config.get("budget", {}).get("per_request_max", 150),
                }
            }

            # Get display config
            display_config = {
                "dark_mode": self.display._dark_mode,
                "screensaver": {
                    "enabled": self.display._screensaver_enabled,
                    "idle_timeout_minutes": self.display._screensaver_idle_minutes,
                }
            }

            return json.dumps({
                "name": self.personality.name,
                "traits": self.personality.traits.to_dict(),
                "ai": ai_config,
                "display": display_config,
            })

        @self._app.route("/api/settings", method="POST")
        def save_settings():
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"
            data = request.json or {}

            try:
                # Update personality name
                if "name" in data:
                    name = data["name"].strip()
                    if not name:
                        return json.dumps({"success": False, "error": "Name cannot be empty"})
                    if len(name) > 20:
                        return json.dumps({"success": False, "error": "Name too long (max 20 characters)"})
                    self.personality.name = name

                # Update traits (validate 0.0-1.0 range)
                if "traits" in data:
                    for trait, value in data["traits"].items():
                        if hasattr(self.personality.traits, trait):
                            # Clamp value to 0.0-1.0
                            value = max(0.0, min(1.0, float(value)))
                            setattr(self.personality.traits, trait, value)

                # Update display settings (apply immediately)
                if "display" in data:
                    display_settings = data["display"]

                    # Apply dark mode
                    if "dark_mode" in display_settings:
                        self.display._dark_mode = display_settings["dark_mode"]
                        if self._loop:
                            asyncio.run_coroutine_threadsafe(
                                self.display.update(force=True),
                                self._loop
                            )

                    # Apply screensaver settings
                    if "screensaver" in display_settings:
                        ss = display_settings["screensaver"]
                        self.display.configure_screensaver(
                            enabled=ss.get("enabled", False),
                            idle_minutes=ss.get("idle_timeout_minutes", 5.0)
                        )

                # AI settings are saved to config but not applied until restart
                # (no validation needed - Brain will reinitialize on restart)

                # Save to config.local.yml
                self._save_config_file(data)

                return json.dumps({"success": True})

            except Exception as e:
                return json.dumps({"success": False, "error": str(e)})

        # Task Management API Routes
        @self._app.route("/api/tasks", method="GET")
        def get_tasks():
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            if not self.task_manager:
                return json.dumps({"error": "Task manager not available"})

            # Parse query parameters
            status_param = request.query.get("status")
            project_param = request.query.get("project")

            status_filter = None
            if status_param:
                try:
                    status_filter = TaskStatus(status_param)
                except ValueError:
                    pass

            tasks = self.task_manager.list_tasks(
                status=status_filter,
                project=project_param
            )

            return json.dumps({
                "tasks": [self._task_to_dict(t) for t in tasks]
            })

        @self._app.route("/api/tasks", method="POST")
        def create_task():
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            if not self.task_manager:
                return json.dumps({"error": "Task manager not available"})

            data = request.json or {}
            title = data.get("title", "").strip()

            if not title:
                return json.dumps({"error": "Task title is required"})

            try:
                priority = Priority(data.get("priority", "medium"))
            except ValueError:
                priority = Priority.MEDIUM

            # Parse due date if provided
            due_date = None
            if "due_in_days" in data:
                import time
                days = float(data["due_in_days"])
                due_date = time.time() + (days * 86400)

            task = self.task_manager.create_task(
                title=title,
                description=data.get("description"),
                priority=priority,
                due_date=due_date,
                mood=self.personality.mood.current.value,
                tags=data.get("tags", []),
                project=data.get("project")
            )

            # Trigger personality event
            result = self.personality.on_task_event(
                "task_created",
                {"priority": task.priority.value, "title": task.title}
            )

            return json.dumps({
                "success": True,
                "task": self._task_to_dict(task),
                "celebration": result.get("message") if result else None,
                "xp_awarded": result.get("xp_awarded", 0) if result else 0
            })

        @self._app.route("/api/tasks/<task_id>", method="GET")
        def get_task(task_id):
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            if not self.task_manager:
                return json.dumps({"error": "Task manager not available"})

            task = self.task_manager.get_task(task_id)

            if not task:
                response.status = 404
                return json.dumps({"error": "Task not found"})

            return json.dumps({
                "task": self._task_to_dict(task)
            })

        @self._app.route("/api/tasks/<task_id>/complete", method="POST")
        def complete_task(task_id):
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            if not self.task_manager:
                return json.dumps({"error": "Task manager not available"})

            task = self.task_manager.complete_task(task_id)

            if not task:
                response.status = 404
                return json.dumps({"error": "Task not found"})

            # Calculate if on-time
            was_on_time = (
                not task.due_date or
                task.completed_at <= task.due_date
            )

            # Trigger personality event
            result = self.personality.on_task_event(
                "task_completed",
                {
                    "priority": task.priority.value,
                    "title": task.title,
                    "was_on_time": was_on_time
                }
            )

            return json.dumps({
                "success": True,
                "task": self._task_to_dict(task),
                "celebration": result.get("message") if result else None,
                "xp_awarded": result.get("xp_awarded", 0) if result else 0
            })

        @self._app.route("/api/tasks/<task_id>", method="PUT")
        def update_task(task_id):
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            if not self.task_manager:
                return json.dumps({"error": "Task manager not available"})

            task = self.task_manager.get_task(task_id)

            if not task:
                response.status = 404
                return json.dumps({"error": "Task not found"})

            data = request.json or {}

            # Update fields
            if "title" in data:
                task.title = data["title"]
            if "description" in data:
                task.description = data["description"]
            if "priority" in data:
                try:
                    task.priority = Priority(data["priority"])
                except ValueError:
                    pass
            if "status" in data:
                try:
                    task.status = TaskStatus(data["status"])
                except ValueError:
                    pass
            if "due_date" in data:
                if data["due_date"]:
                    from datetime import datetime as dt
                    try:
                        task.due_date = dt.fromisoformat(data["due_date"]).timestamp()
                    except (ValueError, TypeError):
                        pass
                else:
                    task.due_date = None
            if "tags" in data:
                task.tags = data["tags"]
            if "project" in data:
                task.project = data["project"]

            self.task_manager.update_task(task)

            return json.dumps({
                "success": True,
                "task": self._task_to_dict(task)
            })

        @self._app.route("/api/tasks/<task_id>", method="DELETE")
        def delete_task(task_id):
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            if not self.task_manager:
                return json.dumps({"error": "Task manager not available"})

            deleted = self.task_manager.delete_task(task_id)

            if not deleted:
                response.status = 404
                return json.dumps({"error": "Task not found"})

            return json.dumps({"success": True})

        @self._app.route("/api/tasks/stats", method="GET")
        def get_task_stats():
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            if not self.task_manager:
                return json.dumps({"error": "Task manager not available"})

            stats = self.task_manager.get_stats()

            # Include streak from progression
            try:
                stats["current_streak"] = self.personality.progression.current_streak
            except Exception:
                stats["current_streak"] = 0

            return json.dumps({
                "stats": stats
            })

        def get_base_dir(storage: str) -> Optional[str]:
            """Get base directory for storage location."""
            if storage == "inkling":
                home = os.path.expanduser("~")
                return os.path.join(home, ".inkling")
            elif storage == "sd":
                # Get SD card path from config
                sd_config = self._config.get("storage", {}).get("sd_card", {})
                if not sd_config.get("enabled", False):
                    return None

                sd_path = sd_config.get("path")
                if sd_path == "auto":
                    # Auto-detect SD card
                    from core.storage import get_sd_card_path
                    detected_path = get_sd_card_path()
                    return detected_path
                else:
                    # Use configured path
                    return sd_path if sd_path else None
            return None

        @self._app.route("/api/files/list", method="GET")
        def list_files():
            """List files in storage directory (inkling or SD card)."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            # Get storage and path from query params
            storage = request.query.get("storage", "inkling")
            path = request.query.get("path", "")

            try:
                # Get base directory for storage location
                base_dir = get_base_dir(storage)
                if not base_dir:
                    return json.dumps({"error": f"Storage '{storage}' not available"})
                base_dir_real = os.path.realpath(base_dir)

                if path:
                    full_path = self._safe_resolve_path(base_dir, path)
                    if not full_path:
                        return json.dumps({"error": "Invalid path"})
                else:
                    full_path = base_dir_real

                if not os.path.exists(full_path):
                    return json.dumps({"error": "Path not found"})

                # List files and directories
                items = []
                for entry in os.scandir(full_path):
                    # Only show user files (skip system files, .db, __pycache__, etc.)
                    if entry.name.startswith('.') or entry.name.endswith(('.db', '.pyc')):
                        continue

                    # For files, show all types (filtering handled by view endpoint)
                    # Skip system files only
                    if entry.is_file():
                        pass  # Allow all file types to be listed

                    stat = entry.stat()
                    items.append({
                        "name": entry.name,
                        "type": "dir" if entry.is_dir() else "file",
                        "size": stat.st_size,
                        "modified": stat.st_mtime,
                        "path": os.path.relpath(os.path.realpath(entry.path), base_dir_real),
                    })

                # Sort: directories first, then by name
                items.sort(key=lambda x: (x["type"] != "dir", x["name"]))

                return json.dumps({
                    "success": True,
                    "path": os.path.relpath(full_path, base_dir_real) if full_path != base_dir_real else "",
                    "items": items,
                })

            except Exception as e:
                return json.dumps({"error": "Failed to list files"})

        @self._app.route("/api/files/view", method="GET")
        def view_file():
            """Read file contents for viewing."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            storage = request.query.get("storage", "inkling")
            path = request.query.get("path", "")
            if not path:
                return json.dumps({"error": "No path specified"})

            try:
                # Get base directory for storage location
                base_dir = get_base_dir(storage)
                if not base_dir:
                    return json.dumps({"error": f"Storage '{storage}' not available"})

                full_path = self._safe_resolve_path(base_dir, path)
                if not full_path:
                    return json.dumps({"error": "Invalid path"})

                if not os.path.isfile(full_path):
                    return json.dumps({"error": "Not a file"})

                # Check file extension - support common code and text files
                SUPPORTED_EXTENSIONS = {
                    # Text/Docs
                    '.txt', '.md', '.rst', '.log',
                    # Data
                    '.json', '.yaml', '.yml', '.csv', '.xml', '.toml',
                    # Code
                    '.py', '.js', '.ts', '.jsx', '.tsx', '.html', '.css', '.scss', '.sass',
                    '.sh', '.bash', '.zsh', '.fish',
                    '.c', '.cpp', '.h', '.hpp', '.java', '.go', '.rs', '.rb', '.php',
                    # Config
                    '.conf', '.ini', '.cfg', '.env',
                    # Other
                    '.sql', '.graphql', '.vue', '.svelte'
                }

                ext = os.path.splitext(full_path)[1].lower()
                if ext not in SUPPORTED_EXTENSIONS and ext != '':  # Allow extensionless files
                    return json.dumps({"error": f"File type '{ext}' not supported for viewing"})

                # Read file (limit size to prevent memory issues)
                max_size = 1024 * 1024  # 1MB
                file_size = os.path.getsize(full_path)

                if file_size > max_size:
                    return json.dumps({"error": f"File too large ({file_size} bytes, max 1MB)"})

                with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()

                return json.dumps({
                    "success": True,
                    "content": content,
                    "name": os.path.basename(full_path),
                    "ext": ext,
                })

            except Exception as e:
                return json.dumps({"error": "Failed to read file"})

        @self._app.route("/api/files/download")
        def download_file():
            """Download a file."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            storage = request.query.get("storage", "inkling")
            path = request.query.get("path", "")
            if not path:
                return "No path specified"

            try:
                # Get base directory for storage location
                base_dir = get_base_dir(storage)
                if not base_dir:
                    return f"Storage '{storage}' not available"

                full_path = self._safe_resolve_path(base_dir, path)
                if not full_path:
                    return "Invalid path"

                if not os.path.isfile(full_path):
                    return "Not a file"

                # Check file extension (match view endpoint restrictions)
                ext = os.path.splitext(full_path)[1].lower()
                if ext not in ['.txt', '.md', '.csv', '.json', '.log']:
                    return "File type not supported for download"

                # Use Bottle's static_file for proper download handling
                directory = os.path.dirname(full_path)
                filename = os.path.basename(full_path)
                return static_file(filename, root=directory, download=True)

            except Exception as e:
                return "An error occurred"

        @self._app.route("/api/files/edit", method="POST")
        def edit_file():
            """Edit/update file contents."""
            response.content_type = "application/json"

            storage = request.query.get("storage", "inkling")
            path = request.query.get("path", "")

            if not path:
                return json.dumps({"error": "No path specified"})

            try:
                # Get request body (new file content)
                data = request.json
                if not data or "content" not in data:
                    return json.dumps({"error": "No content provided"})

                new_content = data["content"]

                # Get base directory for storage location
                base_dir = get_base_dir(storage)
                if not base_dir:
                    return json.dumps({"error": f"Storage '{storage}' not available"})

                full_path = os.path.normpath(os.path.join(base_dir, path))

                # Security: Ensure path is within base directory
                if not full_path.startswith(base_dir):
                    return json.dumps({"error": "Invalid path"})

                if not os.path.isfile(full_path):
                    return json.dumps({"error": "Not a file"})

                # Check file extension (same as view endpoint)
                SUPPORTED_EXTENSIONS = {
                    # Text/Docs
                    '.txt', '.md', '.rst', '.log',
                    # Data
                    '.json', '.yaml', '.yml', '.csv', '.xml', '.toml',
                    # Code
                    '.py', '.js', '.ts', '.jsx', '.tsx', '.html', '.css', '.scss', '.sass',
                    '.sh', '.bash', '.zsh', '.fish',
                    '.c', '.cpp', '.h', '.hpp', '.java', '.go', '.rs', '.rb', '.php',
                    # Config
                    '.conf', '.ini', '.cfg', '.env',
                    # Other
                    '.sql', '.graphql', '.vue', '.svelte'
                }

                ext = os.path.splitext(full_path)[1].lower()
                if ext not in SUPPORTED_EXTENSIONS and ext != '':
                    return json.dumps({"error": f"File type '{ext}' cannot be edited"})

                # Create backup before editing
                backup_path = full_path + ".bak"
                import shutil
                shutil.copy2(full_path, backup_path)

                # Write new content
                with open(full_path, 'w', encoding='utf-8') as f:
                    f.write(new_content)

                return json.dumps({
                    "success": True,
                    "message": f"File '{os.path.basename(full_path)}' updated successfully",
                    "backup": os.path.basename(backup_path)
                })

            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/files/delete", method="POST")
        def delete_file():
            """Delete a file with confirmation."""
            response.content_type = "application/json"

            storage = request.query.get("storage", "inkling")
            path = request.query.get("path", "")

            if not path:
                return json.dumps({"error": "No path specified"})

            try:
                # Get request body (confirmation flag)
                data = request.json
                if not data or not data.get("confirmed", False):
                    return json.dumps({"error": "Deletion not confirmed"})

                # Get base directory for storage location
                base_dir = get_base_dir(storage)
                if not base_dir:
                    return json.dumps({"error": f"Storage '{storage}' not available"})

                full_path = os.path.normpath(os.path.join(base_dir, path))

                # Security: Ensure path is within base directory
                if not full_path.startswith(base_dir):
                    return json.dumps({"error": "Invalid path"})

                if not os.path.exists(full_path):
                    return json.dumps({"error": "File not found"})

                # Prevent deleting critical system files
                filename = os.path.basename(full_path)
                if filename in ['tasks.db', 'conversation.json', 'memory.db', 'personality.json']:
                    return json.dumps({"error": "Cannot delete system file"})

                # Delete the file
                if os.path.isfile(full_path):
                    os.remove(full_path)
                    return json.dumps({
                        "success": True,
                        "message": f"File '{filename}' deleted successfully"
                    })
                elif os.path.isdir(full_path):
                    # Optional: Allow directory deletion (empty only)
                    if len(os.listdir(full_path)) == 0:
                        os.rmdir(full_path)
                        return json.dumps({
                            "success": True,
                            "message": f"Directory '{filename}' deleted successfully"
                        })
                    else:
                        return json.dumps({"error": "Directory not empty"})

            except Exception as e:
                return json.dumps({"error": str(e)})

        # ========================================
        # Scans & Vulns Pages
        # ========================================

        @self._app.route("/scans")
        def scans_page():
            auth_check = self._require_auth()
            if auth_check:
                return auth_check
            return template(
                SCANS_TEMPLATE,
                name=self.personality.name,
                face=self._get_face_str(),
                status=self.personality.get_status_line(),
                thought=self.personality.last_thought or "",
            )

        @self._app.route("/vulns")
        def vulns_page():
            auth_check = self._require_auth()
            if auth_check:
                return auth_check
            return template(
                VULNS_TEMPLATE,
                name=self.personality.name,
                face=self._get_face_str(),
                status=self.personality.get_status_line(),
                thought=self.personality.last_thought or "",
            )

        @self._app.route("/terminal")
        def terminal_page():
            auth_check = self._require_auth()
            if auth_check:
                return auth_check
            return template(
                TERMINAL_TEMPLATE,
                name=self.personality.name,
                face=self._get_face_str(),
                status=self.personality.get_status_line(),
                thought=self.personality.last_thought or "",
            )

        # WebSocket terminal endpoint
        @self._app.route("/api/terminal/ws")
        def terminal_websocket():
            """WebSocket endpoint for live terminal."""
            import logging
            logger = logging.getLogger(__name__)

            if not WEBSOCKET_AVAILABLE:
                response.status = 503
                return "WebSocket support not available"

            # Auth check via cookie (WebSocket doesn't support standard auth headers)
            if self._auth_enabled:
                session_cookie = request.get_cookie("inkling_session", secret=self._secret_key)
                if session_cookie != "authenticated":
                    response.status = 401
                    return "Unauthorized"

            wsock = request.environ.get("wsgi.websocket")
            if not wsock:
                response.status = 400
                return "WebSocket connection required"

            # Start PTY process
            pty = None
            try:
                import ptyprocess
                # Build environment
                env = os.environ.copy()
                env.update({
                    "TERM": "xterm-256color",
                    "LANG": "en_US.UTF-8",
                    "LC_ALL": "en_US.UTF-8",
                })
                pty = ptyprocess.PtyProcess.spawn(
                    ["/bin/bash", "-l"],
                    dimensions=(24, 80),
                    env=env,
                )
                logger.info(f"PTY spawned with PID {pty.pid}")
            except Exception as e:
                logger.error(f"PTY spawn failed: {e}")
                try:
                    wsock.send(f"\r\n\x1b[31mTerminal error: {e}\x1b[0m\r\n")
                except:
                    pass
                wsock.close()
                return ""

            stop_flag = threading.Event()

            # Reader thread: PTY -> WebSocket
            def pty_reader():
                try:
                    while not stop_flag.is_set() and pty.isalive():
                        try:
                            # Use select with timeout
                            readable, _, _ = select.select([pty.fd], [], [], 0.1)
                            if readable:
                                data = os.read(pty.fd, 4096)
                                if data:
                                    # Decode bytes to string for WebSocket
                                    try:
                                        text = data.decode("utf-8", errors="replace")
                                        wsock.send(text)
                                    except WebSocketError:
                                        break
                        except (EOFError, OSError) as e:
                            logger.debug(f"PTY read error: {e}")
                            break
                except Exception as e:
                    logger.error(f"Reader thread error: {e}")
                finally:
                    stop_flag.set()

            reader_thread = threading.Thread(target=pty_reader, daemon=True)
            reader_thread.start()

            # Main loop: WebSocket -> PTY
            try:
                while not stop_flag.is_set() and pty.isalive():
                    try:
                        data = wsock.receive()
                        if data is None:
                            logger.debug("WebSocket received None, closing")
                            break

                        # Try to parse as JSON message
                        if isinstance(data, str):
                            try:
                                msg = json.loads(data)
                                msg_type = msg.get("type")

                                if msg_type == "resize":
                                    rows = msg.get("rows", 24)
                                    cols = msg.get("cols", 80)
                                    pty.setwinsize(rows, cols)
                                    logger.debug(f"Resized to {rows}x{cols}")
                                    continue

                                elif msg_type == "input":
                                    input_data = msg.get("data", "")
                                    if input_data:
                                        pty.write(input_data.encode("utf-8"))
                                    continue

                            except json.JSONDecodeError:
                                # Not JSON, treat as raw input
                                pass

                            # Raw string input (fallback)
                            pty.write(data.encode("utf-8"))

                        elif isinstance(data, bytes):
                            pty.write(data)

                    except WebSocketError as e:
                        logger.debug(f"WebSocket error: {e}")
                        break
                    except Exception as e:
                        logger.error(f"Main loop error: {e}")
                        break
            finally:
                stop_flag.set()
                if pty and pty.isalive():
                    try:
                        pty.terminate(force=True)
                    except:
                        pass
                reader_thread.join(timeout=2)
                logger.info("Terminal session ended")

            return ""

        @self._app.route("/wifi")
        def wifi_page():
            auth_check = self._require_auth()
            if auth_check:
                return auth_check
            return template(
                WIFI_TEMPLATE,
                name=self.personality.name,
                face=self._get_face_str(),
                status=self.personality.get_status_line(),
                thought=self.personality.last_thought or "",
            )

        # ========================================
        # WiFi API Routes
        # ========================================

        def get_wifi_db():
            """Get WiFiDB instance."""
            from core.wifi_db import WiFiDB
            return WiFiDB()

        def get_adapter_manager():
            """Get AdapterManager instance."""
            from core.wifi_adapter import AdapterManager
            return AdapterManager()

        @self._app.route("/api/wifi/status")
        def wifi_status():
            """Get WiFi hunting status."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                adapters = get_adapter_manager().get_status()
                wifi_db = get_wifi_db()
                stats = wifi_db.get_stats()

                # Get mode info
                mode = "pentest"
                if hasattr(self, '_mode_manager'):
                    mode = self._mode_manager.mode.value

                return json.dumps({
                    "mode": mode,
                    "adapters": adapters,
                    "stats": stats,
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/wifi/targets")
        def wifi_targets():
            """List WiFi targets."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                wifi_db = get_wifi_db()
                targets = wifi_db.list_targets(limit=100)
                return json.dumps({
                    "success": True,
                    "targets": [t.to_dict() for t in targets],
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/wifi/handshakes")
        def wifi_handshakes():
            """List captured handshakes."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                wifi_db = get_wifi_db()
                handshakes = wifi_db.list_handshakes(limit=50)
                return json.dumps({
                    "success": True,
                    "handshakes": [h.to_dict() for h in handshakes],
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/wifi/mode", method="POST")
        def wifi_mode_switch():
            """Switch WiFi mode."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            data = request.json or {}
            target_mode = data.get("mode", "pentest")

            try:
                result = self._wifi_cmds.mode(target_mode)
                return json.dumps(result)
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/wifi/deauth", method="POST")
        def wifi_deauth():
            """Send deauth packets."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            data = request.json or {}
            bssid = data.get("bssid")
            client = data.get("client")
            count = data.get("count", 3)

            if not bssid:
                return json.dumps({"error": "bssid required"})

            try:
                args = f"{bssid}"
                if client:
                    args += f" {client}"
                args += f" {count}"
                result = self._wifi_cmds.wifi_deauth(args)
                return json.dumps(result)
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/wifi/capture", method="POST")
        def wifi_capture():
            """Capture PMKID."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            data = request.json or {}
            bssid = data.get("bssid")

            if not bssid:
                return json.dumps({"error": "bssid required"})

            try:
                result = self._wifi_cmds.wifi_capture(bssid)
                return json.dumps(result)
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/wifi/adapter")
        def wifi_adapter():
            """Get WiFi adapter info."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                adapter_mgr = get_adapter_manager()
                status = adapter_mgr.get_status()
                best = status.get("best_monitor_adapter")
                adapters = status.get("adapters", [])
                # Find the best adapter or first available
                adapter = None
                if best:
                    adapter = next((a for a in adapters if a["interface"] == best), None)
                if not adapter and adapters:
                    adapter = adapters[0]
                return json.dumps({"adapter": adapter})
            except Exception as e:
                return json.dumps({"error": str(e), "adapter": None})

        @self._app.route("/api/wifi/monitor", method="POST")
        def wifi_monitor():
            """Toggle monitor mode."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                data = request.json or {}
                enable = data.get("enable", True)
                adapter_mgr = get_adapter_manager()

                # Get best adapter
                status = adapter_mgr.get_status()
                interface = status.get("best_monitor_adapter")
                if not interface:
                    # Try to find any monitor-capable adapter
                    adapters = status.get("adapters", [])
                    for a in adapters:
                        if a.get("monitor_capable"):
                            interface = a["interface"]
                            break

                if not interface:
                    return json.dumps({"error": "No monitor-capable adapter found"})

                if enable:
                    success, result = asyncio.run_coroutine_threadsafe(
                        adapter_mgr.enable_monitor_mode(interface), self._loop
                    ).result(timeout=30)
                else:
                    success, result = asyncio.run_coroutine_threadsafe(
                        adapter_mgr.disable_monitor_mode(interface), self._loop
                    ).result(timeout=30)

                # Refresh adapter status
                new_status = adapter_mgr.get_status()
                adapters = new_status.get("adapters", [])
                # Find the updated adapter (may have new name like wlan1mon)
                adapter = None
                if success:
                    # Look for interface by name or result name
                    for a in adapters:
                        if a["interface"] == result or a["interface"] == interface:
                            adapter = a
                            break
                if not adapter and adapters:
                    adapter = adapters[0]

                return json.dumps({
                    "success": success,
                    "message": result if not success else f"Monitor mode {'enabled' if enable else 'disabled'}",
                    "adapter": adapter
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/wifi/scan", method="POST")
        def wifi_scan():
            """Start WiFi scanning."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                # Get or create mode manager
                mode_mgr = self._get_mode_manager()
                from core.mode_manager import OperationMode

                # Switch to WiFi mode if not already
                if mode_mgr.mode not in (OperationMode.WIFI_PASSIVE, OperationMode.WIFI_ACTIVE):
                    future = asyncio.run_coroutine_threadsafe(
                        mode_mgr.switch_mode(OperationMode.WIFI_PASSIVE), self._loop
                    )
                    success, msg = future.result(timeout=60)
                    if not success:
                        return json.dumps({"error": f"Failed to switch mode: {msg}"})

                return json.dumps({"success": True, "message": "WiFi scanning started"})
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/wifi/hopping", method="POST")
        def wifi_hopping():
            """Toggle channel hopping."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                data = request.json or {}
                enable = data.get("enable", True)
                # Channel hopping is managed by bettercap
                # This is a placeholder - actual implementation would send
                # commands to bettercap's REST API
                return json.dumps({"success": True, "hopping": enable})
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/wifi/channel", method="POST")
        def wifi_channel():
            """Set specific channel."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                data = request.json or {}
                channel = data.get("channel", 1)
                # Channel setting is managed by bettercap
                # This is a placeholder - actual implementation would send
                # commands to bettercap's REST API
                return json.dumps({"success": True, "channel": channel})
            except Exception as e:
                return json.dumps({"error": str(e)})

        # ========================================
        # Pentest API Routes
        # ========================================

        def get_pentest_db() -> PentestDB:
            """Get PentestDB instance."""
            return PentestDB("~/.inkling/pentest.db")

        @self._app.route("/api/pentest/stats")
        def pentest_stats():
            """Get pentest dashboard stats."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                db = get_pentest_db()
                targets = db.list_targets()
                scans = db.get_scans(limit=1000)  # Get all for counting
                vulns = db.get_vulns(limit=1000)

                # Count vulns by severity
                vuln_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
                for v in vulns:
                    sev = v.severity.value if hasattr(v.severity, 'value') else v.severity
                    if sev in vuln_counts:
                        vuln_counts[sev] += 1

                # Count in-scope targets
                in_scope = sum(1 for t in targets if (t.scope.value if hasattr(t.scope, 'value') else t.scope) == "in_scope")

                return json.dumps({
                    "targets": len(targets),
                    "targets_in_scope": in_scope,
                    "scans": len(scans),
                    "vulnerabilities": len(vulns),
                    "vulns_by_severity": vuln_counts,
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/pentest/targets", method=["GET"])
        def list_targets():
            """List all targets."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                db = get_pentest_db()
                targets = db.list_targets()
                return json.dumps({
                    "success": True,
                    "targets": [
                        {
                            "id": t.id,
                            "ip": t.ip,
                            "hostname": t.hostname,
                            "scope": t.scope.value if hasattr(t.scope, 'value') else t.scope,
                            "notes": t.notes,
                            "created_at": t.created_at,
                        }
                        for t in targets
                    ]
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/pentest/targets", method=["POST"])
        def add_target():
            """Add a new target."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                data = request.json or {}
                ip = data.get("ip", "").strip()
                if not ip:
                    return json.dumps({"error": "IP/hostname is required"})

                db = get_pentest_db()
                scope_str = data.get("scope", "in-scope")
                try:
                    scope = Scope(scope_str)
                except ValueError:
                    scope = Scope.IN_SCOPE

                target = db.add_target(
                    ip=ip,
                    hostname=data.get("hostname"),
                    scope=scope,
                    notes=data.get("notes", ""),
                )
                return json.dumps({
                    "success": True,
                    "target": {
                        "id": target.id,
                        "ip": target.ip,
                        "hostname": target.hostname,
                        "scope": target.scope.value,
                        "notes": target.notes,
                        "created_at": target.created_at,
                    }
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/pentest/targets/<target_id:int>", method=["DELETE"])
        def delete_target(target_id: int):
            """Delete a target."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                db = get_pentest_db()
                deleted = db.remove_target(target_id)
                if deleted:
                    return json.dumps({"success": True})
                else:
                    response.status = 404
                    return json.dumps({"error": "Target not found"})
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/pentest/scans", method=["GET"])
        def list_scans():
            """List scan history."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                limit = int(request.query.get("limit", "25"))
                target_id = request.query.get("target_id")
                scan_type = request.query.get("type")

                db = get_pentest_db()

                # Filter by target if specified
                target_filter = int(target_id) if target_id else None
                type_filter = None
                if scan_type:
                    try:
                        type_filter = ScanType(scan_type)
                    except ValueError:
                        pass

                scans = db.get_scans(
                    target_id=target_filter,
                    scan_type=type_filter,
                    limit=limit
                )

                return json.dumps({
                    "success": True,
                    "scans": [
                        {
                            "id": s.id,
                            "target_id": s.target_id,
                            "scan_type": s.scan_type.value if hasattr(s.scan_type, 'value') else s.scan_type,
                            "ports_found": s.ports_found,
                            "vulns_found": s.vulns_found,
                            "timestamp": s.timestamp,
                            "duration_sec": s.duration_sec,
                        }
                        for s in scans
                    ]
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/pentest/scans/<scan_id:int>", method=["GET"])
        def get_scan_details(scan_id: int):
            """Get scan details including raw results."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                db = get_pentest_db()
                scan = db.get_scan(scan_id)
                if not scan:
                    response.status = 404
                    return json.dumps({"error": "Scan not found"})

                # Parse result JSON
                result_data = {}
                if scan.result_json:
                    try:
                        result_data = json.loads(scan.result_json)
                    except json.JSONDecodeError:
                        result_data = {"raw": scan.result_json}

                return json.dumps({
                    "success": True,
                    "scan": {
                        "id": scan.id,
                        "target_id": scan.target_id,
                        "scan_type": scan.scan_type.value if hasattr(scan.scan_type, 'value') else scan.scan_type,
                        "ports_found": scan.ports_found,
                        "vulns_found": scan.vulns_found,
                        "timestamp": scan.timestamp,
                        "result": result_data,
                    }
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/pentest/vulns", method=["GET"])
        def list_vulns():
            """List vulnerabilities."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                limit = int(request.query.get("limit", "200"))
                severity = request.query.get("severity")
                target_id = request.query.get("target_id")

                db = get_pentest_db()

                # Filter by severity if specified
                severity_filter = None
                if severity:
                    try:
                        severity_filter = Severity(severity)
                    except ValueError:
                        pass

                # Get vulns with optional filters
                target_filter = int(target_id) if target_id else None
                vulns = db.get_vulns(
                    target_id=target_filter,
                    severity=severity_filter,
                    limit=limit
                )

                # Get vuln counts for summary
                vuln_counts = db.get_vuln_counts()

                return json.dumps({
                    "success": True,
                    "vulnerabilities": [
                        {
                            "id": v.id,
                            "scan_id": v.scan_id,
                            "target_id": v.target_id,
                            "severity": v.severity.value if hasattr(v.severity, 'value') else v.severity,
                            "title": v.title,
                            "description": v.description,
                            "cvss": v.cvss,
                            "cve": v.cve,
                            "port": v.port,
                            "service": v.service,
                            "evidence": v.evidence,
                        }
                        for v in vulns
                    ],
                    "counts": vuln_counts,
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

        @self._app.route("/api/pentest/scan", method=["POST"])
        def run_quick_scan():
            """Run a quick scan on a target."""
            auth_err = self._require_api_auth()
            if auth_err:
                return auth_err
            response.content_type = "application/json"

            try:
                data = request.json or {}
                target = data.get("target", "").strip()
                scan_type = data.get("type", "nmap")

                if not target:
                    return json.dumps({"error": "Target is required"})

                # For async scans, we'll queue and return immediately
                # The actual scan runs via the command handlers
                result = self._pentest_cmds.scan(target) if scan_type == "nmap" else \
                         self._pentest_cmds.web_scan(target) if scan_type == "nikto" else \
                         self._pentest_cmds.ports(target)

                return json.dumps({
                    "success": not result.get("error", False),
                    "message": result.get("response", "Scan initiated"),
                })
            except Exception as e:
                return json.dumps({"error": str(e)})

    def _task_to_dict(self, task: Task) -> Dict[str, Any]:
        """Convert Task to JSON-serializable dict."""
        from datetime import datetime

        data = {
            "id": task.id,
            "title": task.title,
            "description": task.description,
            "status": task.status.value,
            "priority": task.priority.value,
            "created_at": datetime.fromtimestamp(task.created_at).isoformat(),
            "tags": task.tags,
            "project": task.project,
        }

        if task.due_date:
            data["due_date"] = datetime.fromtimestamp(task.due_date).isoformat()
            data["days_until_due"] = task.days_until_due
            data["is_overdue"] = task.is_overdue

        if task.completed_at:
            data["completed_at"] = datetime.fromtimestamp(task.completed_at).isoformat()

        if task.subtasks:
            data["subtasks"] = task.subtasks
            data["subtasks_completed"] = task.subtasks_completed
            data["completion_percentage"] = task.completion_percentage

        return data

    def _get_face_str(self) -> str:
        """Get current face as string."""
        face_name = self.personality.face
        return self._faces.get(face_name, self._faces["default"])

    def _save_config_file(self, new_settings: dict) -> None:
        """Save settings to config.local.yml"""
        from pathlib import Path
        import yaml

        config_file = Path("config.local.yml")

        # Load existing config or start fresh
        if config_file.exists():
            with open(config_file) as f:
                config = yaml.safe_load(f) or {}
        else:
            config = {}

        # Update device name
        if "name" in new_settings:
            if "device" not in config:
                config["device"] = {}
            config["device"]["name"] = new_settings["name"]

        # Update personality traits
        if "traits" in new_settings:
            if "personality" not in config:
                config["personality"] = {}
            config["personality"].update(new_settings["traits"])

        # Update display settings
        if "display" in new_settings:
            if "display" not in config:
                config["display"] = {}

            display_settings = new_settings["display"]

            # Update dark mode
            if "dark_mode" in display_settings:
                config["display"]["dark_mode"] = display_settings["dark_mode"]

            # Update screensaver settings
            if "screensaver" in display_settings:
                if "screensaver" not in config["display"]:
                    config["display"]["screensaver"] = {}
                config["display"]["screensaver"].update(display_settings["screensaver"])

        # Update AI configuration
        if "ai" in new_settings:
            if "ai" not in config:
                config["ai"] = {}

            ai_settings = new_settings["ai"]

            # Update primary provider
            if "primary" in ai_settings:
                config["ai"]["primary"] = ai_settings["primary"]

            # Update provider-specific settings
            for provider in ["anthropic", "openai", "gemini", "ollama"]:
                if provider in ai_settings:
                    if provider not in config["ai"]:
                        config["ai"][provider] = {}
                    config["ai"][provider].update(ai_settings[provider])

            # Update budget settings
            if "budget" in ai_settings:
                if "budget" not in config["ai"]:
                    config["ai"]["budget"] = {}
                config["ai"]["budget"].update(ai_settings["budget"])

        # Write back to file
        with open(config_file, 'w') as f:
            yaml.dump(config, f, default_flow_style=False)

    # Command handlers (all prefixed with _cmd_)

    def _cmd_help(self) -> Dict[str, Any]:
        """Show all available commands."""
        return self._info_cmds.help()

    def _cmd_mood(self) -> Dict[str, Any]:
        """Show current mood."""
        return self._info_cmds.mood()

    def _cmd_energy(self) -> Dict[str, Any]:
        """Show energy level."""
        return self._play_cmds.energy()

    def _cmd_traits(self) -> Dict[str, Any]:
        """Show personality traits."""
        return self._info_cmds.traits()

    def _cmd_stats(self) -> Dict[str, Any]:
        """Show token stats."""
        return self._info_cmds.stats()

    def _cmd_level(self) -> Dict[str, Any]:
        """Show level and progression."""
        return self._info_cmds.level()

    def _cmd_prestige(self) -> Dict[str, Any]:
        """Handle prestige (not supported in web mode)."""
        return self._info_cmds.prestige()

    def _cmd_tasks(self, args: str = "") -> Dict[str, Any]:
        """List tasks with optional filters."""
        return self._task_cmds.tasks(args)

    def _cmd_task(self, args: str) -> Dict[str, Any]:
        """Create or show a task."""
        return self._task_cmds.task(args)

    def _cmd_done(self, args: str) -> Dict[str, Any]:
        """Mark a task as complete."""
        return self._task_cmds.done(args)

    def _cmd_cancel(self, args: str) -> Dict[str, Any]:
        """Cancel a task."""
        return self._task_cmds.cancel(args)

    def _cmd_delete(self, args: str) -> Dict[str, Any]:
        """Delete a task permanently."""
        return self._task_cmds.delete(args)

    def _cmd_taskstats(self) -> Dict[str, Any]:
        """Show task statistics."""
        return self._task_cmds.taskstats()

    def _cmd_system(self) -> Dict[str, Any]:
        """Show system stats."""
        return self._system_cmds.system()

    def _cmd_tools(self, args: str = "") -> Dict[str, Any]:
        """Show profile-aware Kali tool install status."""
        pentest_cfg = self._config.get("pentest", {})
        manager = KaliToolManager(
            data_dir=pentest_cfg.get("data_dir", "~/.inkling/pentest"),
            package_profile=pentest_cfg.get("package_profile", "pi-headless-curated"),
            required_tools=pentest_cfg.get("required_tools"),
            optional_tools=pentest_cfg.get("optional_tools"),
            enabled_profiles=pentest_cfg.get("enabled_profiles"),
        )
        args = (args or "").strip()
        if args == "profiles":
            lines = ["Available Kali profiles:"]
            for profile in manager.get_profiles_catalog():
                lines.append(
                    f"- {profile['name']} ({profile['package']}) - {profile['tool_count']} tools"
                )
            return {"response": "\n".join(lines), "status": "tools", "face": self._get_face_str()}

        if args.startswith("profile "):
            names = [n.strip() for n in args.removeprefix("profile ").replace(",", " ").split() if n.strip()]
            profile_status = manager.get_profile_status(names, refresh=True)
            lines = ["Profile status:"]
            for name, detail in profile_status["profiles"].items():
                lines.append(
                    f"- {name}: {detail['installed_count']}/{detail['total_tools']} installed "
                    f"(missing {detail['missing_count']})"
                )
            lines.append(f"Install command: {profile_status['install_command']}")
            return {"response": "\n".join(lines), "status": "tools", "face": self._get_face_str()}

        if args.startswith("install "):
            names = [n.strip() for n in args.removeprefix("install ").replace(",", " ").split() if n.strip()]
            return {
                "response": manager.get_profile_install_command(names),
                "status": "tools",
                "face": self._get_face_str(),
            }

        status = manager.get_tools_status(refresh=True)
        def _fmt_items(items: list[str], limit: int = 12) -> str:
            if len(items) <= limit:
                return ", ".join(items)
            hidden = len(items) - limit
            return f"{', '.join(items[:limit])}, ... (+{hidden} more)"

        lines = [f"Kali tool status ({status['package_profile']})"]
        if status["enabled_profiles"]:
            lines.append(f"Enabled profiles: {', '.join(status['enabled_profiles'])}")
        lines.append(f"Installed: {', '.join(status['installed']) or 'none'}")

        if status["required_missing"]:
            lines.append(f"Missing required: {_fmt_items(status['required_missing'])}")
            lines.append(f"Install baseline: {status['install_guidance']['pi_baseline']}")
        else:
            lines.append("Required tools OK")

        if status["optional_missing"]:
            lines.append(f"Missing optional: {_fmt_items(status['optional_missing'])}")
            lines.append(f"Optional install: {status['install_guidance']['optional_tools']}")
        else:
            lines.append("Optional tools OK")

        lines.append(f"Full profile option: {status['install_guidance']['full_profile']}")
        if status["install_guidance"]["profile_mix"] != "No profiles selected.":
            lines.append(f"Profile mix option: {status['install_guidance']['profile_mix']}")
        return {"response": "\n".join(lines), "status": "tools", "face": self._get_face_str()}

    def _cmd_config(self) -> Dict[str, Any]:
        """Show AI configuration."""
        return self._system_cmds.config()

    def _cmd_history(self) -> Dict[str, Any]:
        """Show recent messages."""
        return self._session_cmds.history()

    def _cmd_clear(self) -> Dict[str, Any]:
        """Clear conversation history."""
        return self._session_cmds.clear()

    def _cmd_face(self, args: str) -> Dict[str, Any]:
        """Test a face expression."""
        return self._display_cmds.face(args)

    def _cmd_faces(self) -> Dict[str, Any]:
        """List all available faces."""
        return self._display_cmds.faces()

    def _cmd_refresh(self) -> Dict[str, Any]:
        """Force display refresh."""
        return self._display_cmds.refresh()

    def _cmd_screensaver(self, args: str = "") -> Dict[str, Any]:
        """Toggle screen saver."""
        return self._display_cmds.screensaver(args)

    def _cmd_darkmode(self, args: str = "") -> Dict[str, Any]:
        """Toggle dark mode."""
        return self._display_cmds.darkmode(args)

    def _cmd_schedule(self, args: str = "") -> Dict[str, Any]:
        """Manage scheduled tasks."""
        return self._scheduler_cmds.schedule(args)

    def _cmd_ask(self, args: str) -> Dict[str, Any]:
        """Handle explicit chat command."""
        return self._session_cmds.ask(args)

    def _cmd_bash(self, args: str) -> Dict[str, Any]:
        """Disable bash execution in web UI."""
        return self._system_cmds.bash(args)

    def _cmd_wifi(self) -> Dict[str, Any]:
        """Show WiFi status and saved networks."""
        return self._system_cmds.wifi()

    def _cmd_btcfg(self) -> Dict[str, Any]:
        """Start BTBerryWifi BLE configuration service."""
        return self._system_cmds.btcfg()

    def _cmd_wifiscan(self) -> Dict[str, Any]:
        """Scan for nearby WiFi networks."""
        return self._system_cmds.wifiscan()

    # ================
    # Play Commands
    # ================

    def _cmd_walk(self) -> Dict[str, Any]:
        """Go for a walk."""
        return self._play_cmds.walk()

    def _cmd_dance(self) -> Dict[str, Any]:
        """Dance around."""
        return self._play_cmds.dance()

    def _cmd_exercise(self) -> Dict[str, Any]:
        """Exercise and stretch."""
        return self._play_cmds.exercise()

    def _cmd_play(self) -> Dict[str, Any]:
        """Play with a toy."""
        return self._play_cmds.play()

    def _cmd_pet(self) -> Dict[str, Any]:
        """Get petted."""
        return self._play_cmds.pet()

    def _cmd_rest(self) -> Dict[str, Any]:
        """Take a short rest."""
        return self._play_cmds.rest()

    def _cmd_thoughts(self) -> Dict[str, Any]:
        """Show recent autonomous thoughts."""
        return self._utility_cmds.thoughts()

    def _cmd_find(self, args: str = "") -> Dict[str, Any]:
        """Search tasks by keyword."""
        return self._utility_cmds.find(args)

    def _cmd_memory(self) -> Dict[str, Any]:
        """Show memory stats and recent entries."""
        return self._utility_cmds.memory()

    def _cmd_settings(self) -> Dict[str, Any]:
        """Show current settings (redirects to settings page in web mode)."""
        return self._utility_cmds.settings()

    def _cmd_backup(self) -> Dict[str, Any]:
        """Create a backup of Inkling data."""
        return self._utility_cmds.backup()

    def _cmd_journal(self) -> Dict[str, Any]:
        """Show recent journal entries."""
        return self._utility_cmds.journal()

    def _cmd_focus(self, args: str = "") -> Dict[str, Any]:
        """Manage focus sessions."""
        return self._focus_cmds.focus(args)

    # ================
    # Pentest Commands
    # ================

    def _cmd_scan(self, args: str = "") -> Dict[str, Any]:
        """Run nmap network scan on target."""
        return self._pentest_cmds.scan(args)

    def _cmd_web_scan(self, args: str = "") -> Dict[str, Any]:
        """Run nikto web vulnerability scan."""
        return self._pentest_cmds.web_scan(args)

    def _cmd_recon(self, args: str = "") -> Dict[str, Any]:
        """DNS/WHOIS enumeration on target."""
        return self._pentest_cmds.recon(args)

    def _cmd_ports(self, args: str = "") -> Dict[str, Any]:
        """Quick TCP port scan."""
        return self._pentest_cmds.ports(args)

    def _cmd_targets(self, args: str = "") -> Dict[str, Any]:
        """Manage target list."""
        return self._pentest_cmds.targets(args)

    def _cmd_vulns(self, args: str = "") -> Dict[str, Any]:
        """View discovered vulnerabilities."""
        return self._pentest_cmds.vulns(args)

    def _cmd_scans(self, args: str = "") -> Dict[str, Any]:
        """View scan history."""
        return self._pentest_cmds.scans(args)

    def _cmd_report(self, args: str = "") -> Dict[str, Any]:
        """Generate pentest report."""
        return self._pentest_cmds.report(args)

    # ================
    # WiFi Commands
    # ================

    def _cmd_mode(self, args: str = "") -> Dict[str, Any]:
        """Switch operation mode."""
        return self._wifi_cmds.mode(args)

    def _cmd_wifi_hunt(self, args: str = "") -> Dict[str, Any]:
        """Start WiFi hunting mode."""
        return self._wifi_cmds.wifi_hunt(args)

    def _cmd_wifi_targets(self, args: str = "") -> Dict[str, Any]:
        """List discovered WiFi networks."""
        return self._wifi_cmds.wifi_targets(args)

    def _cmd_wifi_deauth(self, args: str = "") -> Dict[str, Any]:
        """Deauth client from AP."""
        return self._wifi_cmds.wifi_deauth(args)

    def _cmd_wifi_capture(self, args: str = "") -> Dict[str, Any]:
        """Capture handshake/PMKID."""
        return self._wifi_cmds.wifi_capture(args)

    def _cmd_wifi_survey(self, args: str = "") -> Dict[str, Any]:
        """Run WiFi channel survey."""
        return self._wifi_cmds.wifi_survey(args)

    def _cmd_handshakes(self, args: str = "") -> Dict[str, Any]:
        """List captured handshakes."""
        return self._wifi_cmds.handshakes(args)

    def _cmd_adapters(self, args: str = "") -> Dict[str, Any]:
        """List WiFi adapters."""
        return self._wifi_cmds.adapters(args)

    # ================
    # Bluetooth Commands
    # ================

    def _cmd_bt_scan(self, args: str = "") -> Dict[str, Any]:
        """Scan for Bluetooth devices."""
        return self._bluetooth_cmds.bt_scan(args)

    def _cmd_bt_devices(self, args: str = "") -> Dict[str, Any]:
        """List known Bluetooth devices."""
        return self._bluetooth_cmds.bt_devices(args)

    def _cmd_ble_scan(self, args: str = "") -> Dict[str, Any]:
        """Scan for BLE devices."""
        return self._bluetooth_cmds.ble_scan(args)

    def _handle_command_sync(self, command: str) -> Dict[str, Any]:
        """Handle slash commands (sync wrapper)."""
        parts = command.split(maxsplit=1)
        cmd_name = parts[0].lower().lstrip("/")
        args = parts[1] if len(parts) > 1 else ""

        # Look up command in registry
        cmd_obj = get_command(cmd_name)
        if not cmd_obj:
            return {"response": f"Unknown command: /{cmd_name}", "error": True}

        # Check requirements
        if cmd_obj.requires_brain and not self.brain:
            return {"response": "This command requires AI features.", "error": True}

        if cmd_obj.requires_api and not getattr(self, "api_client", None):
            return {"response": "This command requires social features (set api_base in config).", "error": True}

        # Get handler method (convert hyphens to underscores for valid Python names)
        handler_name = f"_cmd_{cmd_obj.name.replace('-', '_')}"
        handler = getattr(self, handler_name, None)
        if not handler:
            return {"response": f"Command handler not implemented: {cmd_obj.name}", "error": True}

        # Call handler with args if needed (signature-based, no hardcoded command list).
        try:
            sig = inspect.signature(handler)
            params = list(sig.parameters.values())
            if params and params[0].name == "args":
                return handler(args)
            return handler()
        except Exception as e:
            import traceback
            error_msg = f"Command error: {str(e)}"
            traceback.print_exc()  # Print to server logs
            return {"response": error_msg, "error": True}

    def _handle_chat_sync(self, message: str) -> Dict[str, Any]:
        """Handle chat message (sync wrapper for async brain)."""
        # Increment chat count
        self.display.increment_chat_count()

        try:
            # Run async think in sync context
            future = asyncio.run_coroutine_threadsafe(
                self.brain.think(
                    user_message=message,
                    system_prompt=self.personality.get_system_prompt_context(),
                ),
                self._loop
            )
            result = future.result(timeout=30)

            self.personality.on_success(0.5)
            xp_awarded = self.personality.on_interaction(
                positive=True,
                chat_quality=result.chat_quality,
                user_message=message,
            )

            # Update display with Pwnagotchi UI (with pagination for long messages)
            from core.ui import word_wrap, MESSAGE_MAX_LINES
            # Use 32 chars/line to better match pixel-based rendering (250px display ~32-35 chars)
            lines = word_wrap(result.content, 32)
            if len(lines) > MESSAGE_MAX_LINES:
                # Use paginated display for long responses
                asyncio.run_coroutine_threadsafe(
                    self.display.show_message_paginated(
                        text=result.content,
                        face=self.personality.face,
                        page_delay=self.display.pagination_loop_seconds,
                        loop=True,
                    ),
                    self._loop
                )
            else:
                # Single page display
                asyncio.run_coroutine_threadsafe(
                    self.display.update(
                        face=self.personality.face,
                        text=result.content,
                        mood_text=self.personality.mood.current.value.title(),
                    ),
                    self._loop
                )

            return {
                "response": result.content,
                "meta": (
                    f"{result.provider} | {result.tokens_used} tokens | +{xp_awarded} XP"
                    if xp_awarded
                    else f"{result.provider} | {result.tokens_used} tokens"
                ),
                "face": self._get_face_str(),
                "status": self.personality.get_status_line(),
            }

        except QuotaExceededError:
            self.personality.on_failure(0.7)
            return {
                "response": "I've used too many words today. Let's chat tomorrow!",
                "face": self._faces["sad"],
                "status": "quota exceeded",
                "error": True,
            }

        except AllProvidersExhaustedError:
            self.personality.on_failure(0.8)
            return {
                "response": "I'm having trouble thinking right now...",
                "face": self._faces["sad"],
                "status": "AI error",
                "error": True,
            }

        except Exception as e:
            self.personality.on_failure(0.5)
            return {
                "response": f"Error: {str(e)}",
                "face": self._faces["sad"],
                "status": "error",
                "error": True,
            }

    async def run(self) -> None:
        """Start the web server."""
        self._running = True
        # Get the currently running event loop
        self._loop = asyncio.get_running_loop()

        # Start ngrok tunnel if enabled
        ngrok_tunnel = None
        ngrok_url = None
        if self._config.get("network", {}).get("ngrok", {}).get("enabled", False):
            try:
                from pyngrok import ngrok, conf

                # Set auth token if provided
                auth_token = self._config.get("network", {}).get("ngrok", {}).get("auth_token")
                if auth_token:
                    conf.get_default().auth_token = auth_token

                # Start tunnel
                ngrok_tunnel = ngrok.connect(self.port, "http")
                ngrok_url = ngrok_tunnel.public_url
                print(f"🌐 Ngrok tunnel: {ngrok_url}")
                if self._auth_enabled:
                    print(f"🔐 Password protection enabled (SERVER_PW)")
            except ImportError:
                print("⚠️  pyngrok not installed. Run: pip install pyngrok")
            except Exception as e:
                print(f"⚠️  Failed to start ngrok: {e}")

        # Show startup message
        display_text = f"Web UI at {ngrok_url or f'http://{self.host}:{self.port}'}"
        await self.display.update(
            face="excited",
            text=display_text,
            mood_text="Excited",
        )
        await self.display.start_auto_refresh()

        print(f"\nWeb UI available at http://{self.host}:{self.port}")
        if ngrok_url:
            print(f"Public URL: {ngrok_url}")
        if self._auth_enabled:
            print("🔐 Authentication required")
        print("Press Ctrl+C to stop")

        # Run server in a thread
        def run_server():
            if WEBSOCKET_AVAILABLE:
                # Use GeventWebSocketServer for WebSocket support
                print("🔌 WebSocket terminal enabled")
                server = WSGIServer(
                    (self.host, self.port),
                    self._app,
                    handler_class=WebSocketHandler,
                    log=None,
                )
                server.serve_forever()
            else:
                # Fall back to standard Bottle server
                print("⚠️  WebSocket unavailable (install gevent-websocket)")
                self._app.run(
                    host=self.host,
                    port=self.port,
                    quiet=True,
                )

        server_thread = threading.Thread(target=run_server, daemon=True)
        server_thread.start()

        # Keep the async loop running
        try:
            while self._running:
                await asyncio.sleep(1)
                self.personality.update()
        finally:
            await self.display.stop_auto_refresh()
            # Disconnect ngrok tunnel on exit
            if ngrok_tunnel:
                try:
                    from pyngrok import ngrok
                    ngrok.disconnect(ngrok_tunnel.public_url)
                    print("Ngrok tunnel closed")
                except Exception:
                    pass

    def stop(self) -> None:
        """Stop the web server."""
        self._running = False

    # ========================================
    # Crypto Watcher Commands
    # ========================================
