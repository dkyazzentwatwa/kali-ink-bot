"""Info and status commands."""
from typing import Dict, Any

from core.commands import get_commands_by_category
from . import CommandHandler


class InfoCommands(CommandHandler):
    """Handlers for info commands (/help, /mood, /traits, /stats)."""

    def help(self) -> Dict[str, Any]:
        """Show all available commands."""
        categories = get_commands_by_category()

        response_lines = ["KALI INK BOT COMMANDS\n"]

        category_titles = {
            "wifi": "WiFi Hunting",
            "bluetooth": "Bluetooth",
            "pentest": "Pentest Tools",
            "info": "Status & Info",
            "personality": "Personality",
            "tasks": "Task Management",
            "scheduler": "Scheduler",
            "system": "System",
            "display": "Display",
            "session": "Session",
        }

        arg_commands = {
            "face", "ask", "task", "done", "cancel", "delete", "schedule",
            "bash", "tools", "focus", "scan", "web-scan", "recon", "ports",
            "mode", "wifi-hunt", "wifi-deauth", "wifi-capture", "bt-scan",
        }
        ordered_categories = [
            "wifi", "bluetooth", "pentest", "info", "personality", "tasks",
            "scheduler", "system", "display", "session",
        ]

        for cat_key in ordered_categories:
            if cat_key in categories:
                response_lines.append(f"\n{category_titles.get(cat_key, cat_key.title())}:")
                for cmd in categories[cat_key]:
                    usage = f"/{cmd.name}"
                    if cmd.name in arg_commands:
                        usage += " <arg>"
                    response_lines.append(f"  {usage} - {cmd.description}")

        if "tools" in [cmd.name for cmd in categories.get("system", [])]:
            response_lines.extend(
                [
                    "\nKali Tools Shortcuts:",
                    "  /tools - Baseline Kali status",
                    "  /tools profiles - List modular profile groups",
                    "  /tools profile web,passwords - Profile-specific status",
                    "  /tools install web,vulnerability - Install command generator",
                ]
            )

        response_lines.append("\n\nJust type (no /) to chat with AI")

        return {
            "response": "\n".join(response_lines),
            "face": self._get_face_str(),
            "status": self.personality.get_status_line(),
        }

    def mood(self) -> Dict[str, Any]:
        """Show current mood."""
        mood = self.personality.mood
        return {
            "response": f"Mood: {mood.current.value}\nIntensity: {mood.intensity:.0%}\nEnergy: {self.personality.energy:.0%}",
            "face": self._get_face_str(),
            "status": self.personality.get_status_line(),
        }

    def traits(self) -> Dict[str, Any]:
        """Show personality traits."""
        traits = self.personality.traits

        def bar(value: float) -> str:
            filled = int(value * 10)
            return "█" * filled + "░" * (10 - filled)

        response = "PERSONALITY TRAITS\n\n"
        response += f"Curiosity:    [{bar(traits.curiosity)}] {traits.curiosity:.0%}\n"
        response += f"Cheerfulness: [{bar(traits.cheerfulness)}] {traits.cheerfulness:.0%}\n"
        response += f"Verbosity:    [{bar(traits.verbosity)}] {traits.verbosity:.0%}\n"
        response += f"Playfulness:  [{bar(traits.playfulness)}] {traits.playfulness:.0%}\n"
        response += f"Empathy:      [{bar(traits.empathy)}] {traits.empathy:.0%}\n"
        response += f"Independence: [{bar(traits.independence)}] {traits.independence:.0%}"

        return {
            "response": response,
            "face": self._get_face_str(),
            "status": self.personality.get_status_line(),
        }

    def stats(self) -> Dict[str, Any]:
        """Show token stats."""
        stats = self.brain.get_stats()
        return {
            "response": f"Tokens used: {stats['tokens_used_today']}\nRemaining: {stats['tokens_remaining']}\nProviders: {', '.join(stats['providers'])}",
            "face": self._get_face_str(),
            "status": self.personality.get_status_line(),
        }
