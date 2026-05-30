#!/usr/bin/env python3
"""
Integration test verifying every registry command has a handler in both modes.

Parses the mode source files with `ast` (no heavy imports / hardware needed).
"""

import ast
from pathlib import Path

from core.commands import COMMANDS, get_commands_by_category

ROOT = Path(__file__).resolve().parent.parent


def _class_methods(path: Path, class_name: str) -> set[str]:
    """Extract method names of a class from a source file via AST."""
    tree = ast.parse(path.read_text())
    methods: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods.add(item.name)
    return methods


def test_ssh_mode_has_all_handlers():
    """SSH mode defines every command handler in the registry."""
    ssh_methods = _class_methods(ROOT / "modes" / "ssh_chat.py", "SSHChatMode")
    missing = [cmd.handler for cmd in COMMANDS if cmd.handler not in ssh_methods]
    assert missing == [], f"SSH mode missing handlers: {missing}"


def test_web_mode_has_all_handlers():
    """Web mode mirrors each handler with a leading underscore (e.g. _cmd_web_scan)."""
    web_methods = _class_methods(ROOT / "modes" / "web_chat.py", "WebChatMode")
    missing = [f"_{cmd.handler}" for cmd in COMMANDS if f"_{cmd.handler}" not in web_methods]
    assert missing == [], f"Web mode missing handlers: {missing}"


def test_command_coverage():
    """Commands are organized into categories without crashing."""
    categories = get_commands_by_category()
    assert categories
    assert "crypto" not in categories  # legacy category fully removed
