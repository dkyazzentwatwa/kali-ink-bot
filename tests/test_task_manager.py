#!/usr/bin/env python3
"""
Tests for the Task Manager and its personality/heartbeat integration.
"""

import os
import time

import pytest

from core.tasks import TaskManager, TaskStatus, Priority
from core.personality import Personality, Mood
from core.heartbeat import Heartbeat, HeartbeatConfig


@pytest.fixture
def tm(temp_data_dir):
    """An isolated TaskManager backed by a temp SQLite db, seeded with tasks."""
    manager = TaskManager(db_path=os.path.join(temp_data_dir, "tasks.db"))

    manager.create_task(
        title="Write documentation",
        description="Document the task manager features",
        priority=Priority.HIGH,
        tags=["docs"],
    )
    completed = manager.create_task(
        title="Fix bug in display",
        description="E-ink display flickers",
        priority=Priority.URGENT,
        due_date=time.time() + 86400,  # due tomorrow
        tags=["bug"],
    )
    manager.create_task(
        title="Overdue task",
        description="This should be overdue",
        priority=Priority.MEDIUM,
        due_date=time.time() - 86400,  # due yesterday
    )
    manager.complete_task(completed.id)
    return manager


def test_task_crud(temp_data_dir):
    """Create, update, and complete tasks."""
    manager = TaskManager(db_path=os.path.join(temp_data_dir, "tasks.db"))

    task = manager.create_task(title="Write docs", priority=Priority.HIGH)
    assert task.id
    assert task.status == TaskStatus.PENDING

    task.status = TaskStatus.IN_PROGRESS
    manager.update_task(task)
    assert manager.get_task(task.id).status == TaskStatus.IN_PROGRESS

    completed = manager.complete_task(task.id)
    assert completed.status == TaskStatus.COMPLETED
    assert completed.completed_at is not None


def test_task_queries(tm):
    """Overdue / due-soon / stats queries."""
    assert len(tm.get_overdue_tasks()) == 1
    assert all(t.days_until_due < 0 for t in tm.get_overdue_tasks())

    stats = tm.get_stats()
    assert stats["total"] == 3
    assert stats["completed"] == 1
    assert stats["overdue"] == 1


def test_personality_task_event_sets_mood(tm):
    """Completing a task nudges mood and returns a celebration message (no XP)."""
    personality = Personality(name="TestInkling")

    result = personality.on_task_event(
        "task_completed",
        {"priority": "urgent", "title": "Fix bug", "was_on_time": True},
    )
    assert result is not None
    assert "message" in result
    # No gamification fields leak through anymore.
    assert "xp_awarded" not in result
    assert personality.mood.current == Mood.GRATEFUL


def test_personality_task_started_mood():
    """Starting a task makes the companion intense/focused."""
    personality = Personality(name="TestInkling")
    personality.on_task_event("task_started", {"title": "Scan network"})
    assert personality.mood.current == Mood.INTENSE


@pytest.mark.asyncio
async def test_heartbeat_task_reminder_no_tasks(personality):
    """Heartbeat task behaviors run without error when nothing is due."""
    hb = Heartbeat(personality, config=HeartbeatConfig(tick_interval_seconds=1))
    # Should not raise even though no task_manager is wired in.
    result = await hb._behavior_remind_overdue()
    assert result is None or isinstance(result, str)
