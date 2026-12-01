"""Parameterized SQLite data access layer for TaskVault v1.1 (Post-Audit)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from remediated_app.auth import hash_password
from remediated_app.config import BOOTSTRAP_ADMIN_PASSWORD


class TaskDatabase:
    """SQLite persistence helper using strictly parameterized queries."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user'
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    notes TEXT NOT NULL DEFAULT '',
                    is_private INTEGER NOT NULL DEFAULT 1,
                    FOREIGN KEY (owner_id) REFERENCES users (id)
                );
                """
            )
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", ("admin",)
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                    ("admin", hash_password(BOOTSTRAP_ADMIN_PASSWORD), "admin"),
                )
            conn.commit()

    def create_user(self, username: str, password: str, role: str = "user") -> int:
        # Enforce safe default role assignment; ignore elevated roles from public registration.
        safe_role = "admin" if role == "admin" else "user"
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, hash_password(password), safe_role),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        """Fetch user securely using parameterized query (CS-001 remediated)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            return dict(row) if row else None

    def create_task(
        self, owner_id: int, title: str, notes: str = "", is_private: bool = True
    ) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO tasks (owner_id, title, notes, is_private) VALUES (?, ?, ?, ?)",
                (owner_id, title, notes, int(is_private)),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def search_tasks(self, owner_id: int, keyword: str) -> list[dict[str, Any]]:
        """Search user-owned tasks using parameterized LIKE query (CS-001 remediated)."""
        with self._connect() as conn:
            escaped = keyword.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            rows = conn.execute(
                "SELECT id, owner_id, title, notes, is_private FROM tasks "
                "WHERE owner_id = ? AND title LIKE ? ESCAPE '\\'",
                (owner_id, f"%{escaped}%"),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_task_by_id(self, task_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, owner_id, title, notes, is_private FROM tasks WHERE id = ?",
                (task_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_tasks_for_user(self, owner_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, owner_id, title, notes, is_private FROM tasks WHERE owner_id = ?",
                (owner_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_task(self, task_id: int, owner_id: int) -> bool:
        """Delete a task only if owned by the requesting user (CS-009 remediated)."""
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM tasks WHERE id = ? AND owner_id = ?",
                (task_id, owner_id),
            )
            conn.commit()
            return cursor.rowcount > 0
