"""Clean, secure sample Python application for CyberPowerHouse false-positive benchmarking."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import yaml


API_KEY = os.getenv("SERVICE_API_KEY", "")


def hash_value(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def get_user_by_id(user_id: int) -> list[tuple]:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("SELECT id, username FROM users WHERE id = ?", (user_id,))
    return cur.fetchall()


def check_version() -> str:
    out = subprocess.check_output(["python", "--version"], shell=False, text=True)
    return out.strip()


def load_config(raw_json: str, raw_yaml: str) -> tuple[dict, dict]:
    return json.loads(raw_json), yaml.safe_load(raw_yaml)
