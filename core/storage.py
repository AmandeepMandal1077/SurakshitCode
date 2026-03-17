from __future__ import annotations

"""
core/storage.py – MongoDB persistence helpers for VeriPipe.

Uses pymongo to talk to a local MongoDB instance.
Database: ``veripipe``
Collections: ``scans``, ``models``.
"""

from datetime import datetime, timezone
from typing import Any, Optional

from pymongo import MongoClient
from pymongo.database import Database

# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------
_client: Optional[MongoClient] = None


def get_db(
    host: str = "localhost",
    port: int = 27017,
    db_name: str = "veripipe",
) -> Database:
    """Return a pymongo Database handle, reusing the connection."""
    global _client
    if _client is None:
        _client = MongoClient(host, port, serverSelectionTimeoutMS=5000)
    return _client[db_name]


# ---------------------------------------------------------------------------
# Scan records
# ---------------------------------------------------------------------------

def save_scan(record: dict[str, Any]) -> str:
    """Insert a scan record into ``veripipe.scans``.

    Adds a ``created_at`` timestamp if not present.
    Returns the inserted document's ``_id`` as a string.
    """
    db = get_db()
    if "created_at" not in record:
        record["created_at"] = datetime.now(timezone.utc).isoformat()
    result = db.scans.insert_one(record)
    return str(result.inserted_id)


def get_scans(
    filter_dict: Optional[dict[str, Any]] = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Retrieve scan records from ``veripipe.scans``.

    *filter_dict* is passed directly to ``find()``.
    Returns up to *limit* documents (newest first).
    """
    db = get_db()
    cursor = db.scans.find(filter_dict or {}).sort("created_at", -1).limit(limit)
    return list(cursor)


# ---------------------------------------------------------------------------
# Model metadata
# ---------------------------------------------------------------------------

def save_model_info(info: dict[str, Any]) -> str:
    """Insert model metadata/metrics into ``veripipe.models``.

    Returns the inserted document's ``_id`` as a string.
    """
    db = get_db()
    if "created_at" not in info:
        info["created_at"] = datetime.now(timezone.utc).isoformat()
    result = db.models.insert_one(info)
    return str(result.inserted_id)
