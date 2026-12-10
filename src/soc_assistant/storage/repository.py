"""SQLite-backed persistence repository for analyzed security alerts and incident reports."""

from datetime import datetime, timezone
import logging
from pathlib import Path
import sqlite3
import threading

from soc_assistant.models.alert import SeverityLevel
from soc_assistant.models.report import AnalyzeAlertResponse, StoredAlertRecord

logger = logging.getLogger(__name__)


class AlertRepository:
    """Thread-safe SQLite repository storing full alert analysis payloads."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _initialize(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        alert_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        threat_category TEXT NOT NULL,
                        status TEXT NOT NULL,
                        payload_json TEXT NOT NULL
                    )
                    """
                )
                conn.commit()
        logger.info("Initialized SQLite AlertRepository at %s", self.db_path)

    def save_alert(self, response: AnalyzeAlertResponse) -> StoredAlertRecord:
        """Persist or replace an analyzed alert record."""
        created_at = datetime.now(timezone.utc)
        record = StoredAlertRecord(
            alert_id=response.alert.alert_id,
            created_at=created_at,
            severity=response.analysis.severity,
            threat_category=response.analysis.threat_category,
            status="analyzed",
            payload=response,
        )
        payload_json = response.model_dump_json()

        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO alerts (
                        alert_id, created_at, severity, threat_category, status, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.alert_id,
                        record.created_at.isoformat(),
                        record.severity.value,
                        record.threat_category,
                        record.status,
                        payload_json,
                    ),
                )
                conn.commit()
        logger.debug("Saved alert %s to repository", record.alert_id)
        return record

    def get_alert(self, alert_id: str) -> StoredAlertRecord | None:
        """Retrieve a stored alert record by alert_id."""
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT alert_id, created_at, severity, threat_category, status, payload_json
                    FROM alerts
                    WHERE alert_id = ?
                    """,
                    (alert_id,),
                ).fetchone()

        if row is None:
            return None

        payload = AnalyzeAlertResponse.model_validate_json(row["payload_json"])
        return StoredAlertRecord(
            alert_id=row["alert_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            severity=SeverityLevel(row["severity"]),
            threat_category=row["threat_category"],
            status=row["status"],
            payload=payload,
        )

    def health_check(self) -> tuple[bool, int]:
        """Verify database connectivity and return total stored alert count."""
        try:
            with self._lock:
                with self._connect() as conn:
                    row = conn.execute("SELECT COUNT(*) AS cnt FROM alerts").fetchone()
                    count = int(row["cnt"]) if row else 0
            return True, count
        except sqlite3.Error as exc:  # pragma: no cover
            logger.error("Database health check failed: %s", exc)
            return False, 0
