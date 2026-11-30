"""
GuardianNet X — SSE Event Broadcaster
Provides a per-scan asyncio.Queue-based broadcaster so the
/api/v1/scans/{scan_id}/stream endpoint can relay live pipeline
progress to the frontend without polling.
"""
import asyncio
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Literal, Optional
from uuid import UUID

log = logging.getLogger(__name__)

StageType = Literal[
    "DISCOVER", "ASSESS", "CORRELATE", "PREDICT",
    "COMPLETED", "FAILED",
]


@dataclass
class StageProgressEvent:
    scan_id:      str
    stage:        StageType
    progress_pct: int            # 0-100
    log_line:     str
    timestamp:    str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    error:        Optional[str] = None

    def to_sse(self) -> str:
        payload = {
            "scan_id":      self.scan_id,
            "stage":        self.stage,
            "progress_pct": self.progress_pct,
            "log_line":     self.log_line,
            "timestamp":    self.timestamp,
        }
        if self.error:
            payload["error"] = self.error
        return f"data: {json.dumps(payload)}\n\n"


# scan_id → Queue[str]  (SSE-formatted strings)
_queues: Dict[str, asyncio.Queue] = {}


def get_or_create_queue(scan_id: str) -> asyncio.Queue:
    if scan_id not in _queues:
        _queues[scan_id] = asyncio.Queue(maxsize=500)
    return _queues[scan_id]


def drop_queue(scan_id: str) -> None:
    _queues.pop(scan_id, None)


async def broadcast(scan_id: str, evt: StageProgressEvent) -> None:
    """Push an SSE event to the scan's queue (non-blocking)."""
    q = get_or_create_queue(scan_id)
    try:
        q.put_nowait(evt.to_sse())
    except asyncio.QueueFull:
        log.debug("SSE queue full for scan %s — dropping event", scan_id)


class EventBroadcaster:
    """
    Thin wrapper so pipeline stages can call
    `await broadcaster.emit(stage, pct, message)`.
    """

    def __init__(self, scan_id: str) -> None:
        self.scan_id = scan_id

    async def emit(
        self,
        stage: StageType,
        pct: int,
        message: str,
        error: Optional[str] = None,
    ) -> None:
        evt = StageProgressEvent(
            scan_id=self.scan_id,
            stage=stage,
            progress_pct=pct,
            log_line=message,
            error=error,
        )
        await broadcast(self.scan_id, evt)
        log.info("[%s] %s %d%% — %s", self.scan_id[:8], stage, pct, message)
