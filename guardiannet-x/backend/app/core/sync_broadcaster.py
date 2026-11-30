"""
GuardianNet X — Real-Time Cross-App Sync Broadcaster (Server-Sent Events)
Provides shared in-memory pub/sub so accounts created, updated, or flagged
on NovaCorp Employee Hub (:3000) or GUARDIANNET X SOC (:5173) instantly propagate.
"""
import asyncio
import json
import logging
from typing import Any, Dict

log = logging.getLogger(__name__)


class SyncBroadcaster:
    def __init__(self):
        self._subscribers: set[asyncio.Queue] = set()

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=150)
        self._subscribers.add(q)
        log.info(f"[SSE Sync] New client subscribed. Total subscribers: {len(self._subscribers)}")
        return q

    def unsubscribe(self, q: asyncio.Queue):
        self._subscribers.discard(q)
        log.info(f"[SSE Sync] Client unsubscribed. Total subscribers: {len(self._subscribers)}")

    async def broadcast(self, event_type: str, data: Dict[str, Any]):
        payload = json.dumps({"type": event_type, **data})
        msg = f"data: {payload}\n\n"
        log.info(f"[SSE Sync] Broadcasting event: {event_type} to {len(self._subscribers)} subscribers")
        stale = []
        for q in list(self._subscribers):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                stale.append(q)
            except Exception as e:
                log.warning(f"[SSE Sync] Error broadcasting to queue: {e}")
                stale.append(q)
        for q in stale:
            self._subscribers.discard(q)


sync_broadcaster = SyncBroadcaster()
