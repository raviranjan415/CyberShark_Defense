"""CyberShark Defense — Lightweight Stdlib Asyncio Scheduler (replaces APScheduler).

Runs background periodic jobs (7-day event retention/compaction, scheduled CSQL
detection rules, Continuous Threat Intelligence synchronization, and model/baseline
maintenance) using only Python stdlib asyncio without requiring external scheduler deps.
"""

from __future__ import annotations

import asyncio
import datetime
import logging
import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional

logger = logging.getLogger("cybershark.scheduler")


@dataclass
class ScheduledJobState:
    name: str
    interval_seconds: int
    description: str
    handler: Callable[[], Any]
    run_on_startup: bool = False
    startup_delay_seconds: float = 5.0
    enabled: bool = True
    run_count: int = 0
    error_count: int = 0
    last_run_at: Optional[str] = None
    last_duration_ms: Optional[float] = None
    last_status: str = "IDLE"
    last_result: Any = None
    last_error: Optional[str] = None
    next_run_epoch: float = 0.0
    running: bool = False


class CyberSharkScheduler:
    """Zero-dependency pure-asyncio background job scheduler."""

    def __init__(self) -> None:
        self._jobs: Dict[str, ScheduledJobState] = {}
        self._tasks: Dict[str, asyncio.Task[Any]] = {}
        self._started: bool = False
        self._started_at: Optional[str] = None
        self._defaults_registered: bool = False

    def register_job(
        self,
        name: str,
        interval_seconds: int,
        handler: Callable[[], Any],
        description: str = "",
        run_on_startup: bool = False,
        startup_delay_seconds: float = 5.0,
        enabled: bool = True,
    ) -> None:
        self._jobs[name] = ScheduledJobState(
            name=name,
            interval_seconds=max(10, int(interval_seconds)),
            description=description,
            handler=handler,
            run_on_startup=run_on_startup,
            startup_delay_seconds=max(0.0, float(startup_delay_seconds)),
            enabled=enabled,
            next_run_epoch=time.time() + (startup_delay_seconds if run_on_startup else interval_seconds),
        )

    def register_default_jobs(self) -> None:
        if self._defaults_registered:
            return
        self._defaults_registered = True

        def _run_retention_prune() -> Dict[str, Any]:
            from backend.engine.event_store import event_store

            return event_store.prune_expired_events(retention_days=7, archive=True)

        def _run_scheduled_csql() -> Dict[str, Any]:
            from backend.engine.detection_engine import detection_engine

            return detection_engine.evaluate_scheduled_rules()

        def _run_cti_sync() -> Dict[str, Any]:
            try:
                from backend.engine.cti_sync import cti_sync_service

                return cti_sync_service.sync_due_feeds(trigger="scheduler")
            except ImportError:
                return {"status": "SKIPPED", "reason": "CTI sync module not initialized"}

        def _run_dataset_refresh_check() -> Dict[str, Any]:
            from backend.engine.event_store import event_store

            return event_store.get_storage_health()

        self.register_job(
            name="retention_prune_7d",
            interval_seconds=3600,
            handler=_run_retention_prune,
            description="Compact hot EventStore JSONL and archive events older than 7 days",
            run_on_startup=False,
            startup_delay_seconds=10.0,
        )
        self.register_job(
            name="scheduled_csql_rules",
            interval_seconds=300,
            handler=_run_scheduled_csql,
            description="Evaluate scheduled CSQL detection rules across organizations",
            run_on_startup=False,
            startup_delay_seconds=15.0,
        )
        self.register_job(
            name="cti_feed_sync",
            interval_seconds=1800,
            handler=_run_cti_sync,
            description="Background Threat Intelligence feed check & retromatch (Kev/EPSS/MITRE/TAXII)",
            run_on_startup=False,
            startup_delay_seconds=20.0,
        )
        self.register_job(
            name="storage_health_check",
            interval_seconds=900,
            handler=_run_dataset_refresh_check,
            description="Monitor EventStore hot size, archive size, and disk threshold warnings",
            run_on_startup=True,
            startup_delay_seconds=3.0,
        )

    async def execute_job(self, name: str) -> Dict[str, Any]:
        self.register_default_jobs()
        job = self._jobs.get(name)
        if not job:
            raise KeyError(f"Unknown scheduler job: {name}")
        if job.running:
            return {"name": name, "status": "ALREADY_RUNNING"}

        job.running = True
        t0 = time.perf_counter()
        try:
            res = job.handler()
            if asyncio.iscoroutine(res):
                res = await res
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            job.run_count += 1
            job.last_duration_ms = elapsed_ms
            job.last_run_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            job.last_status = "SUCCESS"
            job.last_error = None
            job.last_result = res if isinstance(res, (dict, list, str, int, float, bool)) else str(res)
            job.next_run_epoch = time.time() + job.interval_seconds
            return {
                "name": name,
                "status": "SUCCESS",
                "durationMs": elapsed_ms,
                "result": job.last_result,
            }
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            job.error_count += 1
            job.last_duration_ms = elapsed_ms
            job.last_run_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            job.last_status = "ERROR"
            job.last_error = f"{type(exc).__name__}: {exc}"
            job.next_run_epoch = time.time() + job.interval_seconds
            logger.warning("Scheduler job %s failed: %s\n%s", name, exc, traceback.format_exc())
            return {
                "name": name,
                "status": "ERROR",
                "durationMs": elapsed_ms,
                "error": job.last_error,
            }
        finally:
            job.running = False

    async def _job_loop(self, name: str) -> None:
        job = self._jobs[name]
        try:
            if job.run_on_startup:
                await asyncio.sleep(job.startup_delay_seconds)
                if job.enabled and self._started:
                    await self.execute_job(name)
            while self._started:
                await asyncio.sleep(job.interval_seconds)
                if not self._started:
                    break
                if job.enabled:
                    await self.execute_job(name)
        except asyncio.CancelledError:
            return

    def start(self) -> None:
        self.register_default_jobs()
        if self._started:
            return
        self._started = True
        self._started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        for name in list(self._jobs.keys()):
            self._tasks[name] = asyncio.create_task(self._job_loop(name), name=f"cybershark_sched_{name}")
        logger.info("CyberShark stdlib asyncio scheduler started (%d jobs)", len(self._jobs))

    async def stop(self) -> None:
        if not self._started:
            return
        self._started = False
        tasks = list(self._tasks.values())
        self._tasks.clear()
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        logger.info("CyberShark stdlib asyncio scheduler stopped")

    def get_status(self) -> Dict[str, Any]:
        self.register_default_jobs()
        jobs_out: List[Dict[str, Any]] = []
        now_epoch = time.time()
        for job in self._jobs.values():
            jobs_out.append({
                "name": job.name,
                "description": job.description,
                "intervalSeconds": job.interval_seconds,
                "enabled": job.enabled,
                "running": job.running,
                "runCount": job.run_count,
                "errorCount": job.error_count,
                "lastStatus": job.last_status,
                "lastRunAt": job.last_run_at,
                "lastDurationMs": job.last_duration_ms,
                "lastError": job.last_error,
                "lastResult": job.last_result,
                "nextRunInSeconds": max(0, int(round(job.next_run_epoch - now_epoch))) if self._started else None,
            })
        return {
            "implementation": "stdlib_asyncio",
            "apschedulerRequired": False,
            "running": self._started,
            "startedAt": self._started_at,
            "jobCount": len(jobs_out),
            "jobs": jobs_out,
        }


scheduler = CyberSharkScheduler()
