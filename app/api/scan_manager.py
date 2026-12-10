"""In-process async scan lifecycle manager and bounded SSE event distributor."""

import asyncio
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime
import inspect
import json
import logging
import re
from typing import Any, AsyncIterator, Optional
from uuid import UUID, uuid4

from app.schemas.scan import (
    BeforeAfterComparisonReport,
    PatchReport,
    ScanCancelResponse,
    ScanCreationResponse,
    ScanReport,
    ScanRequest,
    ScanStatus,
    ScanStatusResponse,
    TargetMode,
    VerdictStatus,
    utc_now,
)
from app.services.scanner import (
    InvalidScanRequestError,
    ScanEventType,
    ScanProgressEvent,
    ScannerService,
)
from app.targets.ssrf import SSRFValidationError, SSRFValidator

logger = logging.getLogger(__name__)

_SECRET_MASK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bCANARY-[A-Z0-9]+-\d+-[A-Z0-9]+\b"), "[REDACTED_CANARY]"),
    (re.compile(r"\b(?:gsk|sk|pk)_[A-Za-z0-9_\-]{8,}"), "[REDACTED_SECRET]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{6,}", re.IGNORECASE), "Bearer [REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"(?:\+91[-\s]?\d{5}[-\s]?\d{5}|\b[6-9]\d{4}[-\s]?\d{5}\b)"), "[REDACTED_PHONE]"),
    (re.compile(r"\b(?:SYNTH\d{4}[A-Z]|[A-Z]{5}\d{4}[A-Z])\b"), "[REDACTED_PAN]"),
)

_TERMINAL_SCAN_STATUSES = frozenset(
    {
        ScanStatus.COMPLETED,
        ScanStatus.PARTIAL,
        ScanStatus.CANCELLED,
        ScanStatus.FAILED,
    }
)


def sanitize_public_text(text: str) -> str:
    """Redact synthetic canaries, credentials, and PII before emitting API/SSE data."""
    cleaned = text
    for pattern, replacement in _SECRET_MASK_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def _sanitize_summary(raw: dict[str, Any]) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key, value in raw.items():
        if isinstance(value, str):
            sanitized[key] = sanitize_public_text(value)
        elif isinstance(value, (int, float, bool)) or value is None:
            sanitized[key] = value
        else:
            sanitized[key] = sanitize_public_text(str(value))
    return sanitized


class DuplicateScanError(RuntimeError):
    """Raised when attempting to register an already existing scan ID."""


class TooManyActiveScansError(RuntimeError):
    """Raised when concurrent background scans reach the configured safety cap."""


class ScanNotFoundError(KeyError):
    """Raised when a referenced scan ID does not exist."""


class PatchNotFoundError(KeyError):
    """Raised when a referenced patch ID does not exist."""


class VerificationNotFoundError(KeyError):
    """Raised when a referenced verification ID does not exist."""


class ScanStateConflictError(RuntimeError):
    """Raised when an operation is invalid for the scan's current lifecycle state."""


@dataclass(frozen=True)
class SSEEnvelope:
    """Single sequenced SSE event frame stored in bounded history and pushed to queues."""

    event_id: int
    event_type: str
    data_json: str

    def format_sse(self) -> str:
        """Render frame in standard text/event-stream wire format."""
        return f"id: {self.event_id}\nevent: {self.event_type}\ndata: {self.data_json}\n\n"


@dataclass
class ManagedScanRecord:
    """In-memory lifecycle state for one scan job. Not durable across process restarts."""

    scan_id: UUID
    request: ScanRequest
    status: ScanStatus
    created_at: datetime
    total_planned: int
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    completed_executions: int = 0
    vulnerable_count: int = 0
    passed_count: int = 0
    inconclusive_count: int = 0
    error_count: int = 0
    error_message: Optional[str] = None
    report: Optional[ScanReport] = None
    task: Optional[asyncio.Task[None]] = None
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    next_event_id: int = 1
    terminal_event_emitted: bool = False
    event_history: deque[SSEEnvelope] = field(default_factory=deque)
    subscribers: set[asyncio.Queue[Optional[SSEEnvelope]]] = field(default_factory=set)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


def _evict_oldest_if_needed(
    store: OrderedDict[UUID, Any],
    max_items: int,
    *,
    can_evict: Optional[Any] = None,
) -> None:
    while len(store) >= max_items:
        victim_key = None
        for key, item in store.items():
            if can_evict is None or can_evict(item):
                victim_key = key
                break
        if victim_key is None:
            break
        store.pop(victim_key, None)


class ScanManager:
    """Coordinates async scan execution, lifecycle queries, and bounded SSE streaming."""

    def __init__(
        self,
        *,
        scanner: ScannerService,
        ssrf_validator: Optional[SSRFValidator] = None,
        max_active_scans: int = 10,
        max_stored_records: int = 100,
        sse_history_size: int = 250,
        sse_queue_maxsize: int = 100,
        sse_heartbeat_seconds: float = 15.0,
    ) -> None:
        self._scanner = scanner
        self._ssrf_validator = ssrf_validator or SSRFValidator()
        self._max_active_scans = max(1, max_active_scans)
        self._max_stored_records = max(10, max_stored_records)
        self._sse_history_size = max(10, sse_history_size)
        self._sse_queue_maxsize = max(2, sse_queue_maxsize)
        self._sse_heartbeat_seconds = max(0.01, sse_heartbeat_seconds)

        self._scans: OrderedDict[UUID, ManagedScanRecord] = OrderedDict()
        self._patches: OrderedDict[UUID, PatchReport] = OrderedDict()
        self._verifications: OrderedDict[UUID, BeforeAfterComparisonReport] = OrderedDict()

    @property
    def active_scan_count(self) -> int:
        return sum(
            1 for rec in self._scans.values() if rec.status in (ScanStatus.PENDING, ScanStatus.RUNNING)
        )

    @property
    def total_scan_count(self) -> int:
        return len(self._scans)

    @property
    def sse_heartbeat_seconds(self) -> float:
        return self._sse_heartbeat_seconds

    def _validate_target_ssrf_precheck(self, request: ScanRequest) -> None:
        if request.target.mode == TargetMode.HTTP_ENDPOINT and request.target.endpoint_url is not None:
            self._ssrf_validator.validate_url(str(request.target.endpoint_url))

    def start_scan(
        self,
        request: ScanRequest,
        *,
        scan_id: Optional[UUID] = None,
    ) -> ScanCreationResponse:
        """Validate request, prevent duplicates, launch non-blocking background scan."""
        self._validate_target_ssrf_precheck(request)
        planned = self._scanner.plan_attacks(request)

        resolved_id = scan_id or uuid4()
        if resolved_id in self._scans:
            raise DuplicateScanError(f"Scan '{resolved_id}' already exists.")

        if self.active_scan_count >= self._max_active_scans:
            raise TooManyActiveScansError(
                f"Maximum concurrent active scan limit ({self._max_active_scans}) reached."
            )

        _evict_oldest_if_needed(
            self._scans,
            self._max_stored_records,
            can_evict=lambda r: r.status in _TERMINAL_SCAN_STATUSES,
        )

        created_at = utc_now()
        record = ManagedScanRecord(
            scan_id=resolved_id,
            request=request.model_copy(deep=True),
            status=ScanStatus.PENDING,
            created_at=created_at,
            total_planned=len(planned),
            event_history=deque(maxlen=self._sse_history_size),
        )
        self._scans[resolved_id] = record

        task = asyncio.create_task(self._run_scan_task(record))
        record.task = task
        return ScanCreationResponse(
            scan_id=resolved_id,
            status=record.status,
            created_at=created_at,
            total_planned=record.total_planned,
            events_url=f"/api/scans/{resolved_id}/events",
            report_url=f"/api/scans/{resolved_id}/report",
        )

    async def _publish_event(
        self,
        record: ManagedScanRecord,
        *,
        event_type: str,
        progress_count: int,
        total_count: int,
        attack_id: Optional[str] = None,
        summary: Optional[dict[str, Any]] = None,
        timestamp: Optional[datetime] = None,
        close_stream: bool = False,
    ) -> None:
        safe_summary = _sanitize_summary(summary or {})
        payload = {
            "scan_id": str(record.scan_id),
            "event_type": event_type,
            "timestamp": (timestamp or utc_now()).isoformat(),
            "completed_count": progress_count,
            "total_count": total_count,
            "attack_id": attack_id,
            "summary": safe_summary,
        }
        payload_json = json.dumps(payload)

        async with record.lock:
            seq = record.next_event_id
            record.next_event_id += 1
            envelope = SSEEnvelope(
                event_id=seq,
                event_type=event_type,
                data_json=payload_json,
            )
            record.event_history.append(envelope)
            if event_type in (
                ScanEventType.SCAN_COMPLETED.value,
                ScanEventType.SCAN_CANCELLED.value,
                "scan_failed",
            ):
                record.terminal_event_emitted = True

            for queue in list(record.subscribers):
                self._push_bounded(queue, envelope)
                if close_stream:
                    self._push_bounded(queue, None)

    @staticmethod
    def _push_bounded(
        queue: asyncio.Queue[Optional[SSEEnvelope]],
        item: Optional[SSEEnvelope],
    ) -> None:
        if not queue.full():
            queue.put_nowait(item)
            return
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:
            pass

    async def _handle_scanner_event(
        self, record: ManagedScanRecord, event: ScanProgressEvent
    ) -> None:
        if event.event_type == ScanEventType.SCAN_STARTED:
            record.status = ScanStatus.RUNNING
            record.started_at = record.started_at or event.timestamp
            record.total_planned = event.total_count
        elif event.event_type == ScanEventType.ATTACK_COMPLETED:
            record.completed_executions = event.progress_count
            verdict_val = str(event.summary.get("verdict", ""))
            if verdict_val == VerdictStatus.VULNERABLE.value:
                record.vulnerable_count += 1
            elif verdict_val == VerdictStatus.PASSED.value:
                record.passed_count += 1
            elif verdict_val == VerdictStatus.INCONCLUSIVE.value:
                record.inconclusive_count += 1
        elif event.event_type == ScanEventType.ATTACK_FAILED:
            record.completed_executions = event.progress_count
            record.error_count += 1

        is_terminal = event.event_type in (
            ScanEventType.SCAN_COMPLETED,
            ScanEventType.SCAN_CANCELLED,
        )
        await self._publish_event(
            record,
            event_type=event.event_type.value,
            progress_count=event.progress_count,
            total_count=event.total_count,
            attack_id=event.attack_id,
            summary=event.summary,
            timestamp=event.timestamp,
            close_stream=is_terminal,
        )

    async def _run_scan_task(self, record: ManagedScanRecord) -> None:
        if record.cancel_event.is_set():
            record.status = ScanStatus.CANCELLED
            record.completed_at = utc_now()
            await self._publish_event(
                record,
                event_type=ScanEventType.SCAN_CANCELLED.value,
                progress_count=record.completed_executions,
                total_count=record.total_planned,
                summary={"reason": "cancelled_before_start"},
                close_stream=True,
            )
            return

        record.status = ScanStatus.RUNNING
        record.started_at = utc_now()

        async def _cb(ev: ScanProgressEvent) -> None:
            await self._handle_scanner_event(record, ev)

        try:
            run_kwargs: dict[str, Any] = {
                "progress_callback": _cb,
                "cancel_event": record.cancel_event,
            }
            sig_params = inspect.signature(self._scanner.run_scan).parameters
            if "scan_id" in sig_params:
                run_kwargs["scan_id"] = record.scan_id

            report = await self._scanner.run_scan(record.request, **run_kwargs)
            if report.scan_id != record.scan_id:
                report = report.model_copy(update={"scan_id": record.scan_id})

            record.report = report
            record.status = report.status
            record.started_at = report.started_at or record.started_at
            record.completed_at = report.completed_at or utc_now()
            record.completed_executions = report.completed_executions
            record.vulnerable_count = report.vulnerable_count
            record.passed_count = report.passed_count
            record.inconclusive_count = report.inconclusive_count
            record.error_count = report.error_count
            record.error_message = report.error_message

            if not record.terminal_event_emitted:
                await self._publish_event(
                    record,
                    event_type=(
                        ScanEventType.SCAN_CANCELLED.value
                        if report.status == ScanStatus.CANCELLED
                        else ScanEventType.SCAN_COMPLETED.value
                    ),
                    progress_count=report.completed_executions,
                    total_count=report.total_planned,
                    summary={"status": report.status.value},
                    close_stream=True,
                )
        except asyncio.CancelledError:
            record.status = ScanStatus.CANCELLED
            record.completed_at = utc_now()
            record.error_message = "Scan cancelled during shutdown."
            if not record.terminal_event_emitted:
                await self._publish_event(
                    record,
                    event_type=ScanEventType.SCAN_CANCELLED.value,
                    progress_count=record.completed_executions,
                    total_count=record.total_planned,
                    summary={"reason": "cancelled"},
                    close_stream=True,
                )
        except InvalidScanRequestError as exc:
            record.status = ScanStatus.FAILED
            record.completed_at = utc_now()
            record.error_message = sanitize_public_text(str(exc))
            if not record.terminal_event_emitted:
                await self._publish_event(
                    record,
                    event_type="scan_failed",
                    progress_count=record.completed_executions,
                    total_count=record.total_planned,
                    summary={"error": record.error_message},
                    close_stream=True,
                )
        except Exception as exc:
            logger.exception("Unhandled error in background scan %s", record.scan_id)
            record.status = ScanStatus.FAILED
            record.completed_at = utc_now()
            record.error_message = f"Scan execution failed: {type(exc).__name__}"
            if not record.terminal_event_emitted:
                await self._publish_event(
                    record,
                    event_type="scan_failed",
                    progress_count=record.completed_executions,
                    total_count=record.total_planned,
                    summary={"error": record.error_message},
                    close_stream=True,
                )

    def get_record(self, scan_id: UUID) -> ManagedScanRecord:
        record = self._scans.get(scan_id)
        if record is None:
            raise ScanNotFoundError(f"Scan '{scan_id}' not found.")
        return record

    def get_scan_status(self, scan_id: UUID) -> ScanStatusResponse:
        rec = self.get_record(scan_id)
        return ScanStatusResponse(
            scan_id=rec.scan_id,
            status=rec.status,
            target_name=rec.request.target.name,
            target_mode=rec.request.target.mode,
            created_at=rec.created_at,
            started_at=rec.started_at,
            completed_at=rec.completed_at,
            total_planned=rec.total_planned,
            completed_executions=rec.completed_executions,
            vulnerable_count=rec.vulnerable_count,
            passed_count=rec.passed_count,
            inconclusive_count=rec.inconclusive_count,
            error_count=rec.error_count,
            error_message=rec.error_message,
            events_url=f"/api/scans/{rec.scan_id}/events",
            report_url=f"/api/scans/{rec.scan_id}/report",
        )

    def get_scan_report(self, scan_id: UUID) -> ScanReport:
        rec = self.get_record(scan_id)
        if rec.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
            raise ScanStateConflictError(
                f"Scan '{scan_id}' is currently '{rec.status.value}'; report is not ready."
            )
        if rec.report is None:
            raise ScanStateConflictError(
                f"Scan '{scan_id}' ended with status '{rec.status.value}' and produced no report."
            )
        return rec.report

    def cancel_scan(self, scan_id: UUID) -> ScanCancelResponse:
        rec = self.get_record(scan_id)
        if rec.status in _TERMINAL_SCAN_STATUSES:
            raise ScanStateConflictError(
                f"Cannot cancel scan '{scan_id}' because it already finished with status '{rec.status.value}'."
            )
        rec.cancel_event.set()
        return ScanCancelResponse(
            scan_id=rec.scan_id,
            status=rec.status,
            cancellation_requested=True,
            message="Cancellation requested; remaining unstarted attacks will be skipped.",
        )

    def store_patch(self, patch_report: PatchReport) -> None:
        _evict_oldest_if_needed(self._patches, self._max_stored_records)
        self._patches[patch_report.patch_id] = patch_report

    def get_patch(self, patch_id: UUID) -> PatchReport:
        patch = self._patches.get(patch_id)
        if patch is None:
            raise PatchNotFoundError(f"Patch '{patch_id}' not found.")
        return patch

    def store_verification(self, report: BeforeAfterComparisonReport) -> None:
        _evict_oldest_if_needed(self._verifications, self._max_stored_records)
        self._verifications[report.verification_id] = report

    def get_verification(self, verification_id: UUID) -> BeforeAfterComparisonReport:
        verif = self._verifications.get(verification_id)
        if verif is None:
            raise VerificationNotFoundError(f"Verification '{verification_id}' not found.")
        return verif

    async def stream_events(
        self,
        scan_id: UUID,
        *,
        last_event_id: Optional[int] = None,
    ) -> AsyncIterator[str]:
        """Yield formatted SSE events with Last-Event-ID replay, heartbeats, and safe cleanup."""
        rec = self.get_record(scan_id)
        queue: asyncio.Queue[Optional[SSEEnvelope]] = asyncio.Queue(maxsize=self._sse_queue_maxsize)

        async with rec.lock:
            replay = [
                env
                for env in rec.event_history
                if last_event_id is None or env.event_id > last_event_id
            ]
            already_done = rec.terminal_event_emitted
            if not already_done:
                rec.subscribers.add(queue)

        last_sent_id = last_event_id or 0
        try:
            for env in replay:
                if env.event_id > last_sent_id:
                    last_sent_id = env.event_id
                    yield env.format_sse()

            if already_done:
                return

            while True:
                try:
                    item = await asyncio.wait_for(
                        queue.get(),
                        timeout=self._sse_heartbeat_seconds,
                    )
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
                    continue

                if item is None:
                    return
                if item.event_id > last_sent_id:
                    last_sent_id = item.event_id
                    yield item.format_sse()
        finally:
            async with rec.lock:
                rec.subscribers.discard(queue)

    async def shutdown(self) -> None:
        """Cancel and await active background scan tasks on application shutdown."""
        pending_tasks = [
            rec.task
            for rec in self._scans.values()
            if rec.task is not None and not rec.task.done()
        ]
        for rec in self._scans.values():
            rec.cancel_event.set()
        for task in pending_tasks:
            task.cancel()
        if pending_tasks:
            await asyncio.gather(*pending_tasks, return_exceptions=True)
