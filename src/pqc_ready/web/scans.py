"""The web app's scan queue: bounded, in order, and never inside a request.

A TLS scan is several real handshakes and can take up to the probe timeout,
so a request only enqueues a job and redirects. At most ``max_running``
scans run at once, each in a worker thread; up to ``max_waiting`` more
wait in submission order, and beyond that the app answers "busy". Finished
jobs are kept up to ``max_kept``, oldest dropped first, so memory stays
bounded.

Every scan first resolves the name once and refuses non-public addresses
(METHODOLOGY.md §5, ``pqc_ready.address``), then connects to the address it
checked, with SNI set to the name. A lookup that outlives its time limit
still holds its scan slot until it returns, so at most ``max_running``
lookup or probe threads exist at any time.
"""

import asyncio
import logging
import secrets
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from pqc_ready.address import NotPublicError, resolve_public
from pqc_ready.cli import Target

log = logging.getLogger(__name__)

type Resolve = Callable[[str], Sequence[str]]
type Scan = Callable[[Target, str], dict[str, Any]]
"""Probe and grade a target, connecting to the given address.

It returns the scan as ``pqc_ready.cli.to_json`` builds it, the same data the
CLI's ``--json`` prints, so the page and the downloads come from one source.
"""


class Status(StrEnum):
    WAITING = "waiting"
    RUNNING = "running"
    DONE = "done"
    REFUSED = "refused"
    FAILED = "failed"


@dataclass(slots=True, kw_only=True)
class Job:
    id: str
    target: Target
    status: Status = Status.WAITING
    submitted: float = field(default_factory=time.time)
    address: str | None = None
    result: dict[str, Any] | None = None
    reason: str | None = None
    """Why the scan was refused or failed, for the visitor."""

    @property
    def finished(self) -> bool:
        return self.status in (Status.DONE, Status.REFUSED, Status.FAILED)


class Busy(Exception):
    """The queue is full; the visitor should retry later."""


class Scanner:
    def __init__(
        self,
        scan: Scan,
        *,
        resolve: Resolve = resolve_public,
        max_running: int = 4,
        max_waiting: int = 100,
        max_kept: int = 1000,
        resolve_timeout: float = 5.0,
    ) -> None:
        self._scan = scan
        self._resolve = resolve
        self._slots = asyncio.Semaphore(max_running)
        self._max_waiting = max_waiting
        self._max_kept = max_kept
        self._resolve_timeout = resolve_timeout
        self._jobs: OrderedDict[str, Job] = OrderedDict()
        self._waiting: list[str] = []
        self._tasks: set[asyncio.Task[None]] = set()

    def submit(self, target: Target) -> Job:
        """Queue a scan of ``target`` and return at once; raise Busy if full."""
        if len(self._waiting) >= self._max_waiting:
            raise Busy
        job = Job(id=secrets.token_urlsafe(16), target=target)
        self._jobs[job.id] = job
        self._waiting.append(job.id)
        self._forget_old()
        task = asyncio.get_running_loop().create_task(self._run(job))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return job

    def get(self, job_id: str) -> Job | None:
        return self._jobs.get(job_id)

    def place(self, job: Job) -> int | None:
        """1 for the next job to start, and so on; None once it has started."""
        try:
            return self._waiting.index(job.id) + 1
        except ValueError:
            return None

    async def _run(self, job: Job) -> None:
        # asyncio.Semaphore wakes waiters in FIFO order, so jobs start in
        # the order they were submitted.
        async with self._slots:
            self._waiting.remove(job.id)
            job.status = Status.RUNNING
            lookup = asyncio.ensure_future(
                asyncio.to_thread(self._resolve, job.target.host)
            )
            done, _ = await asyncio.wait({lookup}, timeout=self._resolve_timeout)
            if not done:
                # Tell the visitor now, but keep this slot until the lookup
                # thread returns (a thread can't be cancelled). Releasing it
                # early would let slow names pile up threads without bound
                # and starve every other scan.
                job.status = Status.REFUSED
                job.reason = f"{job.target.host} did not resolve in time"
                await asyncio.wait({lookup})
                lookup.exception()  # retrieved, so asyncio doesn't log it
                return
            try:
                addresses = lookup.result()
            except NotPublicError as e:
                job.status, job.reason = Status.REFUSED, str(e)
                return
            except Exception:
                log.exception("lookup of %s failed", job.target.host)
                job.status = Status.FAILED
                job.reason = "the scan could not finish; please try again"
                return
            job.address = addresses[0]
            try:
                job.result = await asyncio.to_thread(
                    self._scan, job.target, job.address
                )
            except Exception:
                # Any probe error ends this job, not the app. The visitor gets
                # a plain sentence; the details go to the server log.
                log.exception("scan of %s via %s failed", job.target, job.address)
                job.status = Status.FAILED
                job.reason = "the scan could not finish; please try again"
            else:
                job.status = Status.DONE

    def _forget_old(self) -> None:
        """Drop the oldest finished jobs beyond ``max_kept``."""
        excess = len(self._jobs) - self._max_kept
        for job_id in [j.id for j in self._jobs.values() if j.finished][:excess]:
            del self._jobs[job_id]
