"""The web app's scan queue: bounded, in order, and never inside a request.

A TLS scan is several real handshakes and can take up to the probe timeout,
so a request only enqueues a job and redirects. At most ``max_running``
scans run at once, each in a worker thread; up to ``max_waiting`` more
wait in submission order, and beyond that the app answers "busy". Finished
jobs are kept up to ``max_kept``, oldest dropped first, so memory stays
bounded.

Every scan first resolves the name once and refuses non-public addresses
(METHODOLOGY.md §5, ``pqc_ready.address``), then picks the first checked
address that accepts TCP and sends every probe there, with SNI set to the
name. A lookup that outlives its time limit
still holds its scan slot until it returns, so at most ``max_running``
lookup or probe threads exist at any time.

Two limits protect the sites we scan and the service itself (#100). A
target that is waiting, running, or was scanned with a result less than
``reuse_seconds`` ago is not scanned again: the visitor gets that scan.
And each client gets at most ``per_client`` new scans per rolling
``window`` seconds. The client is the address the ASGI server reports,
grouped by /64 for IPv6, where one host usually holds a whole /64.
"""

import asyncio
import ipaddress
import logging
import secrets
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from pqc_ready.address import NotPublicError, resolve_public
from pqc_ready.cli import Target, first_reachable

log = logging.getLogger(__name__)

type Resolve = Callable[[str], Sequence[str]]
type Pick = Callable[[Sequence[str], int, float], str]
"""Choose the address to scan from the checked ones (``first_reachable``)."""
type Step = Callable[[str], None]
#: Scans ``target`` at ``address``, calling ``step`` with each name in
#: ``cli.TLS_STEPS`` as that step starts.
type Scan = Callable[[Target, str, Step], dict[str, Any]]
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
    finished_at: float | None = None
    """When the job finished, on the scanner's clock."""
    began_at: float | None = None
    """When the job left the queue and started, on the scanner's clock."""
    step: str | None = None
    """The scan step running now (a name in ``cli.TLS_STEPS``), once the
    address is picked. Set from the scan's thread."""

    def set_step(self, name: str) -> None:
        self.step = name

    @property
    def finished(self) -> bool:
        return self.status in (Status.DONE, Status.REFUSED, Status.FAILED)


class Busy(Exception):
    """The queue is full; the visitor should retry later."""


class TooMany(Exception):
    """This client has started its share of scans; retry after ``retry_after``."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(retry_after)
        self.retry_after = retry_after


def client_key(address: str) -> str:
    """The unit a rate limit counts: an IPv4 address, or an IPv6 /64."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.IPv6Network((ip, 64), strict=False))
    return str(ip)


class Scanner:
    def __init__(
        self,
        scan: Scan,
        *,
        resolve: Resolve = resolve_public,
        pick: Pick = first_reachable,
        connect_timeout: float = 10.0,
        max_running: int = 4,
        max_waiting: int = 100,
        max_kept: int = 1000,
        resolve_timeout: float = 5.0,
        reuse_seconds: float = 120.0,
        per_client: int = 10,
        window: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
        on_finish: Callable[[Job], None] | None = None,
    ) -> None:
        self._scan = scan
        self._resolve = resolve
        self._pick = pick
        self._connect_timeout = connect_timeout
        self._slots = asyncio.Semaphore(max_running)
        self._max_waiting = max_waiting
        self._max_kept = max_kept
        self._resolve_timeout = resolve_timeout
        self._jobs: OrderedDict[str, Job] = OrderedDict()
        self._waiting: list[str] = []
        self._tasks: set[asyncio.Task[None]] = set()
        self.reuse_seconds = reuse_seconds
        self._per_client = per_client
        self._window = window
        self._clock = clock
        self.on_finish = on_finish
        self._latest: dict[Target, str] = {}
        self._started: dict[str, deque[float]] = {}

    def recent(self, target: Target) -> Job | None:
        """The scan of ``target`` a new request should get instead, if any.

        One that is waiting or running, or that finished with a result less
        than ``reuse_seconds`` ago. A refused or failed scan is not reused.
        """
        job = self._jobs.get(self._latest.get(target, ""))
        if job is None or not job.finished:
            return job
        if job.status == Status.DONE and self.again_in(job) > 0:
            return job
        return None

    def again_in(self, job: Job) -> int:
        """Whole seconds until ``job``'s target can be scanned again; 0 if now."""
        if job.status != Status.DONE or job.finished_at is None:
            return 0
        left = job.finished_at + self.reuse_seconds - self._clock()
        return max(0, int(left + 0.999))

    def submit(self, target: Target, client: str | None = None) -> Job:
        """Queue a scan of ``target`` and return at once.

        Raises TooMany if ``client`` has started its share of scans in the
        window, and Busy if the queue is full. Neither counts as a scan.
        """
        now = self._clock()
        key = client_key(client) if client is not None else None
        self._expire(now)
        if key is not None:
            started = self._started.get(key)
            if started is not None and len(started) >= self._per_client:
                raise TooMany(max(1, int(started[0] + self._window - now + 0.999)))
        if len(self._waiting) >= self._max_waiting:
            raise Busy
        if key is not None:
            self._started.setdefault(key, deque()).append(now)
        job = Job(id=secrets.token_urlsafe(16), target=target)
        self._jobs[job.id] = job
        self._latest[target] = job.id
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
        try:
            await self._probe(job)
        finally:
            job.finished_at = self._clock()
            if self.on_finish is not None:
                try:
                    self.on_finish(job)
                except Exception:
                    log.exception("on_finish failed for %s", job.target)

    def ran_for(self, job: Job) -> float | None:
        """Seconds from the job's start to its end, once it has finished."""
        if job.began_at is None or job.finished_at is None:
            return None
        return job.finished_at - job.began_at

    async def _probe(self, job: Job) -> None:
        # asyncio.Semaphore wakes waiters in FIFO order, so jobs start in
        # the order they were submitted.
        async with self._slots:
            self._waiting.remove(job.id)
            job.status = Status.RUNNING
            job.began_at = self._clock()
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
            try:
                # The first checked address that accepts TCP, as a client
                # falls back; every probe then goes to that one (#11).
                job.address = await asyncio.to_thread(
                    self._pick, addresses, job.target.port, self._connect_timeout
                )
                job.result = await asyncio.to_thread(
                    self._scan, job.target, job.address, job.set_step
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
        if excess <= 0:
            # A negative slice would count from the end and drop reports
            # while the store is still under its limit (#112).
            return
        for job_id in [j.id for j in self._jobs.values() if j.finished][:excess]:
            job = self._jobs.pop(job_id)
            if self._latest.get(job.target) == job_id:
                del self._latest[job.target]

    def _expire(self, now: float) -> None:
        """Forget scan starts older than the window, and clients with none."""
        for key in list(self._started):
            started = self._started[key]
            while started and started[0] <= now - self._window:
                started.popleft()
            if not started:
                del self._started[key]
