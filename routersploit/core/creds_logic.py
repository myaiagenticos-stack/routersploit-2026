"""Lockout-aware credential-attempt logic (2026).

Pure, network-free building blocks for creds modules. Nothing in this
module opens a socket, sleeps, or logs a credential: it only decides
*whether* another attempt should be made and *how long* the caller
should wait before making it. That makes every rule unit-testable and
keeps the actual protocol work in the creds modules themselves.

Why this exists
---------------
Legacy creds modules keep trying passwords after the target has started
rate-limiting, locking the account, or serving a captcha. That wastes
attempts, can lock a legitimate admin out of their own device, and
turns a controlled authorized-lab audit into noise. Creds modules
should adopt the three pieces below instead of open-coding loops:

1. :class:`LockoutDetector` -- feed it every response (status, headers,
   body snippet, success flag). It classifies the response and latches
   ``should_stop`` on lockout / rate-limit / captcha signals.
2. :func:`jitter_delay` / :func:`schedule_delays` / :class:`RateLimiter`
   -- deterministic, seedable pacing so attempts are spread out instead
   of fired in a burst.
3. :class:`AttemptPlanner` -- iterates credentials, attaches a
   ``delay_before`` to each attempt, and stops yielding as soon as the
   detector (or a success, when ``stop_on_success``) says stop.

Adoption sketch for a creds module (not wired in automatically)::

    from routersploit.core.creds_logic import AttemptPlanner, LockoutDetector

    detector = LockoutDetector(max_consecutive_failures=10)
    planner = AttemptPlanner(credentials, detector=detector,
                             base_delay=1.0, jitter_fraction=0.25, seed=42)
    for attempt in planner:
        time.sleep(attempt.delay_before)          # caller owns sleeping
        response = try_login(attempt.username, attempt.password)
        signal = planner.record(
            status=response.status_code,
            headers=response.headers,
            body=response.text[:4096],
            success=response.status_code == 200,
        )
        if signal.should_stop:
            print_error("Stopping: {}".format(signal.reason))
            break

Authorized use only: run credential checks solely against devices you
own or are explicitly authorized to audit.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from enum import Enum
from typing import Iterable, Iterator, Mapping, Optional, Sequence, Tuple, Union

__all__ = [
    "SignalKind",
    "ResponseSignal",
    "LockoutDetector",
    "parse_retry_after",
    "jitter_delay",
    "schedule_delays",
    "RateLimiter",
    "PlannedAttempt",
    "AttemptPlanner",
    "plan_attempts",
]

# Body substrings (lower-case) that strongly suggest the account is
# locked or the target is throttling authentication attempts.
DEFAULT_LOCKOUT_MARKERS = (
    "account locked",
    "account is locked",
    "account has been locked",
    "locked out",
    "too many attempts",
    "too many login attempts",
    "too many failed",
    "temporarily locked",
    "temporarily blocked",
    "try again later",
    "please wait before",
    "rate limit",
    "rate-limit",
    "slow down",
)

# Body substrings suggesting a human-verification challenge. These are
# heuristics: a normal login page may embed a captcha widget from the
# start, so callers that know their target can pass
# ``stop_on_captcha=False`` or custom markers.
DEFAULT_CAPTCHA_MARKERS = (
    "captcha",
    "recaptcha",
    "hcaptcha",
    "verify you are human",
    "are you a robot",
    "complete the challenge",
    "unusual traffic",
)


class SignalKind(str, Enum):
    """Classification of one credential-attempt response."""

    OK = "ok"                      # caller reported success
    FAILURE = "failure"            # attempt rejected, safe to continue
    LOCKOUT = "lockout"            # account locked / failure budget spent
    RATE_LIMITED = "rate_limited"  # 429 / Retry-After throttling
    CAPTCHA = "captcha"            # human-verification challenge served
    ERROR = "error"                # no usable response (network error...)


@dataclass(frozen=True)
class ResponseSignal:
    """Result of feeding one response to :class:`LockoutDetector`."""

    kind: SignalKind
    should_stop: bool
    reason: str
    status: Optional[int] = None
    retry_after: Optional[float] = None  # seconds, when the target said so
    consecutive_failures: int = 0


def parse_retry_after(value: Optional[Union[str, int, float]],
                      now: Optional[datetime] = None) -> Optional[float]:
    """Parse an HTTP ``Retry-After`` value into seconds (pure function).

    Accepts delta-seconds (``"120"``) or an HTTP-date. Returns ``None``
    for missing/unparseable values and never returns a negative number.
    ``now`` is injectable for deterministic tests.
    """
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return max(0.0, float(value))
    text = str(value).strip()
    if not text:
        return None
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return max(0.0, (when - current).total_seconds())


def _header(headers: Optional[Mapping[str, str]], name: str) -> Optional[str]:
    if not headers:
        return None
    lowered = name.lower()
    for key, val in headers.items():
        if str(key).lower() == lowered:
            return val
    return None


class LockoutDetector:
    """Stateful classifier that latches a stop decision on lockout.

    Feed every attempt response to :meth:`observe`. Once a stop signal
    fires it stays latched (further observations return the same stop
    signal) until :meth:`reset` is called, so a racing worker thread
    cannot talk the planner into one more attempt.
    """

    def __init__(self,
                 stop_on_lockout: bool = True,
                 stop_on_captcha: bool = True,
                 max_consecutive_failures: Optional[int] = None,
                 lockout_statuses: Sequence[int] = (423,),
                 rate_limit_statuses: Sequence[int] = (429,),
                 lockout_markers: Sequence[str] = DEFAULT_LOCKOUT_MARKERS,
                 captcha_markers: Sequence[str] = DEFAULT_CAPTCHA_MARKERS):
        if max_consecutive_failures is not None and max_consecutive_failures < 1:
            raise ValueError("max_consecutive_failures must be >= 1 or None")
        self.stop_on_lockout = bool(stop_on_lockout)
        self.stop_on_captcha = bool(stop_on_captcha)
        self.max_consecutive_failures = max_consecutive_failures
        self.lockout_statuses = tuple(lockout_statuses)
        self.rate_limit_statuses = tuple(rate_limit_statuses)
        self.lockout_markers = tuple(m.lower() for m in lockout_markers)
        self.captcha_markers = tuple(m.lower() for m in captcha_markers)
        self._failures = 0
        self._observed = 0
        self._latched: Optional[ResponseSignal] = None

    @property
    def stopped(self) -> bool:
        return self._latched is not None

    @property
    def consecutive_failures(self) -> int:
        return self._failures

    @property
    def total_observed(self) -> int:
        return self._observed

    def reset(self) -> None:
        self._failures = 0
        self._observed = 0
        self._latched = None

    def _latch(self, signal: ResponseSignal) -> ResponseSignal:
        if signal.should_stop:
            self._latched = signal
        return signal

    def observe(self,
                status: Optional[int] = None,
                headers: Optional[Mapping[str, str]] = None,
                body: Optional[Union[str, bytes]] = None,
                success: bool = False) -> ResponseSignal:
        """Classify one response.

        ``success`` is the caller's protocol-specific verdict (only the
        module knows what a valid login looks like); a 200 that simply
        re-renders the login form must be passed as ``success=False``
        and counts as a failure. ``status=None`` means no response was
        received (timeout/reset) and is an ERROR, not a failure, so a
        flaky network does not burn the failure budget.
        """
        if self._latched is not None:
            return self._latched
        self._observed += 1

        if success:
            self._failures = 0
            return ResponseSignal(SignalKind.OK, False, "authentication succeeded",
                                  status=status, consecutive_failures=0)

        if status is None:
            return ResponseSignal(SignalKind.ERROR, False,
                                  "no response received",
                                  consecutive_failures=self._failures)

        retry_after = parse_retry_after(_header(headers, "Retry-After"))
        text = ""
        if body:
            text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
            text = text[:16384].lower()  # cap: markers live near the top

        if status in self.rate_limit_statuses or (
                retry_after is not None and status in (429, 503)):
            return self._latch(ResponseSignal(
                SignalKind.RATE_LIMITED, self.stop_on_lockout,
                "target is rate-limiting authentication (HTTP {})".format(status),
                status=status, retry_after=retry_after,
                consecutive_failures=self._failures))

        if status in self.lockout_statuses:
            return self._latch(ResponseSignal(
                SignalKind.LOCKOUT, self.stop_on_lockout,
                "account locked (HTTP {})".format(status),
                status=status, retry_after=retry_after,
                consecutive_failures=self._failures))

        if text and any(marker in text for marker in self.captcha_markers):
            return self._latch(ResponseSignal(
                SignalKind.CAPTCHA, self.stop_on_captcha,
                "target served a captcha / human-verification challenge",
                status=status, retry_after=retry_after,
                consecutive_failures=self._failures))

        if text and any(marker in text for marker in self.lockout_markers):
            return self._latch(ResponseSignal(
                SignalKind.LOCKOUT, self.stop_on_lockout,
                "lockout / throttling message in response body",
                status=status, retry_after=retry_after,
                consecutive_failures=self._failures))

        # Anything else that was not a success is a failed attempt.
        self._failures += 1
        if (self.max_consecutive_failures is not None
                and self._failures >= self.max_consecutive_failures):
            return self._latch(ResponseSignal(
                SignalKind.LOCKOUT, True,
                "failure budget spent ({} consecutive failures)".format(self._failures),
                status=status, retry_after=retry_after,
                consecutive_failures=self._failures))

        return ResponseSignal(SignalKind.FAILURE, False,
                              "authentication failed (HTTP {})".format(status),
                              status=status, retry_after=retry_after,
                              consecutive_failures=self._failures)


def jitter_delay(base_delay: float,
                 attempt: int = 0,
                 *,
                 factor: float = 1.0,
                 max_delay: Optional[float] = None,
                 jitter_fraction: float = 0.25,
                 rng: Optional[random.Random] = None) -> float:
    """Delay before attempt ``attempt`` (0-based), with symmetric jitter.

    ``delay = min(max_delay, base_delay * factor**attempt)`` then a
    uniform jitter of +/- ``jitter_fraction`` is applied and the result
    is clamped to ``>= 0``. Pass a seeded ``random.Random`` for
    deterministic schedules in tests.
    """
    if base_delay < 0:
        raise ValueError("base_delay must be >= 0")
    if attempt < 0:
        raise ValueError("attempt must be >= 0")
    if factor <= 0:
        raise ValueError("factor must be > 0")
    if not 0.0 <= jitter_fraction <= 1.0:
        raise ValueError("jitter_fraction must be between 0 and 1")
    delay = base_delay * (factor ** attempt)
    if max_delay is not None:
        if max_delay < 0:
            raise ValueError("max_delay must be >= 0")
        delay = min(delay, max_delay)
    if jitter_fraction and delay:
        source = rng if rng is not None else random
        delay += source.uniform(-jitter_fraction, jitter_fraction) * delay
    return max(0.0, delay)


def schedule_delays(count: int,
                    base_delay: float,
                    *,
                    factor: float = 1.0,
                    max_delay: Optional[float] = None,
                    jitter_fraction: float = 0.25,
                    rng: Optional[random.Random] = None,
                    seed: Optional[int] = None) -> list:
    """``count`` delays, one per attempt; the first attempt waits 0.

    Deterministic when ``seed`` (or a seeded ``rng``) is supplied.
    """
    if count < 0:
        raise ValueError("count must be >= 0")
    source = rng if rng is not None else (
        random.Random(seed) if seed is not None else None)
    delays = []
    for index in range(count):
        if index == 0:
            delays.append(0.0)
        else:
            delays.append(jitter_delay(base_delay, index - 1, factor=factor,
                                       max_delay=max_delay,
                                       jitter_fraction=jitter_fraction,
                                       rng=source))
    return delays


class RateLimiter:
    """Token-bucket rate limiter that computes waits, never sleeps.

    ``acquire()`` reserves a token and returns how many seconds the
    caller should wait before firing; reservations made back-to-back
    return increasing waits, so a planner can price a whole burst up
    front. The clock is injectable (``now=`` per call, or ``clock=``)
    for deterministic tests.
    """

    def __init__(self, rate_per_second: float, burst: int = 1, clock=time.monotonic):
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be > 0")
        if burst < 1:
            raise ValueError("burst must be >= 1")
        self.rate = float(rate_per_second)
        self.burst = int(burst)
        self._clock = clock
        self._tokens = float(burst)
        self._updated: Optional[float] = None

    def _refill(self, now: float) -> None:
        if self._updated is None:
            self._updated = now
            return
        elapsed = max(0.0, now - self._updated)
        self._tokens = min(float(self.burst), self._tokens + elapsed * self.rate)
        self._updated = now

    def wait_time(self, now: Optional[float] = None) -> float:
        """Seconds until a token is available, without consuming one."""
        moment = self._clock() if now is None else now
        self._refill(moment)
        if self._tokens >= 1.0:
            return 0.0
        return (1.0 - self._tokens) / self.rate

    def allow(self, now: Optional[float] = None) -> bool:
        return self.wait_time(now) == 0.0

    def acquire(self, now: Optional[float] = None) -> float:
        """Reserve one attempt slot; returns the wait before using it."""
        moment = self._clock() if now is None else now
        self._refill(moment)
        self._tokens -= 1.0
        if self._tokens >= 0.0:
            return 0.0
        return -self._tokens / self.rate


@dataclass(frozen=True)
class PlannedAttempt:
    """One credential attempt the planner has authorized.

    The password is excluded from ``repr`` so planned attempts can be
    logged/inspected without leaking credentials.
    """

    index: int
    username: str
    password: str = field(repr=False)
    delay_before: float = 0.0


Credential = Union[Tuple[str, str], Sequence[str], str]


def _split_credential(item: Credential) -> Tuple[str, str]:
    if isinstance(item, str):
        username, sep, password = item.partition(":")
        if not sep:
            raise ValueError("credential string must be 'username:password'")
        return username, password
    username, password = item  # raises ValueError if not a pair
    return str(username), str(password)


class AttemptPlanner:
    """Iterate credentials with pacing, stopping on lockout/success.

    The consumer must call :meth:`record` with each attempt's outcome
    before pulling the next attempt; the planner checks the detector
    before yielding, so no attempt is ever issued after a stop signal.
    ``delay_before`` is advice for the caller to sleep -- the planner
    itself never sleeps, which keeps it pure and testable.
    """

    def __init__(self,
                 credentials: Iterable[Credential],
                 detector: Optional[LockoutDetector] = None,
                 *,
                 base_delay: float = 1.0,
                 factor: float = 1.0,
                 max_delay: Optional[float] = 60.0,
                 jitter_fraction: float = 0.25,
                 rng: Optional[random.Random] = None,
                 seed: Optional[int] = None,
                 max_attempts: Optional[int] = None,
                 stop_on_success: bool = True,
                 rate_limiter: Optional[RateLimiter] = None):
        if max_attempts is not None and max_attempts < 1:
            raise ValueError("max_attempts must be >= 1 or None")
        # Validate pacing arguments eagerly, not mid-iteration.
        jitter_delay(base_delay, 0, factor=factor, max_delay=max_delay,
                     jitter_fraction=jitter_fraction, rng=random.Random(0))
        self._credentials = credentials
        self.detector = detector if detector is not None else LockoutDetector()
        self.base_delay = base_delay
        self.factor = factor
        self.max_delay = max_delay
        self.jitter_fraction = jitter_fraction
        self._rng = rng if rng is not None else (
            random.Random(seed) if seed is not None else None)
        self.max_attempts = max_attempts
        self.stop_on_success = bool(stop_on_success)
        self.rate_limiter = rate_limiter
        self._finished_reason: Optional[str] = None
        self.attempts_issued = 0

    @property
    def stopped_reason(self) -> Optional[str]:
        """Why iteration ended early, or ``None`` if it ran to completion."""
        return self._finished_reason

    def record(self, signal: Optional[ResponseSignal] = None, **outcome) -> ResponseSignal:
        """Record one attempt's outcome and return its signal.

        Accepts either a ready :class:`ResponseSignal` or the keyword
        arguments of :meth:`LockoutDetector.observe`
        (``status=``, ``headers=``, ``body=``, ``success=``).
        """
        if signal is None:
            signal = self.detector.observe(**outcome)
        elif outcome:
            raise ValueError("pass either a signal or outcome keywords, not both")
        if signal.should_stop:
            self._finished_reason = signal.reason
        elif signal.kind is SignalKind.OK and self.stop_on_success:
            self._finished_reason = "valid credentials found"
        return signal

    def __iter__(self) -> Iterator[PlannedAttempt]:
        index = 0
        for item in self._credentials:
            if self._finished_reason is not None:
                return
            if self.detector.stopped:
                self._finished_reason = "lockout detector stopped attempts"
                return
            if self.max_attempts is not None and index >= self.max_attempts:
                self._finished_reason = "max_attempts reached"
                return
            username, password = _split_credential(item)
            if index == 0:
                delay = 0.0
            else:
                delay = jitter_delay(self.base_delay, index - 1,
                                     factor=self.factor,
                                     max_delay=self.max_delay,
                                     jitter_fraction=self.jitter_fraction,
                                     rng=self._rng)
            if self.rate_limiter is not None:
                # Conservative: never fire sooner than the bucket allows.
                delay = max(delay, self.rate_limiter.acquire())
            self.attempts_issued = index + 1
            yield PlannedAttempt(index=index, username=username,
                                 password=password, delay_before=delay)
            index += 1


def plan_attempts(credentials: Iterable[Credential],
                  outcomes: Iterable[Union[ResponseSignal, Mapping, bool]],
                  **planner_kwargs) -> list:
    """Simulate a run purely: which attempts would actually be issued?

    ``outcomes`` supplies one scripted result per attempt (a
    :class:`ResponseSignal`, a dict of ``observe`` keywords, or a bool
    success flag). Iteration stops after a lockout/captcha/rate-limit
    signal, after success (by default), or when outcomes run out.
    Returns the list of :class:`PlannedAttempt` that were issued --
    the attempt that triggered the stop is included, later credentials
    are not.
    """
    planner = AttemptPlanner(credentials, **planner_kwargs)
    outcome_iter = iter(outcomes)
    issued = []
    for attempt in planner:
        try:
            outcome = next(outcome_iter)
        except StopIteration:
            break
        issued.append(attempt)
        if isinstance(outcome, ResponseSignal):
            planner.record(outcome)
        elif isinstance(outcome, bool):
            planner.record(success=outcome,
                           status=200 if outcome else 401)
        else:
            planner.record(**dict(outcome))
    return issued
