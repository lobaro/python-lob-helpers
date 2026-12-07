"""Find a device again that left USB and came back.

A driver keeps what only it knows: how to find its device, open it again and
put back its state. :class:`LinkWatchdog` keeps the rest: waiting for the
device once and then looking for it once per call, a log line now and then
while it stays away, the lock that serialises a reconnect with the calls of
other threads, and a watchdog thread that does not keep its driver alive.
:func:`port_hung_up` tells whether an open serial port lost its device.
"""

import inspect
import logging
import select
import threading
import weakref
from collections.abc import Callable
from time import monotonic, sleep
from typing import Any, TypeVar

try:
    import termios
except ImportError:  # pragma: no cover - not POSIX
    _STATUS_ERRORS: tuple[type[BaseException], ...] = (OSError,)
else:
    # flushing or configuring the port of a removed device fails with
    # termios.error, which is no OSError
    _STATUS_ERRORS = (OSError, termios.error)

_Owner = TypeVar("_Owner")


def port_hung_up(port: Any) -> bool:
    """Whether an open serial port belongs to a device that has left USB.

    On POSIX the port of a removed USB serial device is hung up, which poll
    reports without touching the device. Elsewhere a status query on the port
    fails. A port that is closed, on purpose or after a reconnect gave up, is
    not hung up.

    Args:
        port: A pyserial ``Serial``, or anything with ``is_open``, ``fd`` and
            ``in_waiting``. None counts as closed.

    Example:
        >>> class Closed:
        ...     is_open = False
        >>> port_hung_up(Closed())
        False
    """
    if port is None or not getattr(port, "is_open", False):
        return False
    fd = getattr(port, "fd", None)
    if isinstance(fd, int) and hasattr(select, "poll"):
        poller = select.poll()
        mask = select.POLLHUP | select.POLLERR | select.POLLNVAL
        poller.register(fd, mask)
        return any(event & mask for _, event in poller.poll(0))
    try:
        port.in_waiting  # noqa: B018 - the query itself is the check
    except _STATUS_ERRORS:
        return True
    return False


class LinkDownError(RuntimeError):
    """The device left USB and did not come back within the wait.

    Every later reconnect looks for it once, without waiting, until it is back.
    """


class LinkWatchdog:
    """Reconnects a device that left USB, for the driver that owns it.

    The first reconnect after a loss waits up to ``wait_s`` for the device.
    If it stays away, :attr:`down` is set and every later reconnect, from a
    call or from the watchdog thread, looks for it once without waiting. The
    log gets a line when the device leaves, one when it is back, and one now
    and then while it stays away, however often it is looked for.

    Args:
        name: The device in log lines and errors, e.g. ``"PPK2 F235DA093DBC"``.
        logger: Where the lines go, the module's logger if None.
        wait_s: Seconds the first reconnect after a loss waits for the device.
        reminder_s: Seconds between two log lines while the device stays away.
        retry_s: Seconds between two attempts while waiting.
        errors: What an attempt raises while the device is not back yet.
            Anything else ends the reconnect at once.
        lock: The lock to serialise with, a new one if None. Pass the lock
            the driver already holds around its port, e.g. that of a thread
            that drains it, so there is one lock and one order.

    Example:
        >>> link = LinkWatchdog("PPK2 F235DA093DBC", wait_s=0)
        >>> def reopen():
        ...     raise OSError("it is not listed")
        >>> link.reconnect(reopen)
        Traceback (most recent call last):
        ...
        lob_hlpr.link_watch.LinkDownError: PPK2 F235DA093DBC left USB and did not come back within 0 s: it is not listed
        >>> link.down
        True
        >>> link.reconnect(lambda: None) >= 0  # back: seconds it was away
        True
        >>> link.down, link.reconnects
        (False, 1)
    """  # noqa: E501 - a traceback line in a doctest cannot be wrapped

    def __init__(
        self,
        name: str,
        *,
        logger: logging.Logger | None = None,
        wait_s: float = 30.0,
        reminder_s: float = 30.0,
        retry_s: float = 0.2,
        errors: tuple[type[BaseException], ...] = (OSError,),
        lock: "threading.RLock | None" = None,
    ) -> None:
        """Set up the state of a connected device, see the class."""
        self.name = name
        self.logger = logger or logging.getLogger(__name__)
        self.wait_s = wait_s
        self.reminder_s = reminder_s
        self.retry_s = retry_s
        self.errors = errors
        #: Serialises a reconnect with the commands of other threads. A driver
        #: takes it around every command that a reconnect must not interleave.
        self.lock = lock or threading.RLock()
        #: How often the device left USB and was connected again.
        self.reconnects = 0
        #: The device did not come back within ``wait_s``.
        self.down = False
        #: monotonic() of the moment the loss was noticed, None while connected.
        self.lost_at: float | None = None
        self._reconnecting: int | None = None
        self._reminded_at: float | None = None
        self._complained_at: float | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def lost(self) -> bool:
        """Whether the device has left USB and is not connected again yet."""
        return self.down or self._reconnecting is not None

    @property
    def reconnecting_here(self) -> bool:
        """Whether the calling thread is inside :meth:`reconnect`.

        A command the reconnect itself sends, e.g. to put back the state of
        the device, must not start another reconnect.
        """
        return self._reconnecting == threading.get_ident()

    # ------------------------------------------------------------------
    # Reconnect
    # ------------------------------------------------------------------

    def ensure(
        self, lost: Callable[[], bool], attempt: Callable[[], object]
    ) -> float | None:
        """Reconnect first if the device left USB since the last call.

        Args:
            lost: Whether the device is gone, e.g. ``port_hung_up`` of its port.
                Asked without the lock first, so a connected device costs no
                wait for another thread's command.
            attempt: Finds the device, opens it again and puts back its state.

        Returns:
            The seconds the device was away, None if it was connected.

        Raises:
            LinkDownError: If it is not back, see :meth:`reconnect`.
        """
        if self.reconnecting_here or not (self.down or lost()):
            return None
        with self.lock:
            if not (self.down or lost()):
                return None  # another thread was faster
            return self.reconnect(attempt)

    def reconnect(
        self, attempt: Callable[[], object], cause: BaseException | None = None
    ) -> float:
        """Run ``attempt`` until the device is back.

        Waits up to ``wait_s`` the first time after a loss, and looks once
        while :attr:`down` is set.

        Args:
            attempt: Finds the device, opens it again and puts back its state.
                Raises one of ``errors`` while the device is not back.
            cause: The error that showed the loss, e.g. of a failed call.

        Returns:
            The seconds the device was away.

        Raises:
            LinkDownError: If the device is not back in time.
        """
        with self.lock:
            wait = 0.0 if self.down else self.wait_s
            if self.lost_at is None:
                self.lost_at = monotonic()
                if cause is None:
                    self.logger.warning("%s left USB, reconnecting", self.name)
                else:
                    self.logger.warning(
                        "%s left USB (%s), reconnecting", self.name, cause
                    )
            self.down = True
            self._reconnecting = threading.get_ident()
            try:
                deadline = monotonic() + wait
                while True:
                    try:
                        attempt()
                        break
                    except self.errors as exc:
                        if monotonic() >= deadline:
                            error = LinkDownError(
                                f"{self.name} left USB and did not come back "
                                f"within {self.wait_s:g} s: {exc}"
                            )
                            self._remind(error)
                            raise error from (cause or exc)
                        sleep(self.retry_s)
            finally:
                self._reconnecting = None
            gap = monotonic() - self.lost_at
            self.down = False
            self.lost_at = None
            self._reminded_at = None
            self.reconnects += 1
            self.logger.warning("%s connected again after %.1f s", self.name, gap)
            return gap

    def _remind(self, error: LinkDownError) -> None:
        """Log that the device is still away, at most every ``reminder_s``."""
        now = monotonic()
        if self._reminded_at is None:
            self.logger.error("%s. Still looking for it", error)
        elif now - self._reminded_at >= self.reminder_s:
            self.logger.error(
                "%s is off USB for %.0f s, still looking for it",
                self.name,
                now - (self.lost_at or now),
            )
        else:
            return
        self._reminded_at = now

    # ------------------------------------------------------------------
    # Watchdog thread
    # ------------------------------------------------------------------

    def start(
        self,
        owner: _Owner,
        check: Callable[[_Owner], object],
        interval_s: float | None,
    ) -> None:
        """Call ``check(owner)`` every ``interval_s`` in a daemon thread.

        Finds a device that left USB while nobody calls the driver. The
        thread holds ``owner`` weakly: a driver dropped without stop() ends
        its watchdog and releases its port. A LinkDownError of ``check`` is
        logged by :meth:`reconnect` already, any other error now and then.

        Args:
            owner: The driver.
            check: What to call with it, e.g. ``Driver._ensure_link``. Not a
                bound method or a closure over the driver, which would keep it
                alive.
            interval_s: Seconds between two checks, None starts no thread.

        Raises:
            TypeError: If ``check`` is a bound method.
        """
        if inspect.ismethod(check):
            raise TypeError(
                "check must not be a bound method, it would keep its owner "
                "alive: pass the function, e.g. Driver._ensure_link"
            )
        if interval_s is None or self._thread is not None:
            return
        owner_ref = weakref.ref(owner)
        stop = self._stop
        stop.clear()

        def watch() -> None:
            while not stop.wait(interval_s):
                target = owner_ref()
                if target is None:
                    return
                try:
                    check(target)
                except LinkDownError:
                    pass  # logged by reconnect()
                except Exception as exc:  # noqa: BLE001 - keep watching, log why
                    self._complain(exc)
                finally:
                    del target

        self._thread = threading.Thread(
            target=watch, daemon=True, name=f"LinkWatchdog {self.name}"
        )
        self._thread.start()

    def stop(self) -> None:
        """End the watchdog thread, also when called from it."""
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join()

    def _complain(self, exc: Exception) -> None:
        """Log an unexpected error of the check, at most every ``reminder_s``."""
        now = monotonic()
        if (
            self._complained_at is not None
            and now - self._complained_at < self.reminder_s
        ):
            return
        self._complained_at = now
        self.logger.error("%s watchdog check failed: %r", self.name, exc)
