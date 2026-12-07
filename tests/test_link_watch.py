"""Tests for LinkWatchdog and port_hung_up."""

import os
import select
import threading
from typing import cast
from unittest.mock import MagicMock, PropertyMock, call, patch

import pytest

from lob_hlpr import LinkDownError, LinkWatchdog, port_hung_up

# ----------------------------------------------------------------------
# port_hung_up
# ----------------------------------------------------------------------


@pytest.mark.skipif(not hasattr(select, "poll"), reason="POSIX poll only")
def test_a_hung_up_port_is_seen_without_touching_the_device():
    """The port of a removed device is hung up; poll sees it, nothing is sent."""
    pty = pytest.importorskip("pty")
    master, slave = pty.openpty()
    port = MagicMock(is_open=True, fd=slave)
    try:
        assert not port_hung_up(port)
        os.close(master)  # what the kernel does to the port of a removed device
        master = None
        assert port_hung_up(port)
        assert port.mock_calls == []
    finally:
        if master is not None:
            os.close(master)
        os.close(slave)


@pytest.mark.parametrize("port", [None, MagicMock(is_open=False)])
def test_a_closed_port_is_not_hung_up(port):
    """Closed on purpose, or after a reconnect gave up: no reconnect from that."""
    assert not port_hung_up(port)


@pytest.mark.parametrize("error", [OSError("gone"), None], ids=["fails", "answers"])
def test_without_poll_a_status_query_decides(error):
    """Without poll (Windows), or without a file descriptor."""
    port = MagicMock(is_open=True, fd=None)
    type(port).in_waiting = PropertyMock(side_effect=error, return_value=0)
    assert port_hung_up(port) is (error is not None)


@pytest.mark.skipif(not hasattr(select, "poll"), reason="POSIX only")
def test_a_failing_termios_call_counts_as_hung_up():
    """Configuring a removed port fails with termios.error, which is no OSError."""
    termios = pytest.importorskip("termios")
    port = MagicMock(is_open=True, fd=None)
    type(port).in_waiting = PropertyMock(side_effect=termios.error(5, "EIO"))
    assert port_hung_up(port)


# ----------------------------------------------------------------------
# reconnect
# ----------------------------------------------------------------------


class _Clock:
    """monotonic() that moves only when sleep() is called, or by the test."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


@pytest.fixture()
def clock():
    """Patch the clock and sleep of the module."""
    clock = _Clock()
    with (
        patch("lob_hlpr.link_watch.monotonic", clock),
        patch("lob_hlpr.link_watch.sleep", clock.sleep),
    ):
        yield clock


def _device(*results):
    """An attempt that raises the given errors in turn, then succeeds."""
    return MagicMock(side_effect=list(results) + [None] * 100)


def _log(link: LinkWatchdog) -> MagicMock:
    """The mocked logger of a watchdog built by the tests."""
    return cast(MagicMock, link.logger)


def _link(**kwargs):
    kwargs.setdefault("logger", MagicMock())
    return LinkWatchdog("PPK2 SN", **kwargs)


def test_a_device_that_is_back_at_once(clock):
    """One attempt, one reconnect, and a line when it left and one when it is back."""
    link = _link()
    attempt = _device()
    assert link.reconnect(attempt) == 0
    assert attempt.call_count == 1
    assert link.reconnects == 1
    assert not link.lost
    assert _log(link).warning.call_args_list == [
        call("%s left USB, reconnecting", "PPK2 SN"),
        call("%s connected again after %.1f s", "PPK2 SN", 0.0),
    ]


def test_the_error_that_showed_the_loss_is_logged(clock):
    """A failed call names what failed, e.g. a mux that does not answer."""
    link = _link()
    link.reconnect(_device(), cause=OSError("unknown hidapi error"))
    fmt, name, cause = _log(link).warning.call_args_list[0].args
    assert fmt == "%s left USB (%s), reconnecting"
    assert (name, str(cause)) == ("PPK2 SN", "unknown hidapi error")


def test_the_first_reconnect_waits_for_the_device(clock):
    """It is away for about a second before it is listed again."""
    link = _link(retry_s=0.2)
    attempt = _device(*[OSError("it is not listed")] * 5)
    assert link.reconnect(attempt) == pytest.approx(1.0)
    assert attempt.call_count == 6
    assert link.reconnects == 1


def test_an_unexpected_error_ends_the_reconnect(clock):
    """Only the errors of a device that is not back are retried."""
    link = _link()
    with pytest.raises(ValueError):
        link.reconnect(_device(ValueError("bug")))
    assert link.lost  # down, the next call looks for it again
    assert not link.reconnecting_here


def test_a_device_that_stays_away_is_looked_for_once_per_call(clock):
    """After the wait every call fails at once, until the device is back."""
    link = _link(wait_s=30.0, retry_s=0.2)
    away = OSError("it is not listed")
    attempt = MagicMock(side_effect=away)

    with pytest.raises(LinkDownError, match="within 30 s: it is not listed") as raised:
        link.reconnect(attempt)
    assert raised.value.__cause__ is away
    assert link.down and link.lost
    assert clock.now == pytest.approx(1030.0, abs=0.3)

    tries = attempt.call_count
    with pytest.raises(LinkDownError):
        link.reconnect(attempt)
    assert attempt.call_count == tries + 1  # once, without waiting
    assert clock.now == pytest.approx(1030.0, abs=0.3)

    clock.now += 60
    attempt.side_effect = None
    assert link.reconnect(attempt) == pytest.approx(90.0, abs=0.3)
    assert not link.down
    assert link.reconnects == 1


def test_the_cause_is_kept_when_the_device_stays_away(clock):
    """The error of the failed call, not the last attempt, is the cause."""
    link = _link(wait_s=0)
    cause = OSError("read failed")
    with pytest.raises(LinkDownError) as raised:
        link.reconnect(_device(*[OSError("not listed")] * 9), cause=cause)
    assert raised.value.__cause__ is cause


def test_a_device_that_stays_away_is_reminded_of_now_and_then(clock):
    """Looked for every second; the log gets a line twice a minute, not each time."""
    link = _link(wait_s=0, reminder_s=30.0)
    attempt = MagicMock(side_effect=OSError("it is not listed"))
    for _ in range(65):
        with pytest.raises(LinkDownError):
            link.reconnect(attempt)
        clock.now += 1.0
    lines = [c.args[0] for c in _log(link).error.call_args_list]
    assert lines == [
        "%s. Still looking for it",
        "%s is off USB for %.0f s, still looking for it",
        "%s is off USB for %.0f s, still looking for it",
    ]
    assert _log(link).error.call_args_list[1].args[2] == pytest.approx(30.0)

    attempt.side_effect = None
    link.reconnect(attempt)
    attempt.side_effect = OSError("gone again")
    with pytest.raises(LinkDownError):
        link.reconnect(attempt)
    # a new outage starts with the first line again
    assert _log(link).error.call_args_list[-1].args[0] == "%s. Still looking for it"


def test_ensure_does_nothing_while_connected(clock):
    """A connected device costs one check and no lock."""
    link = _link()
    attempt = _device()
    assert link.ensure(lambda: False, attempt) is None
    attempt.assert_not_called()


def test_ensure_reconnects_a_device_that_left(clock):
    """The next command goes to the device where it came back."""
    link = _link()
    attempt = _device()
    assert link.ensure(lambda: True, attempt) == 0
    assert link.reconnects == 1


def test_ensure_looks_for_a_device_that_stayed_away(clock):
    """Its port is closed then, which lost() does not report."""
    link = _link(wait_s=0)
    with pytest.raises(LinkDownError):
        link.reconnect(MagicMock(side_effect=OSError("not listed")))
    attempt = _device()
    assert link.ensure(lambda: False, attempt) is not None
    assert link.reconnects == 1


def test_ensure_after_another_thread_was_faster(clock):
    """Lost before the lock, connected again once it is held: nothing to do."""
    link = _link()
    answers = iter([True, False])
    attempt = _device()
    assert link.ensure(lambda: next(answers), attempt) is None
    attempt.assert_not_called()


def test_a_command_of_the_reconnect_starts_no_other(clock):
    """Putting back the state sends commands, which check the link too."""
    link = _link()
    inner = MagicMock()

    def attempt():
        assert link.reconnecting_here
        link.ensure(lambda: True, inner)

    link.reconnect(attempt)
    inner.assert_not_called()
    assert link.reconnects == 1
    assert not link.reconnecting_here


def test_the_driver_lock_is_used():
    """One lock for the port and the reconnect, so no order to get wrong."""
    lock = threading.RLock()
    assert LinkWatchdog("x", lock=lock).lock is lock
    assert LinkWatchdog("x").lock is not lock


def test_the_default_logger_is_the_module_logger():
    """Without a logger the lines still go somewhere."""
    assert LinkWatchdog("x").logger.name == "lob_hlpr.link_watch"


# ----------------------------------------------------------------------
# Watchdog thread
# ----------------------------------------------------------------------


class _Driver:
    """A driver whose check reports every call and does what it is told."""

    def __init__(self, outcomes=()):
        self.link = LinkWatchdog("dev", logger=MagicMock(), reminder_s=30.0)
        self.outcomes = list(outcomes)
        self.checked = threading.Semaphore(0)

    def check(self):
        try:
            if self.outcomes:
                outcome = self.outcomes.pop(0)
                if outcome is not None:
                    raise outcome
        finally:
            self.checked.release()


def test_the_watchdog_checks_every_interval():
    """A device that left USB is found while nobody calls the driver."""
    driver = _Driver()
    driver.link.start(driver, _Driver.check, 0.001)
    try:
        for _ in range(3):
            assert driver.checked.acquire(timeout=10)
    finally:
        driver.link.stop()
    assert driver.link._thread is None


def test_no_thread_without_an_interval():
    """interval_s None switches the watchdog off."""
    driver = _Driver()
    driver.link.start(driver, _Driver.check, None)
    assert driver.link._thread is None
    driver.link.stop()  # nothing to stop


def test_a_second_start_keeps_the_running_thread():
    """Starting twice must not start two threads."""
    driver = _Driver()
    driver.link.start(driver, _Driver.check, 0.001)
    try:
        thread = driver.link._thread
        driver.link.start(driver, _Driver.check, 0.001)
        assert driver.link._thread is thread
    finally:
        driver.link.stop()


def test_a_bound_method_is_refused():
    """It would keep the driver alive, the weak reference would be useless."""
    driver = _Driver()
    with pytest.raises(TypeError, match="bound method"):
        driver.link.start(driver, driver.check, 0.001)  # type: ignore[arg-type]


def test_a_dropped_driver_ends_its_watchdog():
    """Without stop() the watchdog must not keep the driver and its port alive."""
    driver = _Driver()
    driver.link.start(driver, _Driver.check, 0.001)
    thread = driver.link._thread
    assert thread is not None
    del driver
    thread.join(timeout=10)
    assert not thread.is_alive()


def test_the_watchdog_can_be_stopped_from_its_check():
    """A driver closing itself from the check must not join its own thread."""
    driver = _Driver()
    stopped = threading.Event()

    def check(target):
        target.link.stop()
        stopped.set()

    driver.link.start(driver, check, 0.001)
    assert stopped.wait(10)
    assert driver.link._thread is None


def test_the_watchdog_keeps_watching_after_errors():
    """A device that stays away, or a check that fails, does not end the thread."""
    driver = _Driver([LinkDownError("away"), RuntimeError("bug"), RuntimeError("bug")])
    driver.link.start(driver, _Driver.check, 0.001)
    try:
        for _ in range(5):
            assert driver.checked.acquire(timeout=10)
    finally:
        driver.link.stop()
    # LinkDownError was logged by reconnect(); the bug once, not per round
    [line] = _log(driver.link).error.call_args_list
    assert line.args[:2] == ("%s watchdog check failed: %r", "dev")
    assert str(line.args[2]) == "bug"


def test_a_failing_check_is_logged_again_after_the_reminder_interval(clock):
    """Throttled, not silenced."""
    link = LinkWatchdog("dev", logger=MagicMock(), reminder_s=30.0)
    link._complain(RuntimeError("bug"))
    clock.now += 29
    link._complain(RuntimeError("bug"))
    clock.now += 1
    link._complain(RuntimeError("bug"))
    assert _log(link).error.call_count == 2
