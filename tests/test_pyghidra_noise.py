"""The log filter for PyGhidra's `Java slot is null` property-hook errors (JPype 1.8)."""

import logging
import sys
from pathlib import Path

import pytest

from ghidra_mcp import headless
from ghidra_mcp.headless import (
    HeadlessError,
    HeadlessOptions,
    HeadlessSession,
    PropertyHookNoiseFilter,
    silence_pyghidra_property_noise,
)

MESSAGE = "Failed to add property customizations for %s"


class Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


@pytest.fixture
def pyghidra_logger():
    logger = logging.getLogger("pyghidra.properties")
    capture = Capture()
    old_filters = list(logger.filters)
    old_propagate = logger.propagate
    logger.propagate = False
    logger.addHandler(capture)
    yield logger, capture
    logger.removeHandler(capture)
    logger.filters[:] = old_filters
    logger.propagate = old_propagate


def log_error(logger, exc, message=MESSAGE):
    try:
        raise exc
    except Exception:
        logger.error(message, "<java class 'java.lang.Object'>", exc_info=True)


def test_the_known_jpype_error_is_dropped_and_counted(pyghidra_logger):
    logger, capture = pyghidra_logger
    noise = silence_pyghidra_property_noise()
    before = noise.dropped  # a JVM started earlier in the session may already have counted some
    log_error(logger, AttributeError("Java slot is null. Did you mean: '__class__'?"))
    assert capture.records == []
    assert noise.dropped == before + 1


def test_other_errors_of_the_same_logger_are_kept(pyghidra_logger):
    logger, capture = pyghidra_logger
    silence_pyghidra_property_noise()
    log_error(logger, TypeError("Java slot is null"))  # same text, another exception
    log_error(logger, AttributeError("something else entirely"))  # same message, another cause
    log_error(logger, AttributeError("Java slot is null"), message="A different failure on %s")
    logger.error(MESSAGE, "<java class 'X'>")  # no exception at all
    assert len(capture.records) == 4


def test_other_loggers_are_not_touched(pyghidra_logger):
    silence_pyghidra_property_noise()
    other = logging.getLogger("pyghidra.launcher")
    capture = Capture()
    other.addHandler(capture)
    try:
        log_error(other, AttributeError("Java slot is null"))
    finally:
        other.removeHandler(capture)
    assert len(capture.records) == 1


def test_installing_twice_keeps_one_filter(pyghidra_logger):
    logger, _ = pyghidra_logger
    first = silence_pyghidra_property_noise()
    assert silence_pyghidra_property_noise() is first
    assert [f for f in logger.filters if isinstance(f, PropertyHookNoiseFilter)] == [first]


def test_the_filter_is_in_place_before_the_jvm_starts(pyghidra_logger, monkeypatch):
    logger, capture = pyghidra_logger
    seen = {}

    class FakeLauncher:
        install_dir = Path(".")

        def __init__(self, install_dir=None):
            pass

        def add_vmargs(self, *args):
            pass

        def add_class_files(self, *args):
            pass

        def start(self):
            # What JPype does while starting: the hook logs its error.
            log_error(logger, AttributeError("Java slot is null"))
            seen["records"] = list(capture.records)
            raise HeadlessError("stop here")

    class FakeModule:
        HeadlessPyGhidraLauncher = FakeLauncher

    monkeypatch.setitem(sys.modules, "pyghidra.launcher", FakeModule)
    session = HeadlessSession(HeadlessOptions(binary=None), backend=None)
    with pytest.raises(HeadlessError, match="stop here"):
        session._start_jvm()
    assert seen["records"] == []
    assert headless.silence_pyghidra_property_noise().dropped >= 1  # counted, not shown
