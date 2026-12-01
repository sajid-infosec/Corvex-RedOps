"""Version comparison — patch letters, pre-releases, OpenSSH p-levels, ranges."""
import pytest

from pentestiq.netscan import versioncmp as V


@pytest.mark.parametrize("a,b,sign", [
    ("1.18.0", "1.21.0", -1), ("2.4.29", "2.4.29", 0), ("1.18.0", "1.18", 0),
    ("7.6p1", "7.7", -1), ("7.6p1", "7.6", 1), ("9.6p1", "8.9p1", 1),
    ("1.1.1", "1.1.1n", -1), ("1.1.1n", "1.1.1", 1), ("1.1.1w", "1.1.1n", 1),
    ("1.0.1g", "1.0.1", 1), ("1.0.1h", "1.0.1g", 1),
    ("2.4.0rc1", "2.4.0", -1), ("1.2.3~rc1", "1.2.3", -1), ("4.90_1", "4.92", -1),
    ("3.0.7", "3.0.8", -1), ("10.3.34", "10.3.4", 1),
])
def test_compare(a, b, sign):
    got = V.compare(a, b)
    assert (got > 0) - (got < 0) == sign


def test_in_range_fixed():
    assert V.in_range("1.0.1", fixed="1.0.1g")
    assert not V.in_range("1.0.1g", fixed="1.0.1g")
    assert not V.in_range("1.0.1h", fixed="1.0.1g")


def test_in_range_introduced_guard():
    assert not V.in_range("1.0.0", introduced="1.0.1", fixed="1.0.1g")
    assert V.in_range("1.0.1", introduced="1.0.1", fixed="1.0.1g")


def test_in_range_last_affected_inclusive():
    assert V.in_range("2.3.4", last_affected="2.3.4")
    assert not V.in_range("2.3.5", last_affected="2.3.4")
