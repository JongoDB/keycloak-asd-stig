"""Split a container's timestamped log (`docker logs --timestamps`) at its first "CRLs refreshed:" line: the start-up
window up to and including that line, and what was logged after it. crl-startup-window.sh judges "once the CRLs are
installed, nothing more is reported" on the second part.

    python3 keycloak-cac/tests/lib/log_window.py --self-test      # standard library only: no Docker
"""
import calendar
import re
import sys
import time

REFRESH = "CRLs refreshed:"
_TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z ")


def ts_ns(line):
    """A Docker --timestamps line's time in nanoseconds since the epoch (RFC3339Nano, which drops trailing zeros), or
    None for a line without one."""
    m = _TS.match(line)
    if not m:
        return None
    secs = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S"))
    return secs * 10**9 + int((m.group(2) or "").ljust(9, "0"))


def iso_ns(ns):
    """A time in nanoseconds since the epoch as RFC 3339 with nanoseconds (2026-12-31T09:46:38.209018209Z)."""
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ns // 10**9)) + ".%09dZ" % (ns % 10**9)


def split_at_refresh(lines, since_ns=None):
    """(window, after, refresh_ns): the lines logged up to the first refresh line's time (that line included), the
    lines logged strictly later, and that time; with no refresh line, (lines, [], None). With since_ns (the container's
    start time, from the same daemon clock as the timestamps), a refresh line logged before it is never the mark. Judged by Docker's timestamps
    alone, never by position: a capture's stdout and stderr come one after the other, not interleaved. A line without a
    timestamp goes with the line before it."""
    stamped, t = [], None
    for l in lines:
        t = ts_ns(l) if ts_ns(l) is not None else t
        stamped.append((t, l))
    times = [t for t, l in stamped if REFRESH in l and t is not None and (since_ns is None or t >= since_ns)]
    if not times:
        return list(lines), [], None
    at = min(times)
    window = [l for t, l in stamped if t is None or t <= at]
    after = [l for t, l in stamped if t is not None and t > at]
    return window, after, at


def startup_detail(lines, since_ns):
    """The detail of crl-startup-window.sh's "nothing more is reported" check: how many STIG-CRL-MISSING lines came after
    the first refresh since the restart, or why there is no mark to count from."""
    if since_ns is None:
        return "the restart's start time couldn't be read (State.StartedAt)"
    window, after, at = split_at_refresh(lines, since_ns)
    if at is None:
        return "no refresh line in the log"
    return "%d lines" % "\n".join(after).count("STIG-CRL-MISSING")


def self_test():
    f = 0
    def st(what, got, want):
        nonlocal f
        ok = got == want
        f += not ok
        print(("PASS" if ok else "FAIL") + " self-test: " + what + ("" if ok else " (got %r, want %r)" % (got, want)))
    M = "{\"message\":\"STIG-CRL-MISSING x\"}"
    def L(t, text):
        return "2026-12-31T09:46:%sZ %s" % (t, text)
    def missing_after(lines):
        return [l for l in split_at_refresh(lines)[1] if "STIG-CRL-MISSING" in l]
    def missing_after_since(lines, since_ns):
        return [l for l in split_at_refresh(lines, since_ns)[1] if "STIG-CRL-MISSING" in l]
    lines = [L("30.1", M), L("38.052766692", M), L("38.209018209", "cac-pki: CRLs refreshed: 19 replaced, 0 unchanged, 0 failed")]
    st("a MISSING line in the refresh's second, but before it, isn't after the refresh", missing_after(lines), [])
    lines = [L("38.209018209", "cac-pki: CRLs refreshed: 19 replaced"), L("39.3", M)]
    st("a MISSING line a second after the refresh is after it", missing_after(lines), [L("39.3", M)])
    lines = [L("38", "cac-pki: CRLs refreshed: 19 replaced"), L("38.1", M)]
    st("timestamps with trailing zeros dropped compare as times, not strings", missing_after(lines), [L("38.1", M)])
    lines = [L("38.5", M), L("38.5", "cac-pki: CRLs refreshed: 19 replaced")]
    st("a MISSING line at the refresh's own instant, logged before it, isn't after it", missing_after(lines), [])
    lines = [L("38.5", "cac-pki: CRLs refreshed: 19 replaced"), L("40.1", M), L("50.2", "cac-pki: CRLs refreshed: 19 unchanged")]
    st("the first refresh is the mark, not a later one", missing_after(lines), [L("40.1", M)])
    w, a, at = split_at_refresh([L("30.1", M)])
    st("with no refresh line, nothing is after and the time is None", (a, at), ([], None))
    st("a Docker timestamp parses to nanoseconds", ts_ns(L("38.052766692", "x")) % 10**9, 52766692)
    lines = [L("38.209018209", "cac-pki: CRLs refreshed: 19 replaced"), L("38.052766692", M)]
    st("a line listed after the refresh (the other stream) but logged before it isn't after it", missing_after(lines), [])
    st("a one-digit fraction is tenths of a second", ts_ns(L("38.5", "x")) % 10**9, 500000000)
    lines = [L("37.9", "cac-pki: CRLs refreshed: 19 replaced"), L("38.4", M), L("39.6", "cac-pki: CRLs refreshed: 19 replaced"), L("40.1", M)]
    st("a refresh line logged before the restart (since_ns) isn't the mark", missing_after_since(lines, ts_ns(L("38.2", "x"))), [L("40.1", M)])
    st("a time prints as RFC 3339 with nanoseconds, and reads back the same", (iso_ns(ts_ns(L("38.052766692", "x"))),
       ts_ns(iso_ns(ts_ns(L("38.052766692", "x"))) + " x")), ("2026-12-31T09:46:38.052766692Z", ts_ns(L("38.052766692", "x"))))
    lines = [L("38.5", M), L("38.5", "cac-pki: CRLs refreshed: 19 replaced")]
    st("the refresh line and a line at its instant are in the start-up window", split_at_refresh(lines)[:2], (lines, []))
    lines = [L("37.0", M), "  untimestamped, after a window line", L("38.5", "cac-pki: CRLs refreshed: 19 replaced"),
             L("39.0", M), "  untimestamped, after a later line"]
    st("a line without a timestamp goes with the line before it", split_at_refresh(lines)[:2], (lines[:3], lines[3:]))
    lines = [L("37.0", M), L("38.5", "cac-pki: CRLs refreshed: 19 replaced")]
    st("with the restart's start time unreadable, the detail says so, not \"no refresh line\"", startup_detail(lines, None),
       "the restart's start time couldn't be read (State.StartedAt)")
    st("with a start time and no refresh line after it, the detail is \"no refresh line in the log\"",
       startup_detail(lines, ts_ns(L("39.0", "x"))), "no refresh line in the log")
    st("with a mark, the detail counts the STIG-CRL-MISSING lines after it, not every line after it",
       startup_detail(lines + [L("40.1", M), L("40.7", "cac-pki: CRLs refreshed: 0 replaced, 19 unchanged"), L("41.2", M)],
                      ts_ns(L("38.0", "x"))), "2 lines")
    print(("FAIL self-test: %d of 16" % f) if f else "PASS self-test: 16/16")
    return 1 if f else 0


if __name__ == "__main__" and "--self-test" in sys.argv[1:]:
    sys.exit(self_test())
