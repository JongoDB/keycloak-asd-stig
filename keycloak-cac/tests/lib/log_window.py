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


def split_at_refresh(lines):
    """(window, after, refresh_ns): lines up to and including the first refresh line, the lines after it, and its
    time; with no refresh line, (lines, [], None)."""
    r = next((i for i, l in enumerate(lines) if REFRESH in l), None)
    if r is None:
        return list(lines), [], None
    at = ts_ns(lines[r])
    mark = at - at % 10**9                     # today's rule: a mark cut down to the whole second
    window = [l for l in lines if (ts_ns(l) or 0) < mark]
    after = [l for l in lines if (ts_ns(l) or 0) >= mark]
    return window, after, at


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
    print(("FAIL self-test: %d of 7" % f) if f else "PASS self-test: 7/7")
    return 1 if f else 0


if __name__ == "__main__" and "--self-test" in sys.argv[1:]:
    sys.exit(self_test())
