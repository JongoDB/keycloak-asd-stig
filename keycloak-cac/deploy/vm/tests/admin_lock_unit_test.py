#!/usr/bin/env python3
"""Offline checks of idp-admin.py's one lock: one command at a time, the timer's guard included.
Why: a guard reads the allowlist, then the live holders; a grant that writes its entry and joins the group between
those two reads is judged unvetted and contained. Two writers of the allowlist would also lose an update.
Run: IDP_ADMIN_CONFIG=tests/fixtures/idp-admin.test.json python3 tests/admin_lock_unit_test.py"""
import ast, importlib.machinery, importlib.util, os, signal, subprocess, sys, tempfile, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "host", "idp-admin.py")
os.environ.setdefault("IDP_ADMIN_CONFIG", os.path.join(HERE, "fixtures", "idp-admin.test.json"))
ld = importlib.machinery.SourceFileLoader("idp_admin", TOOL)
spec = importlib.util.spec_from_loader("idp_admin", ld); m = importlib.util.module_from_spec(spec); sys.argv = ["idp-admin.py"]; ld.exec_module(m)
res = []
def t(name, got, want):
    res.append(got == want); print("%s  %-86s got %r" % ("PASS" if got == want else "FAIL", name, got))

D = tempfile.mkdtemp()
LOCK = os.path.join(D, "idp-admin.lock")
# another process holding the lock: flock on the same file, the way any idp-admin.py run holds it
HOLD = "import fcntl, sys, time\nf = open(sys.argv[1], 'a')\nfcntl.flock(f, fcntl.LOCK_EX)\nprint('held', flush=True)\ntime.sleep(60)\n"
def holder():
    p = subprocess.Popen([sys.executable, "-I", "-c", HOLD, LOCK], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "held"
    return p

# 1. while another process holds the lock, acquiring it waits for wait_s, then gives up
p = holder()
try:
    t0 = time.monotonic()
    try:
        m.acquire_admin_lock(LOCK, 1); got = "acquired"
    except m.LockBusy:
        got = "LockBusy"
    took = time.monotonic() - t0
    t("while another process holds the lock, acquiring it gives up with LockBusy after wait_s", (got, 0.9 <= took < 5), ("LockBusy", True))
finally:
    p.kill(); p.wait()

# 2. a lock whose holder was killed is free at once (no stale state)
p = holder(); p.send_signal(signal.SIGKILL); p.wait()
try:
    h = m.acquire_admin_lock(LOCK, 1); got = "acquired"
    if h is not None:
        h.close()
except m.LockBusy:
    got = "LockBusy"
t("a lock whose holder was killed is free at once", got, "acquired")

# 3. two commands never run at once: the second starts only after the first has ended
m.LOCK = LOCK
spans, mu = [], threading.Lock()
def slow(a):
    s = time.monotonic(); time.sleep(0.4)
    with mu:
        spans.append((s, time.monotonic()))
slow.__name__ = "cmd_grant"
class A:
    fn = staticmethod(slow)
th = [threading.Thread(target=m.run_command, args=(A(),)) for _ in range(2)]
for x in th:
    x.start()
for x in th:
    x.join(20)
spans.sort()
t("two commands never run at once (a guard and a grant, say): the second starts after the first ends",
  (len(spans), len(spans) == 2 and spans[1][0] >= spans[0][1] - 0.01), (2, True))

# 4. a read-only command doesn't wait for the lock
p = holder()
try:
    ran = []
    def ro(a):
        ran.append(time.monotonic())
    ro.__name__ = "cmd_cert_check"
    class B:
        fn = staticmethod(ro)
    t0 = time.monotonic(); m.run_command(B())
    t("a read-only command runs without waiting for the lock", (len(ran), ran and ran[0] - t0 < 0.5), (1, True))
finally:
    p.kill(); p.wait()

# 5-6. the command line: the timer's guard and an operator's grant, with the lock held elsewhere
def cli(*args):
    env = dict(os.environ, IDP_ADMIN_LOCK=LOCK, IDP_ADMIN_LOCK_WAIT="1")
    r = subprocess.run([sys.executable, "-I", TOOL] + list(args), capture_output=True, text=True, env=env, timeout=60)
    return r.returncode, r.stdout + r.stderr
p = holder()
try:
    rc, out = cli("guard", "--fix")
    t("guard --fix with the lock held elsewhere: STIG-ADMIN-GUARD-SKIPPED, exit non-zero, never runs unlocked",
      (rc != 0, "STIG-ADMIN-GUARD-SKIPPED" in out), (True, True))
    rc, out = cli("grant", "someone", "idp-admin")
    t("grant with the lock held elsewhere: refused, nothing changed",
      (rc != 0, "REFUSED: another idp-admin.py command is running" in out), (True, True))
finally:
    p.kill(); p.wait()

# 7. off the IdP host (no state directory), a command stops with the tool's own message, not a traceback
env = dict(os.environ, IDP_ADMIN_LOCK=os.path.join(D, "no-such-dir", "idp-admin.lock"))
r = subprocess.run([sys.executable, "-I", TOOL, "grant", "someone", "idp-admin"], capture_output=True, text=True, env=env, timeout=60)
t("with no state directory, a command stops with 'run this ON the IdP host', not a traceback",
  (r.returncode != 0, "run this ON the IdP host" in r.stderr, "Traceback" in r.stderr), (True, True, False))

# 8. the read-only list names only commands that make no write of any kind
tree = ast.parse(open(TOOL).read())
fns = {f.name: f for f in tree.body if isinstance(f, ast.FunctionDef)}
WRITES = {"_write_json", "save_state", "allowlist_put", "allowlist_drop", "publish_allowlist", "guard", "put_user", "demote"}
def writes(f):
    for n in ast.walk(f):
        if isinstance(n, ast.Constant) and n.value in ("PUT", "POST", "DELETE"):
            return True
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in WRITES:
            return True
    return False
t("every read-only command exists and makes no write call",
  sorted((c, c in fns and not writes(fns[c])) for c in m.READ_ONLY_COMMANDS), sorted((c, True) for c in m.READ_ONLY_COMMANDS))

n = len(res); f = res.count(False)
print(("FAIL: %d of %d" % (f, n)) if f else "PASS: %d/%d" % (n, n))
sys.exit(1 if f else 0)
