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

# 3. two commands never run at once: the second starts only after the first has ended (on the IdP host: a config)
m.LOCK = LOCK
REAL_CFG = m.CFG
m.CFG = {"KC_HOSTNAME": "x"}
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
m.CFG = REAL_CFG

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

# 5-6. on the IdP host (a config), the timer's guard and an operator's grant, with the lock held elsewhere
import contextlib, io
def held_run(fn_name):
    def fn(a):
        pass
    fn.__name__ = fn_name
    class C:
        pass
    c = C(); c.fn = fn
    saved = m.CFG; m.CFG = {"KC_HOSTNAME": "x"}; os.environ["IDP_ADMIN_LOCK_WAIT"] = "1"
    err = io.StringIO(); code = None
    try:
        with contextlib.redirect_stderr(err):
            m.run_command(c)
    except SystemExit as e:
        code = e.code
    finally:
        m.CFG = saved; os.environ.pop("IDP_ADMIN_LOCK_WAIT", None)
    return code, err.getvalue() + (code if isinstance(code, str) else "")
p = holder()
try:
    code, out = held_run("cmd_guard")
    t("guard --fix with the lock held elsewhere: STIG-ADMIN-GUARD-SKIPPED, exit non-zero, never runs unlocked",
      (code not in (0, None), "STIG-ADMIN-GUARD-SKIPPED" in out), (True, True))
    code, out = held_run("cmd_grant")
    t("grant with the lock held elsewhere: refused, nothing changed",
      (code not in (0, None), "REFUSED: another idp-admin.py command is running" in out), (True, True))
finally:
    p.kill(); p.wait()

# 7. off the IdP host (no config), a command stops with the tool's own message, decided the way KC() decides it: with
# the default lock path, so a lock taken off the host (in a /srv/idp/state that isn't there) would show here
env = {k: v for k, v in os.environ.items() if k != "IDP_ADMIN_LOCK"}
r = subprocess.run([sys.executable, "-I", TOOL, "grant", "someone", "idp-admin"], capture_output=True, text=True, env=env, timeout=60)
t("off the IdP host, a command stops with KC()'s 'no <config>: run this ON the IdP host', not a traceback",
  (r.returncode != 0, ("no %s: run this ON the IdP host" % m.CFG_FILE) in r.stderr, "Traceback" in r.stderr), (True, True, False))

# in-process runs of run_command() with a recording command, on the host (a config present) or off it
def run(fn_name, on_host, host=None, lock=None, env_wait=None, probe=True):
    called = []
    def fn(a):
        held = None
        if not probe:
            called.append(None); return
        try:
            m.acquire_admin_lock(m.LOCK, 0).close(); held = False
        except m.LockBusy:
            held = True
        except OSError:                 # no lock file can exist there: not held
            held = False
        called.append(held)
    fn.__name__ = fn_name
    class A:
        pass
    a = A(); a.fn = fn; a.host = host
    saved = (m.CFG, m.LOCK, os.environ.get("IDP_ADMIN_LOCK_WAIT"))
    m.CFG = {"KC_HOSTNAME": "x"} if on_host else {}
    m.LOCK = lock or LOCK
    if env_wait is None:
        os.environ.pop("IDP_ADMIN_LOCK_WAIT", None)
    else:
        os.environ["IDP_ADMIN_LOCK_WAIT"] = env_wait
    out = "returned"
    try:
        m.run_command(a)
    except SystemExit as e:
        out = "exit %s" % (e.code if isinstance(e.code, int) else "msg: " + str(e.code))
    except Exception as e:      # noqa: BLE001
        out = type(e).__name__
    finally:
        m.CFG, m.LOCK = saved[0], saved[1]
        if saved[2] is None:
            os.environ.pop("IDP_ADMIN_LOCK_WAIT", None)
        else:
            os.environ["IDP_ADMIN_LOCK_WAIT"] = saved[2]
    return out, called

# 8. (a) add-client --host from the operator's workstation: no local lock; the remote side takes its own
out, called = run("cmd_add_client", on_host=False, host="idp-host", lock=os.path.join(D, "no-such-dir", "idp-admin.lock"))
t("add-client --host from the workstation runs (it reaches the remote call), with no local lock", (out, called), ("returned", [False]))

# 8a. ... and on the IdP host itself too: its ssh run to the host takes the lock, so the local run must not hold it
out, called = run("cmd_add_client", on_host=True, host="idp-host")
t("add-client --host on the IdP host runs without holding the local lock", (out, called), ("returned", [False]))

# 8c. add-client without --host, on the IdP host, runs under the lock
out, called = run("cmd_add_client", on_host=True, host=None)
t("add-client without --host, on the IdP host, runs under the lock", (out, called), ("returned", [True]))

# 8b. a command whose --host means something else (smtp's mail server) still takes the lock on the IdP host
out, called = run("cmd_smtp", on_host=True, host="mail.example.test")
t("smtp with its own --host still runs under the lock", (out, called), ("returned", [True]))

# 9. (b) on a fresh IdP host, where the state directory doesn't exist yet: created as _write_json would, then locked
fresh = os.path.join(D, "fresh", "state")
out, called = run("cmd_grant", on_host=True, lock=os.path.join(fresh, "idp-admin.lock"))
mode = oct(os.stat(fresh).st_mode & 0o777) if os.path.isdir(fresh) else None
t("on a fresh host the state directory is created (0700) and the command runs under the lock", (out, called, mode), ("returned", [True], "0o700"))

# 10. (d) after a failed wait, neither the guard's function nor an operator command's runs at all
p = holder()
try:
    g = run("cmd_guard", on_host=True, env_wait="1")
    o = run("cmd_grant", on_host=True, env_wait="1")
    t("after a failed wait the guard exits 1 without running, and an operator command is refused without running",
      (g[0], g[1], o[0].startswith("exit msg: REFUSED"), o[1]), ("exit 1", [], True, []))
finally:
    p.kill(); p.wait()

# 11. (f) the waits: 480 s for the guard, 300 s for any other command, when the environment doesn't set one
seen = []
real = m.acquire_admin_lock
class _H:
    def close(self):
        pass
m.acquire_admin_lock = lambda path=None, wait_s=None: (seen.append(wait_s), _H())[1]
try:
    run("cmd_guard", on_host=True, probe=False); run("cmd_grant", on_host=True, probe=False)
finally:
    m.acquire_admin_lock = real
t("the guard waits 480 s and an operator command 300 s", seen, [480, 300])

# 12-13. (g) a bad IDP_ADMIN_LOCK_WAIT, and a lock the caller may not open, each stop with a message, not a traceback
out, _ = run("cmd_grant", on_host=True, env_wait="ten")
t("a non-numeric IDP_ADMIN_LOCK_WAIT stops with a message naming it", (out.startswith("exit msg:"), "IDP_ADMIN_LOCK_WAIT" in out), (True, True))
ro = os.path.join(D, "readonly"); os.makedirs(ro); os.chmod(ro, 0o500)
try:
    out, _ = run("cmd_grant", on_host=True, lock=os.path.join(ro, "idp-admin.lock"))
finally:
    os.chmod(ro, 0o700)
t("a lock that can't be opened (permission) stops with a message naming the lock", (out.startswith("exit msg:"), "idp-admin.lock" in out), (True, True))

# 14. (e) the read-only list: no read-only command reaches a writer through the functions it calls, and the check does
# see the writers in add-client and delegate-test-twin. Writers: Keycloak's write methods, the state writers, and file
# replace/remove; it doesn't follow method calls on objects or what a subprocess runs.
tree = ast.parse(open(TOOL).read())
fns = {f.name: f for f in tree.body if isinstance(f, ast.FunctionDef)}
MARKS = {"_write_json", "save_state", "os.replace", "os.remove", "os.unlink"}
def writes(f):
    for n in ast.walk(f):
        if isinstance(n, ast.Constant) and n.value in ("PUT", "POST", "DELETE", "PATCH"):
            return True
        if isinstance(n, ast.Call) and ast.unparse(n.func) in MARKS:
            return True
    return False
def reaches_writer(name):
    seen_, todo = set(), [name]
    while todo:
        x = todo.pop()
        if x in seen_ or x not in fns:
            continue
        seen_.add(x)
        if writes(fns[x]):
            return True
        todo += [n.func.id for n in ast.walk(fns[x]) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
    return False
t("no read-only command reaches a writer, and the check sees add-client's and delegate-test-twin's",
  (sorted((c, c in fns and not reaches_writer(c)) for c in m.READ_ONLY_COMMANDS), reaches_writer("cmd_add_client"), reaches_writer("cmd_delegate_test_twin")),
  (sorted((c, True) for c in m.READ_ONLY_COMMANDS), True, True))

# 15. the command line goes through run_command(): the entry point calls run_command(a), and nothing else calls a.fn(a)
main_calls = [n for x in tree.body if isinstance(x, ast.If) and "__main__" in ast.unparse(x.test)
              for n in ast.walk(x) if isinstance(n, ast.Call)]
direct = [f.name for f in tree.body if isinstance(f, ast.FunctionDef) and f.name != "run_command"
          for n in ast.walk(f) if isinstance(n, ast.Call) and ast.unparse(n.func) == "a.fn"]
direct += ["(entry point)" for n in main_calls if ast.unparse(n.func) == "a.fn"]
t("the entry point calls run_command(a), and no other code calls a.fn(a)",
  (any(ast.unparse(n) == "run_command(a)" for n in main_calls), direct), (True, []))

# 16. a wait that isn't a finite number (nan, inf, -inf), with the lock held, stops with the non-number message, not a traceback
p = holder()
try:
    outs = [run("cmd_grant", on_host=True, env_wait=v)[0] for v in ("nan", "inf", "-inf")]
finally:
    p.kill(); p.wait()
t("IDP_ADMIN_LOCK_WAIT=nan, inf or -inf, with the lock held, is refused like a non-number",
  [o.split(" is not a number")[0] for o in outs],
  ["exit msg: REFUSED: IDP_ADMIN_LOCK_WAIT=%r" % v for v in ("nan", "inf", "-inf")])

# 17. the real entry point, on the IdP host, with the lock held: the file runs as __main__ in a child process. The host's
# config (a fixed path) comes from a test-only shim that answers os.path.exists() and open() for that one path; nothing
# else is changed. PATH is empty, so a run that got past the lock would stop at the first tool it calls (docker),
# without reaching Keycloak or the network.
SHIM = """import builtins, io, os, runpy, sys
CFG = "/srv/idp/config/keycloak-cac.env"
real_open, real_exists = builtins.open, os.path.exists
builtins.open = lambda f, *a, **k: io.StringIO("CAC_REALM=test\\n") if f == CFG else real_open(f, *a, **k)
os.path.exists = lambda f: True if f == CFG else real_exists(f)
tool = sys.argv[1]; sys.argv = [tool] + sys.argv[2:]
runpy.run_path(tool, run_name="__main__")
"""
EMPTY = os.path.join(D, "empty-path"); os.makedirs(EMPTY, exist_ok=True)
def cli_on_host(*args):
    env = dict(os.environ, IDP_ADMIN_LOCK=LOCK, IDP_ADMIN_LOCK_WAIT="1", PATH=EMPTY)
    r = subprocess.run([sys.executable, "-I", "-c", SHIM, TOOL] + list(args), capture_output=True, text=True, env=env, timeout=60)
    return r.returncode, r.stdout + r.stderr
p = holder()
try:
    g = cli_on_host("guard", "--fix")
    o = cli_on_host("grant", "someone", "idp-admin")
finally:
    p.kill(); p.wait()
t("the real entry point on the IdP host, lock held: guard --fix is SKIPPED (exit 1), grant is REFUSED, no traceback",
  (g[0], "STIG-ADMIN-GUARD-SKIPPED" in g[1], o[0] != 0, "REFUSED: another idp-admin.py command is running" in o[1],
   "Traceback" in g[1] + o[1]), (1, True, True, True, False))

n = len(res); f = res.count(False)
print(("FAIL: %d of %d" % (f, n)) if f else "PASS: %d/%d" % (n, n))
sys.exit(1 if f else 0)
