"""Container, tool and app output that run_e2e.py prints goes to this public repository's CI log. filter_log_lines()
prints each line as it is, or "(withheld: names a credential)" for a line naming a token, secret, password or key=
(any case): the same rule as keycloak-cac/tests/lib/log-filter.sh.

    python3 keycloak-rp-integration/tests/e2e/log_filter.py --self-test      # standard library only: no Docker, no network
"""
import ast
import os
import re
import subprocess
import sys

WITHHELD = "(withheld: names a credential)"


_NAMES_A_CREDENTIAL = re.compile(r"token|secret|password|key=", re.IGNORECASE)


def filter_log_lines(text):
    # lines end at \n only, as in the shell filter (str.splitlines() would also break on \r, \v, \f and others)
    return "".join(WITHHELD + ("\n" if l.endswith("\n") else "") if _NAMES_A_CREDENTIAL.search(l) else l
                   for l in re.split(r"(?<=\n)", text or "") if l)


def tail_filtered(text, n):
    """The last n characters of text, for printing: filtered as whole lines, then cut. A line the cut lands inside is
    dropped, so no part of a line is printed without the whole line having been filtered."""
    f = filter_log_lines(text)
    if len(f) <= n:
        return f
    t = f[-n:]
    if f[-n - 1] != "\n":
        i = t.find("\n")
        t = t[i + 1:] if i >= 0 else ""
    return t


def _text(b):
    # bytes decoded without newline translation (a text-mode read turns a lone \r into \n, splitting a line before
    # filter_log_lines sees it), and without failing on bytes that aren't UTF-8
    return (b or b"").decode("utf-8", "replace")


def read_log(path):
    """A log file's text, for printing: every line kept whole."""
    with open(path, "rb") as f:
        return _text(f.read())


def run_captured(cmd, **kw):
    """subprocess.run with stdout and stderr captured, decoded as read_log() decodes a file."""
    r = subprocess.run(cmd, capture_output=True, **kw)
    r.stdout, r.stderr = _text(r.stdout), _text(r.stderr)
    return r


def run_checked(cmd, **kw):
    """run_captured(), for a step that must succeed: on a non-zero exit, its output is printed filtered and the run stops
    with CalledProcessError, as check=True would."""
    r = run_captured(cmd, **kw)
    if r.returncode:
        print(tail_filtered(r.stdout + r.stderr, 3000), flush=True)
        raise subprocess.CalledProcessError(r.returncode, cmd)
    return r


def unfiltered_prints(path):
    """Line numbers in run_e2e.py where unfiltered text may reach the log. It names at least these forms:
      - a subprocess.run or subprocess.Popen, spelled so, given neither capture_output nor both stdout= and stderr=
        (only that each keyword is given is checked), except a list command whose first three elements are the
        constants "docker", "run" and "-d": a detached run prints only the new container's id; docker's own messages (a
        pull, a failure) still print;
      - a call named run or Popen, however it was imported, whose list command names docker and logs, given neither
        capture_output nor stdout=;
      - a print() whose positional arguments, or a raise whose exception, hold anywhere inside them a process's
        .stdout/.stderr, a response's .text, a .read(), or a followed variable, outside a filter_log_lines() or
        tail_filtered() call;
      - a followed variable: one a plain `name = value` assigned from such text, from a followed variable, or from one
        of these sliced, combined with a binary operator (+, %, ...), put in an f-string, or with one of these methods
        called on it: strip, rstrip, lstrip, decode, replace, lower, upper, splitlines, split;
      - a filter_log_lines() or tail_filtered() call whose first argument holds a subscript (a cut before the filter);
      - a .read() in a print's positional arguments; a call given text= or universal_newlines= set to anything but a constant equal to
        False (such as 0) or None; and
        a call named run, Popen, check_output or run_captured given encoding= or errors= (each turns a lone \\r into
        \\n before the filter sees it).
    Other forms aren't guaranteed to be followed or named; for example, these aren't: a function's result kept in a
    variable (o = json.loads(r.text)), other methods (rsplit, partition, ...), +=, unpacking, := outside a print, a
    for loop's target, text stored in an attribute or a container, a function's arguments or return value, a print's
    keyword arguments (end=, sep=), a raise's from cause, sys.stdout.write, logging, warnings, assert, a response's
    .content, and, for capture, an aliased subprocess run that isn't a docker logs, an aliased docker logs given
    stdout= alone, capture_output=False or stderr=None written out (each counts as given), and a later flag that
    undoes -d (["docker", "run", "-d", "--detach=false", img] counts as detached).
    It also names some harmless forms, failing closed; for example: any expression in a print's positional arguments
    that holds such text (print(len(r.stdout))), and an index inside a filter call's first argument
    (filter_log_lines(d["log"])).
    read_log() and run_captured() keep a line whole."""
    tree = ast.parse(open(path, encoding="utf-8").read())
    found = []

    def name(f):
        return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""

    tainted = set()

    def unwrapped(node):
        """True if node reaches .stdout/.stderr/.text/.read(), or a variable assigned from one, without passing through a
        filter_log_lines() or tail_filtered() call."""
        if isinstance(node, ast.Call) and name(node.func) in ("filter_log_lines", "tail_filtered"):
            return False
        if isinstance(node, ast.Attribute) and node.attr in ("stdout", "stderr", "text"):
            return True
        if isinstance(node, ast.Name) and node.id in tainted:
            return True
        if isinstance(node, ast.Call) and name(node.func) == "read":
            return True
        return any(unwrapped(c) for c in ast.iter_child_nodes(node))

    def text_of(node):
        """True if node IS unfiltered text: .stdout/.stderr/.text, a .read(), a variable holding one, or such text
        sliced, combined with a binary operator, put in an f-string, or with one of the nine methods below called on
        it. A function's result (re.search(..., page.text)) isn't."""
        if isinstance(node, ast.Attribute) and node.attr in ("stdout", "stderr", "text"):
            return True
        if isinstance(node, ast.Name):
            return node.id in tainted
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return node.func.attr == "read" or (node.func.attr in ("strip", "rstrip", "lstrip", "decode", "replace", "lower",
                                                                    "upper", "splitlines", "split") and text_of(node.func.value))
        if isinstance(node, ast.Subscript):
            return text_of(node.value)
        if isinstance(node, ast.BinOp):
            return text_of(node.left) or text_of(node.right)
        if isinstance(node, ast.JoinedStr):
            return any(text_of(v.value) for v in node.values if isinstance(v, ast.FormattedValue))
        return False

    while True:                     # variables holding unfiltered text, through plain assignments
        before = len(tainted)
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and text_of(n.value):
                tainted.update(t.id for t in n.targets if isinstance(t, ast.Name))
        if len(tainted) == before:
            break
    for n in ast.walk(tree):
        if isinstance(n, ast.Raise) and n.exc is not None and unwrapped(n.exc):
            found.append(n.lineno)          # a traceback prints the exception's text
        if not isinstance(n, ast.Call):
            continue
        if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == "subprocess" \
                and n.func.attr in ("run", "Popen") and not ("capture_output" in {k.arg for k in n.keywords}
                                                          or {"stdout", "stderr"} <= {k.arg for k in n.keywords}):
            head = n.args[0].elts[:3] if n.args and isinstance(n.args[0], ast.List) else []
            if [e.value if isinstance(e, ast.Constant) else None for e in head] != ["docker", "run", "-d"]:
                found.append(n.lineno)      # its output goes straight to the log
        if name(n.func) in ("run", "Popen") and n.args and isinstance(n.args[0], ast.List):
            words = [e.value for e in n.args[0].elts if isinstance(e, ast.Constant)]
            kws = {k.arg for k in n.keywords}
            if "docker" in words and "logs" in words and not ({"capture_output", "stdout"} & kws):
                found.append(n.lineno)
        if name(n.func) == "print" and any(unwrapped(a) for a in n.args):
            found.append(n.lineno)
        if name(n.func) in ("filter_log_lines", "tail_filtered") and n.args and any(isinstance(x, ast.Subscript) for x in ast.walk(n.args[0])):
            found.append(n.lineno)          # cut before it is filtered: a cut inside a line hides its credential word
        if name(n.func) == "print" and any(isinstance(x, ast.Call) and name(x.func) == "read" for a in n.args for x in ast.walk(a)):
            found.append(n.lineno)          # a text-mode read turns a lone \r into \n: use read_log()
        if any(k.arg in ("text", "universal_newlines") and not (isinstance(k.value, ast.Constant) and k.value.value in (False, None))
               for k in n.keywords) or (name(n.func) in ("run", "Popen", "check_output", "run_captured")
                                         and any(k.arg in ("encoding", "errors") for k in n.keywords)):
            found.append(n.lineno)          # a capture that turns a lone \r into \n: use run_captured()
    return sorted(set(found))


def self_test():
    f = 0
    def st(what, got, want):
        nonlocal f
        ok = got == want
        f += not ok
        print(("PASS" if ok else "FAIL") + " self-test: " + what + ("" if ok else " (got %r, want %r)" % (got, want)))
    st("a plain line is printed as it is", filter_log_lines("keycloak started in 9s\n"), "keycloak started in 9s\n")
    st("a line naming a token is withheld", filter_log_lines("grant token abc\n"), WITHHELD + "\n")
    st("Secret, any case, is withheld", filter_log_lines("client Secret: x\n"), WITHHELD + "\n")
    st("PASSWORD, any case, is withheld", filter_log_lines("KC_BOOTSTRAP_ADMIN_PASSWORD=x\n"), WITHHELD + "\n")
    st("key= is withheld", filter_log_lines("api key=x\n"), WITHHELD + "\n")
    st("\"keys\" without = is printed as it is", filter_log_lines("two keys here\n"), "two keys here\n")
    st("only the naming line of several is withheld", filter_log_lines("a\nsecret b\nc"), "a\n" + WITHHELD + "\nc")
    seps = ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]
    st("a line is split on \\n only: \\r and the other separators keep it whole, so it's withheld whole",
       [filter_log_lines("password:" + c + "VALUE\n") for c in seps], [WITHHELD + "\n"] * len(seps))
    app = "x\nclient_secret=VALUE-0123456789\n" + "ok line\n"
    cut = len(app) - app.index("ret=VALUE")      # a cut that lands inside "client_secret"
    got = tail_filtered(app, cut)
    st("a tail is filtered before it's cut, and a partial first line is dropped", (("VALUE" in got), got), (False, "ok line\n"))
    st("a whole line inside the tail that names a credential is withheld", tail_filtered("a\nsecret b\nok\n", 100),
       "a\n" + WITHHELD + "\nok\n")
    import tempfile
    with tempfile.NamedTemporaryFile("wb", suffix=".log", delete=False) as t:
        t.write(b"start\npassword:\rVALUE\n")
    try:
        st("a log file line holding a lone \\r is withheld whole, read through read_log()", tail_filtered(read_log(t.name), 3000),
           "start\n" + WITHHELD + "\n")
    finally:
        os.unlink(t.name)
    w = [sys.executable, "-I", "-c", "import sys; sys.stdout.buffer.write(sys.argv[1].encode('latin-1'))"]
    r = run_captured(w + ["password:\rVALUE\n"])
    st("a captured line holding a lone \\r is withheld whole, captured through run_captured()", filter_log_lines(r.stdout + r.stderr),
       WITHHELD + "\n")
    try:
        got = run_captured(w + ["\xff ok\n"]).stdout
    except UnicodeDecodeError as e:
        got = "UnicodeDecodeError"
    st("captured bytes that aren't UTF-8 are replaced, not an error", got, "\ufffd ok\n")
    here = os.path.dirname(os.path.abspath(__file__))
    st("run_e2e.py prints container, tool and app output only through the filter",
       unfiltered_prints(os.path.join(here, "run_e2e.py")), [])
    # the guard itself, on a fixture: each unfiltered form is named, each captured or filtered one is not
    fx = (
        'import subprocess\n'
        'subprocess.run(["docker", "logs", "--tail", "60", "c"])\n'                                   # 2: not captured
        'r = subprocess.run(["docker", "logs", "c"], capture_output=True, text=True)\n'
        'print(r.stdout + r.stderr)\n'                                                                # 4: unfiltered
        'print(filter_log_lines(r.stdout + r.stderr))\n'
        'f = open("x")\n'
        'print("log: " + f.read()[-3000:])\n'                                                          # 7: unfiltered
        'print("log: " + filter_log_lines(f.read())[-3000:])\n'                                       # filtered, then cut
        'print("== a heading", flush=True)\n'
        'print(r.stderr)\n'                                                                           # 10: unfiltered
        'print(filter_log_lines(f.read()[-3000:]))\n'                                                  # 11: cut first
        'r = run_captured(["docker", "logs", "c"])\n'
        'print(filter_log_lines(r.stdout + r.stderr))\n'
        'print(tail_filtered(read_log("x")[-6000:], 3000))\n'                                         # 14: cut first
        'print(tail_filtered(read_log("x"), 3000))\n'
        'subprocess.run(["t"], capture_output=True, universal_newlines=True)\n'                       # 16: \\r -> \\n
        'run_captured(["t"], text=True)\n'                                                            # 17: \\r -> \\n
    )
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as t:
        t.write(fx)
    try:
        st("the guard names an uncaptured docker logs, unfiltered prints, cut-first filters and newline-translating reads, and nothing else", unfiltered_prints(t.name), [2, 3, 4, 7, 8, 10, 11, 14, 16, 17])
    finally:
        os.unlink(t.name)
    # ... and the forms it doesn't know yet: a text-mode capture written any other way, a read or a capture followed
    # through a variable to a print or a raise, a response's text, and a run whose output isn't captured
    fx2 = (
        'import subprocess\n'
        'subprocess.run(["t"], capture_output=True, universal_newlines=1)\n'                          # 2
        'run_captured(["t"], encoding="utf-8")\n'                                                     # 3
        'run_captured(["t"], errors="replace")\n'                                                     # 4
        'run_captured(["t"], text=1)\n'                                                               # 5
        'run_captured(["t"], text=False)\n'
        'x = open("x").read()\n'
        'print(x)\n'                                                                                 # 8
        'r = run_captured(["t"]); out = r.stdout\n'
        'print("out: " + out)\n'                                                                     # 10
        'print(filter_log_lines(out))\n'
        'raise RuntimeError("bad %s" % r.stderr)\n'                                                  # 12
        'raise RuntimeError("HTTP %s %s" % (resp.status_code, resp.text[:300]))\n'                   # 13
        'print(resp.text)\n'                                                                         # 14
        'subprocess.run(["go", "build"], check=True)\n'                                              # 15
        'subprocess.run(["docker", "run", "-d", "x"], check=True)\n'
        'subprocess.run(["t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n'
        'subprocess.Popen(["t"])\n'                                                                  # 18
        'raise RuntimeError(filter_log_lines(resp.text)[:300])\n'
        'm = re.search("x", resp.text)\n'
        'print("matched: %s" % bool(m))\n'                                                        # a function's result
    )
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as t:
        t.write(fx2)
    try:
        st("the guard names other text-mode captures, reads and captures reaching a print or raise through a variable, "
           "a response's text, and uncaptured runs, and nothing filtered, -d or sent to DEVNULL", unfiltered_prints(t.name),
           [2, 3, 4, 5, 8, 10, 12, 13, 14, 15, 18])
    finally:
        os.unlink(t.name)
    # ... and a run that sends only one stream away or into a file: the other still prints
    fx3 = (
        'import subprocess\n'
        'subprocess.run(["t"], stdout=subprocess.DEVNULL)\n'                                        # 2
        'subprocess.run(["t"], stderr=subprocess.DEVNULL)\n'                                        # 3
        'subprocess.Popen(["t"], stdout=log)\n'                                                     # 4
        'subprocess.run(["t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n'
        'subprocess.Popen(["t"], stdout=log, stderr=subprocess.STDOUT)\n'
        'subprocess.run(["t"], capture_output=True)\n'
    )
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as t:
        t.write(fx3)
    try:
        st("the guard names a run that sends only one of stdout and stderr away, and not one that sends both",
           unfiltered_prints(t.name), [2, 3, 4])
    finally:
        os.unlink(t.name)
    # ... and a docker run whose -d isn't its own option: given after the image, it belongs to the container's command
    # and the run stays attached; a non-constant element before docker hides the command's start
    fx4 = (
        'import subprocess\n'
        'subprocess.run(["docker", "run", img, "-d"])\n'                                           # 2
        'subprocess.run([cmd, "docker", "run", "-d", img])\n'                                      # 3
        'subprocess.run(["docker", "run", "-d", img])\n'
        'subprocess.run(["docker", "run", "-d", "--name", name, img])\n'
    )
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as t:
        t.write(fx4)
    try:
        st("the guard exempts a docker run only when its command starts docker, run, -d",
           unfiltered_prints(t.name), [2, 3])
    finally:
        os.unlink(t.name)
    # a step that must succeed: a failure stops the run, and its output is printed only filtered
    import contextlib, io
    out, got = io.StringIO(), None
    with contextlib.redirect_stdout(out):
        try:
            run_checked([sys.executable, "-I", "-c", "import sys; print('client_secret=VALUE'); sys.exit(3)"])
        except subprocess.CalledProcessError as e:
            got = e.returncode
    st("run_checked: a failing step stops the run (CalledProcessError, its exit status) and prints its output filtered",
       (got, "VALUE" in out.getvalue(), WITHHELD in out.getvalue()), (3, False, True))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        r = run_checked([sys.executable, "-I", "-c", "print('built')"])
    st("run_checked: a step that succeeds returns its result and prints nothing", (r.returncode, r.stdout, out.getvalue()),
       (0, "built\n", ""))
    print(("FAIL self-test: %d of 20" % f) if f else "PASS self-test: 20/20")
    return 1 if f else 0


if __name__ == "__main__" and "--self-test" in sys.argv[1:]:
    sys.exit(self_test())
