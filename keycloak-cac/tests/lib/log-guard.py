"""Names places in these test scripts (keycloak-cac/tests/*.sh) where container text reaches the job's output without
filter_log_lines, in at least the forms listed here; other forms aren't guaranteed to be named, and some harmless ones
are. It reads no other file.
Container text is what `docker logs` / `$ENGINE logs` return, what `docker run` / `$ENGINE run` prints (except a run
whose first option is -d, which prints only the new container's id), and what a captured `docker exec` / `$ENGINE exec`
returns (directly, or through a function in the same script whose body runs one, such as a health sample). It reaches
output when it is
  - printed directly: a pipeline that is not inside a $( ) and does not end in a test or a count;
  - substituted into printed text: inside a $( ) that is not a here-string feeding a test, a boolean (… echo 1 || echo 0)
    or a count (grep -c, wc -l);
  - captured into a variable (or copied whole into another, X="$Y") whose value is later printed the same way.
A log read or a run that is not captured is judged as printed directly; an exec that is not captured prints that
command's own output, which these scripts redirect or which is empty, and is not judged. A redirect makes output
quiet only when both streams go to /dev/null or to a file under $T: &> X, > X 2>&1 (in that order), or > X 2> Y. A
redirect of one stream alone leaves the other printed (docker logs replays the container's stderr; an attached docker
run passes it through). A log read or a run (not a detached one) is also named when nothing says where its stderr goes
before its first pipe: 2>&1, 2> to /dev/null or a file under $T, or &>. So the stderr of one whose stdout goes into a
test, a count, the filter or a capture is judged too. Whether a function's docker exec reads container text is decided
by its stdout alone. A command continued
with a trailing backslash, and a capture whose $( ) spans several lines, are read as one line, numbered by its first.
Text that is cut before it is filtered counts as not filtered: the cut can remove a line's credential word and keep the
value before it. filter_then_cut filters, then cuts. The cuts it lists: `cut` with -c as its first option; `head` with
-c (-c 90 or -c90) or --bytes as its first option; `${VAR:0:N}` and `${VAR::N}`; a `%.Ns` (flags and width allowed) in a
format given straight after `printf`; and a variable that holds a cut of container text.
Prints file:line for each one that does not pass through filter_log_lines (or filter_then_cut)."""
import re, sys, glob, os
LOGS = re.compile(r'(?:\bdocker|\$ENGINE)\s+logs\b')
EXEC = re.compile(r'(?:\bdocker|\$ENGINE)\s+exec\b')
RUN = re.compile(r'(?:\bdocker|\$ENGINE)\s+run\b(?!\s+-d\b)')
FILTERS = ("filter_log_lines", "filter_then_cut")
CUT = re.compile(r'\bcut\s+-c|\bhead\s+(?:-c|--bytes)|\$\{[A-Za-z_][A-Za-z0-9_]*::?[0-9]|\bprintf\s+(?:"[^"]*|\'[^\']*)%[-+ #0]*[0-9]*\.[0-9]+s')
def filtered(t):
    """t passes through a filter, and isn't cut before the filter reads it"""
    i = min([t.find(f) for f in FILTERS if f in t], default=-1)
    return i >= 0 and not CUT.search(t[:i])
QUIET = re.compile(r'\|\s*(grep\s+-[a-zA-Z]*[qc]|wc\s+-l|ready_before_refresh)\b|(?<![0-9])(?:&>\s*%s|1?>\s*%s\s+2>&1|1?>\s*%s\s+2>\s*%s)' % ((r'(?:/dev/null|"?\$T\b\S*)',) * 4))   # both streams sent away
STDERR = re.compile(r'2>&1|(?<![0-9])2>\s*(?:/dev/null|"?\$T\b)|&>')   # where a log read's or a run's stderr goes
def subs(s):
    """(start, end, body) of every $( ) in s, innermost included; end is the index of its closing paren"""
    out, stack, i = [], [], 0
    while i < len(s):
        if s.startswith('$(', i): stack.append(i); i += 2; continue
        c = s[i]
        if c == '(' : stack.append(-1)
        elif c == ')' and stack:
            st = stack.pop()
            if st >= 0: out.append((st, i, s[st + 2:i]))
        i += 1
    return out
def open_subs(s):
    """True if s leaves a $( ) open"""
    depth = []
    i = 0
    while i < len(s):
        if s.startswith('$(', i): depth.append(1); i += 2; continue
        if s[i] == '(': depth.append(0)
        elif s[i] == ')' and depth: depth.pop()
        i += 1
    return any(depth)
def logical_lines(lines, src):
    """(first line number, text): a line continued with a trailing backslash, or one with container text that leaves a
    $( ) or a single-quoted string open, is joined with the lines after it (at most 30)"""
    out, n = [], 0
    while n < len(lines):
        first, text, k = n + 1, lines[n], 0
        while n + 1 < len(lines) and k < 30 and (text.rstrip().endswith('\\') or (src.search(text) and (open_subs(text) or text.count("'") % 2))):
            text = (text.rstrip()[:-1] if text.rstrip().endswith('\\') else text) + ' ' + lines[n + 1].strip()
            n += 1; k += 1
        out.append((first, text)); n += 1
    return out
def quiet_sub(s, st, en, body):
    b = body.rstrip()
    if re.search(r'echo 1 \|\| echo 0$', b): return True                              # a boolean
    if re.search(r'(grep\s+-[a-zA-Z]*c\b[^|]*|wc\s+-l[^|]*|tr -d [^|]*)(\|\|\s*true)?$', b) and QUIET.search(body + ' '): return True   # a count
    if s[max(0, st - 4):st].endswith('<<<"'): return True                                # a here-string: read by the command before it
    return False
def enclosing(subl, pos):
    c = [x for x in subl if x[0] < pos < x[1]]
    return sorted(c, key=lambda x: x[1] - x[0])
def source_functions(lines):
    """names of functions whose body reads container text (a log read or an exec whose output is not redirected)"""
    found, cur = set(), None
    for line in lines:
        m = re.match(r'\s*([A-Za-z_][A-Za-z0-9_]*)\(\)\s*\{', line)
        if m: cur = m.group(1)
        if cur and (LOGS.search(line) or (EXEC.search(line) and not re.search(r'(?<![0-9])[1&]?>\s*(?:/dev/null|"?\$T\b)', line))): found.add(cur)   # stdout sent away
        if cur and re.match(r'\s*\}', line) or (m and line.rstrip().endswith('}')): cur = None
    return found
def check_file(path):
    bad, raw, cut = [], set(), set()
    lines = open(path, encoding="utf-8").read().split("\n")
    fns = source_functions(lines)
    SRC = re.compile(LOGS.pattern + '|' + RUN.pattern + '|' + EXEC.pattern + ('|\\$\\((?:%s)\\)' % '|'.join(sorted(fns)) if fns else ''))
    for n, line in logical_lines(lines, SRC):
        s = line.split(' #')[0] if not line.lstrip().startswith('#') else ''
        if not s.strip(): continue
        sl = subs(s)
        # captures: NAME=$( … logs … ) holding text (not a count)
        for m in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]*)=\$\(', s):
            st = m.end() - 2; body = next((b for a, e, b in sl if a == st), "")
            if (SRC.search(body) or SRC.search('$(' + body + ')')) and not quiet_sub(s, st, 0, body) and 'filter_log_lines' not in body: raw.add(m.group(1))
            else: raw.discard(m.group(1))                                                   # reassigned from something else
        for m in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]*)="?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?"?(?=[;\s]|$)', s):   # X="$Y": a whole copy
            if m.group(2) in raw: raw.add(m.group(1))
        for m in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]*)="?\$\{([A-Za-z_][A-Za-z0-9_]*)::?[0-9]', s):   # X=${Y:0:N}: a cut copy
            if m.group(2) in raw: raw.add(m.group(1)); cut.add(m.group(1))
        for m in SRC.finditer(s):
            enc = enclosing(sl, m.start())
            if LOGS.match(s, m.start()) or RUN.match(s, m.start()):
                seg = re.split(r'(?<!\|)\|(?!\|)|&&|\|\||;|\)|\}', re.sub(r"'[^']*'|\$\{[^}]*\}", "w", s[m.start():]))[0]
                if not STDERR.search(seg): bad.append(n); continue                    # its stderr reaches the log unfiltered
            if not (LOGS.match(s, m.start()) or RUN.match(s, m.start())) and not enc: continue   # an exec not captured: not judged
            if s.startswith('$(', m.start()): enc = enclosing(sl, m.start() + 1)          # $(fn): judged by where it sits
            if not enc:
                rest = re.split(r'&&|\|\||;|\}', re.sub(r"'[^']*'|\$\{[^}]*\}", "w", s[m.start():]))[0]   # a quoted script, ${VAR}: one word
                if not QUIET.search(rest) and not filtered(rest): bad.append(n)
                continue
            inner = enc[0]
            if re.search(r'\b[A-Za-z_][A-Za-z0-9_]*=\$\($', s[:inner[0] + 2]): continue      # a capture: judged where it is printed
            if any(quiet_sub(s, a, e, b) for a, e, b in enc): continue
            if any(filtered(b) for a, e, b in enc): continue
            bad.append(n)
        for v in raw:
            for m in re.finditer(r'\$\{?%s\b' % v, s):
                if re.match(r'\b%s=' % v, s[m.start() + 1:]) : continue
                pre = s[:m.start()]
                if pre.endswith('<<<"'): continue
                if re.search(r'\b[A-Za-z_][A-Za-z0-9_]*="?$', pre) or re.search(r'\bcase\s+"?$', pre): continue   # copied or matched, not printed
                if re.search(r'\[\[?\s+(?:!\s+)?(?:-[a-zA-Z]\s+)?"?$', pre): continue          # tested ([ -z "$v" ]), not printed
                if re.match(r'\$\{?%s[^"]*"\s*\|\s*grep\s+-[a-zA-Z]*q' % v, s[m.start():]) : continue   # echo "$v" | grep -q
                enc = enclosing(sl, m.start())
                if any(quiet_sub(s, a, e, b) for a, e, b in enc): continue
                if v not in cut and any(filtered(b) for a, e, b in enc): continue     # a cut copy is cut, filtered or not
                bad.append(n)
    return sorted(set(bad))
if __name__ == "__main__":
    d = sys.argv[1]; found = []
    for p in sorted(glob.glob(os.path.join(d, "*.sh"))):
        found += ["./%s:%d" % (os.path.basename(p), n) for n in check_file(p)]
    print(" ".join(found))
