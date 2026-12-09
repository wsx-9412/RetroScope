#!/usr/bin/env python3
"""Resolve a fork from the first dynamic call-trace gap.

Inputs:
  --trace-json  the raw lcs_trace JSON (trace_A/trace_B/gaps)
  --target-log  target run log (for the first error message)
  --source-dir  target source tree
  --output      output JSON

The resolver does NOT use a hard-coded CVE line.  It finds the first call-trace
gap, reconstructs the last common function, takes the target's first differing
callee, reads the first target error message, maps that message to a line in
the source tree, and returns the nearest enclosing condition as the fork.
"""
import argparse, json, os, re, sys
from pathlib import Path

def load_trace(p):
    d=json.load(open(p))
    return (d.get('trace_A') or [], d.get('trace_B') or [],
            d.get('gaps') or [], d.get('divergence') or {},
            (d.get('stderr_B') or '') + '\n' + (d.get('stdout_B') or ''))

def _range_distance(idx, rng):
    lo, hi = rng
    if lo <= idx < hi:
        return 0
    return min(abs(idx - lo), abs(idx - hi))

def _is_diagnostic_callee(name):
    if not name:
        return False
    low = name.lower()
    return bool(re.search(r'(^|_)(warn|error|fail|abort|assert|message|msg)($|_)',
                          low)) or low in {'warn', 'error', 'opj_event_msg'}

def select_gap(a, b, gaps, divergence):
    """Choose the call-trace gap for the fork resolver.

    Historically the first target-side gap was used.  That is still the
    default, because many successful OpenJPEG/libtiff forks are found there.
    A gap very early in the trace can, however, be an unrelated helper
    difference (e.g. choosing a 32/64-bit section-header helper) hundreds of
    calls before the actual divergence.  Only in that case, prefer the
    nearest later gap whose target callee is a diagnostic (warn/error/...).
    """
    historical = first_gap(a, b, gaps)
    a_idx = divergence.get('trace_a_index')
    b_idx = divergence.get('trace_b_index')
    if historical is None or a_idx is None or b_idx is None:
        return historical
    hbr = historical.get('b_range') or []
    har = historical.get('a_range') or []
    if len(hbr) < 2 or len(har) < 2:
        return historical
    # Keep the historical choice when it is already close to the
    # divergence point.  The 64-event guard is deliberately conservative;
    # the wrong 32-bit-binutils helper was >120 events early.
    hist_dist = (_range_distance(a_idx, har) + _range_distance(b_idx, hbr))
    if hist_dist <= 64:
        return historical
    candidates = []
    for g in gaps:
        ar = g.get('a_range') or []
        br = g.get('b_range') or []
        if len(ar) < 2 or len(br) < 2 or br[0] == br[1]:
            continue
        next_name = None
        if br[0] < len(b):
            next_name = b[br[0]].get('name')
        if not _is_diagnostic_callee(next_name):
            continue
        score = _range_distance(a_idx, ar) + _range_distance(b_idx, br)
        candidates.append((score, br[0], ar[0], g))
    if not candidates:
        return historical
    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    return candidates[0][3]

def first_gap(a,b,gaps):
    # Prefer a gap with target-side events: an empty B side is usually a
    # reference-only feature (e.g. a thread-pool setup) and gives the
    # resolver no target callee to anchor on.  Fall back to the first
    # one-sided gap only when no target-side gap exists.
    fallback=None
    for g in gaps:
        ar=g.get('a_range') or []; br=g.get('b_range') or []
        if not ar or not br: continue
        # skip empty/zero-length gaps where both sides are empty
        if ar[0]==ar[1] and br[0]==br[1]: continue
        if fallback is None:
            fallback=g
        if br[0] != br[1]:
            return g
    return fallback

def path_of(trace, idx):
    if 0 <= idx < len(trace):
        return trace[idx].get('path') or []
    if trace:
        return trace[-1].get('path') or []
    return []

def _message_tokens(text):
    text = re.sub(r'\b0x[0-9a-fA-F]+\b', ' ', text)
    text = re.sub(r'\b\d+\b', ' ', text)
    return [w for w in re.findall(r'[A-Za-z_]{3,}', text.lower())]

def _function_ranges(files, func):
    """Return (file, first_line, last_line) ranges for definitions of func."""
    ranges = []
    pat = re.compile(r'\b' + re.escape(func) + r'\s*\(')
    for f in files:
        try:
            lines = f.read_text(errors='replace').splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines):
            if not pat.search(line):
                continue
            brace = None
            for j in range(i, min(len(lines), i + 12)):
                if '{' in lines[j]:
                    brace = j
                    break
            if brace is None:
                continue
            depth = 0
            end = None
            for j in range(brace, len(lines)):
                depth += lines[j].count('{') - lines[j].count('}')
                if depth <= 0:
                    end = j
                    break
            if end is not None:
                ranges.append((f, i + 1, end + 1))
    return ranges

def fuzzy_source_message(msgs, src_root, max_results=5000, focus_func=None):
    """Map dynamically formatted diagnostics to their source format string.

    Dynamic values make exact matching useless (e.g. "Section  is too small
    for 208 slots" vs "Section %s is too small for %u slots").  Compare
    normalized word sets instead, and return the nearest preceding control
    statement for the best matching source line.  Restrict the search to the
    file that defines FOCUS_FUNC when possible; this avoids unrelated
    diagnostics with common English words in other programs.
    """
    best = None
    seen = 0
    all_files = list(src_root.rglob('*.c'))
    files = all_files
    if focus_func:
        focus_files = []
        pat = re.compile(r'\b' + re.escape(focus_func) + r'\s*\(')
        for f in all_files:
            try:
                if pat.search(f.read_text(errors='replace')):
                    focus_files.append(f)
            except OSError:
                pass
        if focus_files:
            files = focus_files
    func_ranges = _function_ranges(files, focus_func) if focus_func else []
    for msg in msgs:
        mt = set(_message_tokens(msg))
        if len(mt) < 3:
            continue
        for f in files:
            try:
                lines = f.read_text(errors='replace').splitlines()
            except OSError:
                continue
            for i, line in enumerate(lines, 1):
                if '"' not in line:
                    continue
                if func_ranges:
                    inside = any(f == fobj and start <= i <= end
                                 for fobj, start, end in func_ranges)
                    if not inside:
                        continue
                seen += 1
                if seen > max_results:
                    return best
                lt = set(_message_tokens(line))
                overlap = len(mt & lt)
                # Require a distinctive phrase; numbers and format
                # placeholders have already been normalized away.
                if overlap < 3:
                    continue
                score = overlap
                if best is None or score > best[0]:
                    fork_line = i
                    for j in range(i - 1, max(0, i - 15), -1):
                        if re.search(r'\b(if|switch|return)\b', lines[j - 1]):
                            fork_line = j
                            break
                    best = (score, str(f), fork_line, i, msg,
                            lines[fork_line - 1].strip())
    return best

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--trace-json',required=True)
    ap.add_argument('--target-log',required=True)
    ap.add_argument('--source-dir',required=True)
    ap.add_argument('--output',required=True)
    a=ap.parse_args()
    trace_a,trace_b,gaps,divergence,trace_target_output=load_trace(a.trace_json)
    g=select_gap(trace_a,trace_b,gaps,divergence)
    if not g:
        print('NO_GAP'); return 2
    ar=g['a_range']; br=g['b_range']
    # last common call path just before the gap
    ai=max(0,min(ar[0],len(trace_a))-1)
    bi=max(0,min(br[0],len(trace_b))-1)
    pa=path_of(trace_a,ai); pb=path_of(trace_b,bi)
    common=[]
    for x,y in zip(pa,pb):
        if x==y: common.append(x)
        else: break
    if not common:
        print('NO_COMMON_PATH'); return 3
    func=common[-1]
    # target's first differing callee (if any).  The owner of the fork is
    # the parent of that callee, not necessarily the deepest common call.
    tgt_next=None
    if br[0] < len(trace_b):
        tgt_next=trace_b[br[0]].get('name')
        tpath=path_of(trace_b, br[0])
        if len(tpath) >= 2:
            func=tpath[-2]
    log=Path(a.target_log).read_text(errors='replace')
    # The pipeline log often contains trace/source dumps but not the target's
    # own stderr.  lcs_trace now embeds stderr_B/stdout_B in the trace JSON;
    # use it as a diagnostic source, without changing the existing CLI.
    if trace_target_output.strip():
        log = log + '\n' + trace_target_output
    # choose a target-side error message near the first gap / first error
    msgs=[]
    # Generic wrapper messages ("failed to encode image") name an outer
    # command, not the library guard.  They must not win over the specific
    # terminal error (e.g. "Number of resolutions is too high ...") when
    # both match a source guard.
    _generic = (
        'failed to encode image', 'failed to decode image',
        'failed to encode', 'failed to decode',
        'unable to load image', 'unable to load source image',
    )
    for line in log.splitlines():
        if re.search(r'\b(ERROR|Error|error|Warning|warning|Unsupported|unknown|Unknown|Failed|failed)\b',line):
            s=line.strip()
            s=re.sub(r'^.*?\[ERROR\]\s*','',s)
            s=re.sub(r'^.*?ERROR:\s*','',s)
            s=re.sub(r'^.*?Warning:\s*','',s)
            if s.lower().startswith(_generic):
                continue
            if s.startswith('[!]'):
                continue
            # LCS/trace/source dumps also contain words like "error" (e.g.
            # the function name error()); they are not program diagnostics.
            if ('->' in s or s.startswith(('MATCH','GAP','[time]','#', '[level'))
                    or re.match(r'^[AB]\[', s)):
                continue
            if len(s)>=8 and s not in msgs:
                msgs.append(s)
            if len(msgs)>=200: break
    # map message text to source line
    src_root=Path(a.source_dir)
    found=None
    for msg in msgs:
        # use a distinctive prefix; strip trailing punctuation/newline
        needle=msg.strip().rstrip('。.;')
        if len(needle)>80: needle=needle[:80]
        if len(needle)<8: continue
        for f in src_root.rglob('*.c'):
            try:
                lines=f.read_text(errors='replace').splitlines()
            except OSError:
                continue
            for i,l in enumerate(lines,1):
                if needle.lower() in l.lower():
                    # nearest preceding control/return line
                    fork_line=i
                    for j in range(i-1,max(0,i-10),-1):
                        if re.search(r'\b(if|switch|return)\b',lines[j-1]):
                            fork_line=j; break
                    found=(str(f),fork_line,i,msg,lines[fork_line-1].strip())
                    break
            if found: break
        if found: break
    if not found:
        _fuzzy = fuzzy_source_message(msgs, src_root, focus_func=func)
        if _fuzzy is not None:
            found = (_fuzzy[1], _fuzzy[2], _fuzzy[3], _fuzzy[4], _fuzzy[5])
    if not found:
        # Fallback: use a function on the common path and the first callee
        # seen on the target side of the gap.  The deepest common function
        # is not always the guard owner (the error helper may be on top of
        # the stack), so try ancestors from deepest to shallowest.  This
        # keeps the resolver independent of a particular target version.
        import re as _re
        gap_names = []
        for i in range(br[0], min(br[1], len(trace_b))):
            n = trace_b[i].get('name')
            if n and n not in gap_names:
                gap_names.append(n)
        callees = ([tgt_next] if tgt_next else []) + gap_names
        func_tries = []
        for x in reversed(common):
            if x not in func_tries:
                func_tries.append(x)
        for func_try in func_tries:
            pat_def = _re.compile(r'\b' + _re.escape(func_try) + r'\s*\(')
            for callee in callees:
                if not callee or callee == func_try:
                    continue
                for f in src_root.rglob('*.c'):
                    try:
                        lines=f.read_text(errors='replace').splitlines()
                    except OSError:
                        continue
                    for i,line in enumerate(lines):
                        if not pat_def.search(line): continue
                        b=None
                        for j in range(i,min(len(lines),i+8)):
                            if '{' in lines[j]: b=j; break
                        if b is None: continue
                        depth=0; end=None
                        for j in range(b,len(lines)):
                            depth += lines[j].count('{')-lines[j].count('}')
                            if depth<=0: end=j; break
                        if end is None: continue
                        body='\n'.join(lines[b:end+1])
                        m=_re.search(r'\b'+_re.escape(callee)+r'\s*\(',body)
                        if not m: continue
                        call_idx=b+body[:m.start()].count('\n')
                        fork_idx=call_idx
                        for j in range(call_idx,max(b,call_idx-12),-1):
                            if _re.search(r'\b(if|switch)\b',lines[j]):
                                fork_idx=j; break
                        found=(str(f),fork_idx+1,call_idx+1,callee,lines[fork_idx].strip())
                        func = func_try
                        break
                    if found: break
                if found: break
            if found: break

    stmt=found[4] if found else ''
    vars_=[]
    for m in re.finditer(r'[A-Za-z_]\w*(?:->[A-Za-z_]\w*)+|[A-Za-z_]\w*', stmt):
        v=m.group(0)
        if v not in vars_ and v not in {'if','switch','return'}:
            vars_.append(v)
    out={
      'fork_function':func,
      'target_first_gap_callee':tgt_next,
      'gap_a':ar,'gap_b':br,
      'common_path':common,
      'error_messages':msgs[:5],
      'fork_file':found[0] if found else None,
      'fork_line':found[1] if found else None,
      'message_line':found[2] if found else None,
      'matched_message':found[3] if found else None,
      'fork_statement':stmt,
      'fork_variables':vars_[:8],
      'confidence':'high' if found else 'medium',
    }
    Path(a.output).write_text(json.dumps(out,indent=1))
    print(json.dumps(out,indent=1))
    return 0 if found else 4
if __name__=='__main__': sys.exit(main())
