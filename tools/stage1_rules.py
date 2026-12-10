"""Replay CT-3 stage-1 selection rules on dumped, truth-labelled hit multisets (delta = 3)."""
import sys
from collections import Counter
rules = {}
def rule(f): rules[f.__name__] = f; return f
@rule
def max_count(h):            # most frequent; ties -> first seen
    c = Counter(u for u, s, r in h); best = None
    for u, s, r in h:
        if best is None or c[u] > c[best]: best = u
    return best
@rule
def max_scans(h):            # vector seen in most distinct subsets
    sc = {}
    for u, s, r in h: sc.setdefault(u, set()).add(s)
    best = None
    for u, s, r in h:
        if best is None or len(sc[u]) > len(sc[best]): best = u
    return best
@rule
def closure_then_count(h):   # u with most pairs (v, u^v) also present, then count
    c = Counter(u for u, s, r in h); vs = list(c)
    def score(u): return (sum(1 for v in vs if v != u and (u ^ v) in c), c[u])
    best = None
    for u, s, r in h:
        if best is None or score(u) > score(best): best = u
    return best
@rule
def count_plus_closure(h):   # count + 2 * closure
    c = Counter(u for u, s, r in h); vs = list(c)
    def score(u): return c[u] + 2 * sum(1 for v in vs if v != u and (u ^ v) in c)
    best = None
    for u, s, r in h:
        if best is None or score(u) > score(best): best = u
    return best
tot = Counter(); none = 0; n = 0; hist = Counter()
for line in open(sys.argv[1]):
    h = [(int(a, 16), int(b), int(c)) for a, b, c in (t.split(':') for t in line.split())]
    real = {u: r for u, s, r in h}
    n += 1; hist[min(len(h), 30)] += 1
    if not h: none += 1; continue
    for name, f in rules.items():
        if not real[f(h)]: tot[name] += 1
print(f"trials={n} no_hits={none} mean_hits={sum(k*v for k,v in hist.items())/n:.2f}")
for name in rules: print(f"  {name:22s} false_choice={tot[name]}")
