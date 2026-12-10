"""Exact rank-model probabilities P(delta = k) for the syndrome defect (B = r d = 72 rows, n columns,
iid uniform binary B x n matrix; delta = B - rank), as in the hardening-10A model. Prints log2 values."""
from fractions import Fraction
from math import log2
def tail(n, B=72):
    T = [Fraction(1)]
    for s in range(B):
        T.append(T[-1] * (2**n - 2**s) * (2**B - 2**s) / (2**s * (2**(s + 1) - 1)))
    total = Fraction(2) ** (n * B)
    assert sum(T) == total
    return {k: T[B - k] / total for k in range(0, 6)}
def lg(x): return log2(x.numerator) - log2(x.denominator)
for name, n in [("RR-ILRPC-103-97", 103), ("RR-ILRPC-97-89", 97)]:
    p = tail(n)
    print(name, " ".join(f"P(delta={k})=2^{lg(p[k]):.2f}" for k in range(1, 5)),
          f"P(delta>=4)=2^{lg(1 - sum(p[k] for k in range(4))):.2f}", f"P(delta>=3)=2^{lg(1 - sum(p[k] for k in range(3))):.2f}",
          f"P(delta>=2)=2^{lg(1 - sum(p[k] for k in range(2))):.2f}")
