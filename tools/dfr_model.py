"""Two-event DFR model (syndrome defect beyond the repair depth OR closure surplus), exact rationals.
Assumes full product rank dim(FE) = rd = 72; product rank loss and repair failure are NOT counted.
p_S is a closure-surplus SURROGATE: the probability that d independent uniform U-dim subspaces of a V-dim
F_2 space (U = rd - r = 64, V = m - r) have a nonzero common vector, by Moebius inversion over the subspace
lattice (the real scaled spaces share F and E and are not independent):
  p_S = sum_{i>=1} (-1)^(i+1) 2^(i(i-1)/2) [U i]_2^d / [V i]_2^(d-1)."""
from fractions import Fraction
from math import log2
import importlib.util, sys
def gbin(n, k):
    num = den = 1
    for i in range(k):
        num *= 2**(n - i) - 1
        den *= 2**(i + 1) - 1
    return Fraction(num, den)
def p_S(m, r=8, d=9):
    U, V = r * d - r, m - r
    return sum((-1)**(i + 1) * Fraction(2**(i * (i - 1) // 2)) * gbin(U, i)**d / gbin(V, i)**(d - 1) for i in range(1, U + 1))
def tail(n, B=72):
    T = [Fraction(1)]
    for s in range(B):
        T.append(T[-1] * (2**n - 2**s) * (2**B - 2**s) / (2**s * (2**(s + 1) - 1)))
    tot = Fraction(2)**(n * B)
    return lambda k: sum(T[: B - k]) / tot  # P(delta > k)
lg = lambda x: log2(x.numerator) - log2(x.denominator)
for name, n, m in [("RR-ILRPC-103-97", 103, 97), ("RR-ILRPC-97-89", 97, 89)]:
    ps, t = p_S(m), tail(n)
    row = [f"{name}: p_S=2^{lg(ps):.3f}"]
    for k in (1, 2, 3):
        row.append(f"depth {k}: P(delta>{k})=2^{lg(t(k)):.3f}, union bound min(1, P+p_S)=2^{lg(min(Fraction(1), t(k) + ps)):.3f}")
    print("\n  ".join(row))
