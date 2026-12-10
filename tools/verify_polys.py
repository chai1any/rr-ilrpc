"""Verify every modulus used by RR-ILRPC v2 is irreducible over F_2, and that the
ring modulus stays irreducible over the coefficient field (gcd(n, m) = 1)."""
from math import gcd
from sympy import Poly, symbols, GF
X = symbols('X')
def poly(n, tap):
    return Poly(X**n + X**tap + 1, X, modulus=2)
def rabin(n, tap):
    # Independent Rabin test: X^(2^n) = X mod P and gcd(X^(2^(n/p)) - X, P) = 1 for prime p | n.
    P = poly(n, tap)
    def frob(k):
        r = Poly(X, X, modulus=2)
        for _ in range(k):
            r = (r * r).rem(P)
        return r
    if (frob(n) - Poly(X, X, modulus=2)).rem(P).is_zero is False:
        return False
    for p in [q for q in range(2, n + 1) if n % q == 0 and all(q % d for d in range(2, q))]:
        g = (frob(n // p) - Poly(X, X, modulus=2)).gcd(P)
        if g.degree() != 0:
            return False
    return True
cases = [("coefficient field F_2^97", 97, 6), ("coefficient field F_2^89", 89, 38),
         ("ring K, n=103", 103, 9), ("ring K, n=97", 97, 6)]
for name, n, tap in cases:
    print(f"{name}: X^{n}+X^{tap}+1 sympy.is_irreducible={poly(n, tap).is_irreducible} rabin={rabin(n, tap)}")
for n, m in [(103, 97), (97, 89)]:
    print(f"profile ({n},{m}): gcd(n,m)={gcd(n, m)} -> ring modulus irreducible over F_2^{m}: {gcd(n, m) == 1}")
