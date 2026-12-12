# C1 Codec 4 Oracle

`tools/yka_c1_codec4.py` is the normative Python oracle for H1 codec id `4`.
The wire header is `BCD8(catalog_id) | 0x04 | CRC32-BE`; CRC32 covers
`ASCII("YSLZM-WIRE-H1") | prefix | payload`. All fields are MSB first. The
last byte is zero padded, and a decoder must canonical-reencode to exactly the
received wire.

Codec ids 0..3 are frozen. This document defines only codec4.

## Notation

`TB(x,N)` is truncated binary for `0 <= x < N`. `C(n,k)` is a binomial
coefficient. `comb-rank(n,k,S)` ranks the ascending `k`-subset `S` of
`0..n-1`; ranks are zero based. `hist-rank(q,r,H)` ranks a nonnegative,
`r`-cell histogram summing to `q`; its domain is `C(q+r-1,r-1)`.
`multi-rank(X,H)` ranks sequence `X` among permutations of multiset `H`.
Every combination, histogram, and multiset rank is rejected when outside its
declared domain.

`gamma(x)` is Elias gamma for positive safe integers up to
`9007199254740991`. A selector chooses its named compact representation on an
equal-length tie unless a rule below says otherwise.

## Payload Grammar

1. `width`: the frozen codec3 grammar: `0` for catalog default width, or `1 |
   width-MIN_WIDTH:11` for a non-default width.
2. `status`: let `P` be ordinary pools, `R` status symbols, and `U` the number
   actually used. Write `TB(U,min(P,R)+1)`, then
   `TB(comb-rank(R,U,used_statuses),C(R,U))`. For `P>0`, `U>=1`. Counts for
   those `U` symbols are positive. After the alphabet, selector `0` writes
   direct `U`-symbol truncated values; selector `1` subtracts one from every
   count, writes `hist-rank(P-U,U,...)` in `C(P-1,U-1)`, then writes the
   status-symbol `multi-rank`. Select the shorter representation, choosing
   direct on a tie. The ranked branch is an alphabet plus positive histogram,
   not a frozen R-symbol histogram.
3. `slot modes`: classify every ordinary pool as `NONE=0`, `ALL=1`,
   `MIXED=2`, or `NA=3` (`n=0`). For each nonempty, ordinal-ordered bucket of
   `n>0` pools sharing a decoded status `s`, write the 3-cell mode histogram
   rank in `C(q+2,2)` then its multiset rank. Empty status buckets write no
   bits. `NA` is never serialized as a mode.
4. `MIXED bodies`: for each occupied `n` bucket (`n>1`) of MIXED pools, in
   ascending `n`, write a histogram and multiset of `k-1` across `n-1` cells:
   `hist-rank(q,n-1,...)` in `C(q+n-2,n-2)`, then `multi-rank`. With `k` now
   known for each pool, write one selector and its subset: selector `0` is
   `TB(comb-rank(n,k,S),C(n,k))`, selector `1` is the `n` raw membership bits.
   Choose `0` when its rank length is less than or equal to `n`; raw is valid
   only when its popcount is exactly `k`. This is a per-pool actual-length
   decision; equal lengths freeze to compact.
5. `draw D`: write `D`. `D=0` means all ordinary draw counts are zero.
   `D=1` requires at least one positive draw. Pair ordinary ordinals as
   `(0,1),(2,3),...`; a pair has state `00,01,10,11`, with the high bit for
   the lower ordinal. Bucket pair ordinals by their ordered decoded slot-mode
   context `(mode_even,mode_odd)`, lexicographically by context and ordinal
   within a bucket. Each nonempty bucket writes a 4-cell histogram rank in
   `C(q+3,3)` followed by its multiset rank. An odd final ordinal writes its
   positive flag as one singleton bit. No draw count or semantic implication is
   encoded: mode context changes only the enumeration bucket.
6. `draw alphabet`: the `m` positive positions are known from step 5. Let
   `t` be the number of distinct positive values. Write `TB(t-1,m)`. Values
   are strictly ascending. Selector `B=0` writes first value and positive
   deltas with gamma; `B=1` writes `gamma(maximum)` then
   `TB(comb-rank(maximum-1,t-1,alphabet_without_max_minus_1),
   C(maximum-1,t-1))`. This bounded form intentionally holds the maximum and
   selects only the other `t-1` values; `C(maximum,t)` is not valid codec4
   syntax. Choose `B=1` when equal.
7. `draw anchors and overrides`: each nonzero pair has one anchor (leader for
   `10/11`, follower for `01`); a positive singleton is also an anchor. Its
   symbol sequence has selector `0` for direct symbols or selector `1` for a
   `t`-cell ordinary histogram rank in `C(a+t-1,t-1)` then a multiset rank.
   It selects the shorter representation, choosing direct on a tie. Zero
   anchor cells are valid, so a value used only by an override remains
   representable. For `11` pairs,
   write `TB(O,G+1)`, the `O`-subset rank among `G` eligible ordinal pairs,
   then one alphabet symbol per selected pair. Each override symbol must differ
   from its anchor; equal values are noncanonical and rejected.
8. `background`: two bits: `00 UNKNOWN` (rows absent), `01 ALL_ZERO`,
   `10 ALL_ONE`, or `11 MIXED`. MIXED writes selector `0` plus raw background
   bits, or selector `1` plus `TB(k-1,N-1)` and the `C(N,k)` subset rank.
   This selector chooses raw on a tie. MIXED may not decode to all zero or all
   one.
9. Zero padding to the next byte boundary.

The oracle retains H1/CRC validation, safe-integer and wire-size limits, strict
catalog validation, nonzero padding rejection, and canonical re-encoding.
`encode_with_ledger()` exposes the exact bit boundaries for authorized public
synthetic vectors; it never requires a capture fixture.
