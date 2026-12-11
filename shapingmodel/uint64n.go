package shapingmodel

import (
	"math/bits"
	"math/rand/v2"
)

// uint64n draws uniformly from [0, n), n > 0, by Lemire's multiply-and-reject
// over rng.Uint64(). Both ends of a scheduled connection must draw the same
// plan from the same seed, on whatever Go each was built with. The ChaCha8
// stream under rng is fixed by its specification (C2SP chacha8rand), but
// rand.Rand.Uint64N's reduction is not promised to stay the same across
// releases, so the reduction lives here. It is the one Go 1.22+ uses, so
// plans drawn with it match those drawn before it. On 32-bit systems Go
// computes it in 32-bit halves, to the same output, so this matches there
// too.
func uint64n(rng *rand.Rand, n uint64) uint64 {
	if n&(n-1) == 0 {
		return rng.Uint64() & (n - 1)
	}
	hi, lo := bits.Mul64(rng.Uint64(), n)
	if lo < n {
		thresh := -n % n
		for lo < thresh {
			hi, lo = bits.Mul64(rng.Uint64(), n)
		}
	}
	return hi
}
