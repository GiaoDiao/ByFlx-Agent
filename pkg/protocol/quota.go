package protocol

import (
	"math"
	"math/bits"
)

const (
	QuotaBaseBPS = 10000
	QuotaMaxBPS  = 15000
)

// BillableBytes rounds payload plus overhead up to the next byte, saturating on overflow.
func BillableBytes(payload, overheadBPS uint64) uint64 {
	overheadBPS = max(QuotaBaseBPS, min(QuotaMaxBPS, overheadBPS))
	hi, lo := bits.Mul64(payload, overheadBPS)
	if hi >= QuotaBaseBPS {
		return math.MaxUint64
	}
	q, r := bits.Div64(hi, lo, QuotaBaseBPS)
	if r != 0 && q < math.MaxUint64 {
		q++
	}
	return q
}

// QuotaPayloadBytes returns the largest payload that fits in the billable budget.
func QuotaPayloadBytes(budget, overheadBPS uint64) uint64 {
	overheadBPS = max(QuotaBaseBPS, min(QuotaMaxBPS, overheadBPS))
	hi, lo := bits.Mul64(budget, QuotaBaseBPS)
	q, _ := bits.Div64(hi, lo, overheadBPS)
	return q
}
