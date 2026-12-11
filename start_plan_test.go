package twiddle

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/getlantern/twiddle/shapingmodel"
)

// startPlanDigest pins StartPlan over the shipped model, which deployed ends
// of a StartSchedule connection must agree on.
const startPlanDigest = "4afe97b0d395c65296a09a494946bf3b13f44bd4c5e312a68f0255fabd961ae7"

// TestStartPlanIsPinned fails when a change to the model, the sampler or the
// planner changes the records StartSchedule exchanges. Ends that have the
// change and ends that do not would then disagree on the connections whose
// seeds plan differently. Such a change needs a new wire version from every
// user of StartSchedule, not just a new digest here. It samples the seeds, so
// a change confined to plans none of them reach can slip past it.
func TestStartPlanIsPinned(t *testing.T) {
	m, err := shapingmodel.Default()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	for i := range 1024 {
		var seed [32]byte
		binary.LittleEndian.PutUint32(seed[:], uint32(i))
		plan, err := StartPlan(m, seed)
		if err != nil {
			t.Fatal(err)
		}
		binary.Write(h, binary.LittleEndian, int32(len(plan)))
		for _, r := range plan {
			binary.Write(h, binary.LittleEndian, int32(r))
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != startPlanDigest {
		t.Fatalf("StartPlan changed: digest %s, want %s", got, startPlanDigest)
	}
}

func TestStartPlanFailsWithoutAModel(t *testing.T) {
	var seed [32]byte
	if plan, err := StartPlan(nil, seed); err == nil {
		t.Fatalf("plan %v from a nil model", plan)
	}
	if plan, err := StartPlan(fixedModel{}, seed); err == nil {
		t.Fatalf("plan %v from a model that draws nothing", plan)
	}
}
