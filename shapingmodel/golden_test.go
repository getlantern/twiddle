package shapingmodel

import (
	"encoding/hex"
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"testing"
)

// golden is the builder's output for its tiny test profile (see
// cmd/shapingmodel), which keeps the writer and this reader in agreement.
const golden = "535a534d0102000100ff00000200c80055556480ffff00000000012c01000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000001000100010001000100010001000100010001000100010001" +
	"0001000100010001000100010001000100010001000100010001000100010001" +
	"0001000100010001000100010001000100010001000100010001000100010001" +
	"0001000100010001000100010001000100010001000100010001000100010001" +
	"0001000100010001000100010001000100010001000100010001000100010001" +
	"0001000100010001000100010001000100010001000100010001000100010001" +
	"0001000100010001000100010001000100010001000100010001000100010001" +
	"0001000100010001000100010001000100010001000100010001000100010001" +
	"0001000100010001000100010001000100010001000100010001000100010001" +
	"0001000100010001000100010001000100010001000200020064000100000078" +
	"00000000000100090305000000020000010001000080ffff01000001000100ff" +
	"ff01000080ffff01000100ffff"

func openFixture(t *testing.T, raw []byte) Model {
	t.Helper()
	packed, err := Pack(raw)
	if err != nil {
		t.Fatal(err)
	}
	model, err := Open(string(packed))
	if err != nil {
		t.Fatal(err)
	}
	return model
}

func TestGolden(t *testing.T) {
	raw, err := hex.DecodeString(golden)
	if err != nil {
		t.Fatal(err)
	}
	m := openFixture(t, raw)
	rng := mrand.New(mrand.NewChaCha8([32]byte{}))
	counts := map[string]int{}
	for range 4000 {
		s := m.Schedule(rng, 10, false)
		counts[fmt.Sprint(s)]++
	}
	if len(counts) != 2 || counts["[100 -777]"] < 2800 || counts["[100 -777]"] > 3200 || counts["[-200 100]"] < 800 {
		t.Fatalf("schedules %v, want [100 -777] about 3 times as often as [-200 100] and nothing else", counts)
	}
	for range 100 {
		if s := m.Schedule(rng, 10, true); !slices.Equal(s, []int{100, -777}) {
			t.Fatalf("client-first schedule %v, want [100 -777]", s)
		}
	}
	const secondRowCount = 653
	withoutRows := append(slices.Clone(raw[:secondRowCount]), 0, 0)
	withoutRows = append(withoutRows, raw[secondRowCount+2+2*9:]...)
	m = openFixture(t, withoutRows)
	if s := m.Schedule(rng, 10, true); !slices.Equal(s, []int{100, -777}) {
		t.Fatalf("fallback schedule %v, want [100 -777]", s)
	}
}

func TestNextDrawsOnlyTheDirectionAskedFor(t *testing.T) {
	raw, err := hex.DecodeString(golden)
	if err != nil {
		t.Fatal(err)
	}
	m := openFixture(t, raw)
	rng := mrand.New(mrand.NewChaCha8([32]byte{}))
	// The fixture's first packets are 100 from the client or 200 from the
	// server, and the client's 100 is followed by the server's 777.
	for range 100 {
		if got := m.Next(rng, 0, 0, true); got != 100 {
			t.Fatalf("first client packet %d, want 100", got)
		}
		if got := m.Next(rng, 0, 0, false); got != 200 {
			t.Fatalf("first server packet %d, want 200", got)
		}
		if got := m.Next(rng, 1, 100, false); got != 777 {
			t.Fatalf("server packet after the client's 100 is %d, want 777", got)
		}
	}
	if got := m.Next(rng, 2, -777, true); got != 0 {
		t.Fatalf("packet past the model's positions is %d, want 0", got)
	}
}

func TestNextFromTheShippedModel(t *testing.T) {
	m, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewChaCha8([32]byte{1}))
	drawn := 0
	for i := range 43 {
		for _, client := range []bool{true, false} {
			if n := m.Next(rng, i, -1448, client); n != 0 {
				drawn++
				if n > MaxPacket {
					t.Fatalf("position %d drew %d", i, n)
				}
			}
		}
	}
	if drawn < 60 {
		t.Fatalf("drew only %d of 86", drawn)
	}
	if m.Next(rng, 43, 0, true) != 0 {
		t.Fatal("drew past the last position")
	}
}
