package model

import "testing"

func TestSeverityRankOrdering(t *testing.T) {
	order := []Severity{SevCritical, SevHigh, SevMedium, SevLow, SevInfo, SevUnknown}
	for i := 0; i < len(order)-1; i++ {
		if order[i].Rank() <= order[i+1].Rank() {
			t.Errorf("%s.Rank()=%d should be > %s.Rank()=%d",
				order[i], order[i].Rank(), order[i+1], order[i+1].Rank())
		}
	}
	if SevCritical.Rank() != 5 {
		t.Errorf("Critical rank = %d, want 5", SevCritical.Rank())
	}
	if SevUnknown.Rank() != 0 {
		t.Errorf("Unknown rank = %d, want 0", SevUnknown.Rank())
	}
	if Severity("garbage").Rank() != 0 {
		t.Errorf("unrecognized severity should rank 0")
	}
}
