package main

import "testing"

func TestLocalUpgradePolicy(t *testing.T) {
	for _, tc := range []struct {
		mode                           string
		allowed, consent, signed, want bool
	}{
		{"script", false, false, true, false}, {"script", false, true, true, false},
		{"script", true, false, true, false}, {"script", true, true, true, true},
		{"script", true, true, false, false}, {"docker", true, true, true, false},
		{"manual", false, false, true, false}, {"manual", true, false, true, true},
	} {
		if remoteUpgradeEnabled(tc.mode, tc.allowed, tc.consent, tc.signed) != tc.want {
			t.Fatalf("%+v", tc)
		}
	}
}
