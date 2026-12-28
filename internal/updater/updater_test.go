package updater

import "testing"

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"3.0.0", "2.2.3", 1},
		{"3.0.1", "3.0.0", 1},
		{"3.0.0", "3.0.0", 0},
		{"v3.0.0", "3.0.0", 0},
		{"2.2.3", "3.0.0", -1},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}
