package issuance

import (
	"strings"
	"testing"
)

func TestStagingNativePasswordPolicy(t *testing.T) {
	for _, tc := range []struct {
		password string
		want     bool
	}{
		{"stage!ab", true},
		{"1234567?", true},
		{"abcdefgh", false},
		{"abcdef!", false},
		{"abcdefg ", false},
		{"ééééééé!", true},
		{"😀😀😀😀", false},
		{"abcdefg😀", true},
		{strings.Repeat("a", 4095) + "!", true},
		{strings.Repeat("a", 4096) + "!", false},
		{"abcdefg!\xff", false},
	} {
		if validNewPassword(tc.password) != tc.want {
			t.Fatal("staging password policy mismatch for synthetic fixture")
		}
	}
}
