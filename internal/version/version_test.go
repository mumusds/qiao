package version

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	got := String("qiaoctl")
	for _, want := range []string{"qiaoctl", Version, Commit, SpecBaseline} {
		if !strings.Contains(got, want) {
			t.Errorf("String() = %q, 缺少 %q", got, want)
		}
	}
}
