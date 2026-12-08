package doctor

import (
	"context"
	"testing"
)

func TestUnenrolledDirFails(t *testing.T) {
	r := Run(context.Background(), Options{Dir: t.TempDir(), Tun: "qiao0"})
	if r.OK || len(r.Checks) != 1 || r.Checks[0].ID != "enrollment" || r.Checks[0].Status != Fail {
		t.Fatalf("%+v", r)
	}
}

func TestSkippedCheckIsNotOK(t *testing.T) {
	r := &Report{}
	r.add("a", Pass, "", "")
	r.add("b", Skip, "", "")
	if r.finish().OK {
		t.Error("有未检查的项时不应报告为正常")
	}
}
