package hostnet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
)

func TestAccountNamesRejected(t *testing.T) {
	ctx := context.Background()
	for _, n := range []string{"", "-G", "--help", "a b", "Root", "a;b", "a/b", "0abc", "abcdefghijklmnopqrstuvwxyz0123456"} {
		if _, err := EnsureGroups(ctx, n); !errors.Is(err, ErrBadAccountName) {
			t.Errorf("组名 %q：%v", n, err)
		}
		if _, err := AddToGroup(ctx, n, "qiao"); !errors.Is(err, ErrBadAccountName) {
			t.Errorf("账户名 %q：%v", n, err)
		}
	}
}

// 真实建组、加人：需要 root 与 groupadd；用一次性的组名，结束时删掉。
func TestGroupsAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root")
	}
	if _, err := exec.LookPath("groupadd"); err != nil {
		t.Skip("没有 groupadd")
	}
	ctx := context.Background()
	g := fmt.Sprintf("qiaotest-%d", os.Getpid())
	defer exec.Command("groupdel", g).Run()
	made, err := EnsureGroups(ctx, g)
	if err != nil || len(made) != 1 {
		t.Fatalf("建组：%v %v", made, err)
	}
	if made, err := EnsureGroups(ctx, g); err != nil || len(made) != 0 {
		t.Fatalf("再建：%v %v", made, err)
	}
	if added, err := AddToGroup(ctx, "root", g); err != nil || !added {
		t.Fatalf("加人：%v %v", added, err)
	}
	if added, err := AddToGroup(ctx, "root", g); err != nil || added {
		t.Fatalf("再加：%v %v", added, err)
	}
	if _, err := AddToGroup(ctx, "qiao-no-such-user", g); err == nil {
		t.Fatal("不存在的账户也加成功了")
	}
}
