package hostnet

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

var cfg = GuardConfig{TunName: "qiao0", Overlay: netip.MustParsePrefix("10.77.0.0/24")}

func TestRenderGuard(t *testing.T) {
	s, err := RenderGuard(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"delete table inet qiao_guard", "hook output", "hook forward", `oifname != "qiao0" ip daddr 10.77.0.0/24 counter drop`,
		"hook input", `iifname != { "qiao0", "lo" } ip daddr 10.77.0.0/24 counter drop`, `iifname != { "qiao0", "lo" } ip saddr 10.77.0.0/24 counter drop`} {
		if !strings.Contains(s, want) {
			t.Errorf("脚本缺少 %q:\n%s", want, s)
		}
	}
}

// 接口名与网段会拼进 nft 脚本，必须先校验，防止注入。
func TestRenderGuardRejectsInjection(t *testing.T) {
	for _, name := range []string{"", `q" drop; flush ruleset; #`, "a b", "0abc", "waytoolonginterfacename", "q;x", "q\nx"} {
		if _, err := RenderGuard(GuardConfig{TunName: name, Overlay: cfg.Overlay}); !errors.Is(err, ErrBadIfName) {
			t.Errorf("接口名 %q: %v", name, err)
		}
	}
	for _, p := range []string{"10.77.0.1/24", "fd00::/64", "0.0.0.0/0", "10.0.0.0/7"} {
		if _, err := RenderGuard(GuardConfig{TunName: "qiao0", Overlay: netip.MustParsePrefix(p)}); !errors.Is(err, ErrBadPrefix) {
			t.Errorf("网段 %s: %v", p, err)
		}
	}
}

// 在独立的网络命名空间里对真实内核装入并读回。需要 root 与 nft。
func TestApplyAndVerifyAgainstKernel(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("需要 root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("未安装 nft")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("未安装 iproute2")
	}
	ns := "qiao-guardtest"
	exec.Command("ip", "netns", "del", ns).Run()
	if out, err := exec.Command("ip", "netns", "add", ns).CombinedOutput(); err != nil {
		t.Skipf("无法创建网络命名空间: %v %s", err, out)
	}
	defer exec.Command("ip", "netns", "del", ns).Run()
	run := func(ctx context.Context, stdin string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "ip", append([]string{"netns", "exec", ns, "nft"}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		return cmd.Output()
	}
	ctx := context.Background()

	if err := VerifyGuard(ctx, run, cfg); !errors.Is(err, ErrGuardMismatch) {
		t.Errorf("未装入时读回: %v", err)
	}
	if err := ApplyGuard(ctx, run, cfg); err != nil {
		t.Fatalf("装入: %v", err)
	}
	// 重复装入是幂等的。
	if err := ApplyGuard(ctx, run, cfg); err != nil {
		t.Fatalf("重复装入: %v", err)
	}
	// 内核里是另一个接口名或另一个网段时，读回必须判为不符。
	if err := VerifyGuard(ctx, run, GuardConfig{TunName: "other0", Overlay: cfg.Overlay}); !errors.Is(err, ErrGuardMismatch) {
		t.Errorf("接口名不同: %v", err)
	}
	if err := VerifyGuard(ctx, run, GuardConfig{TunName: "qiao0", Overlay: netip.MustParsePrefix("10.78.0.0/24")}); !errors.Is(err, ErrGuardMismatch) {
		t.Errorf("网段不同: %v", err)
	}
	// 有人删掉了 output 链里的规则：读回必须发现。
	if _, err := run(ctx, "flush chain inet qiao_guard output\n", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if err := VerifyGuard(ctx, run, cfg); !errors.Is(err, ErrGuardMismatch) {
		t.Errorf("规则被清空后读回: %v", err)
	}
	// input 链少了一条（只留目的那条）：读回同样必须发现。
	if err := ApplyGuard(ctx, run, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := run(ctx, "flush chain inet qiao_guard input\nadd rule inet qiao_guard input iifname != { \"qiao0\", \"lo\" } ip daddr 10.77.0.0/24 counter drop\n", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if err := VerifyGuard(ctx, run, cfg); !errors.Is(err, ErrGuardMismatch) {
		t.Errorf("input 链少一条规则后读回: %v", err)
	}
	if err := RemoveGuard(ctx, run); err != nil {
		t.Fatal(err)
	}
	if err := VerifyGuard(ctx, run, cfg); !errors.Is(err, ErrGuardMismatch) {
		t.Errorf("移除后读回: %v", err)
	}
}

// PersistGuard 写出与 ApplyGuard 相同的规则，0644，不留临时文件；内容没变时不重写；不合规的配置不写（L140）。
func TestPersistGuard(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/" + GuardFileName
	if err := PersistGuard(p, cfg); err != nil {
		t.Fatal(err)
	}
	want, _ := RenderGuard(cfg)
	b, err := os.ReadFile(p)
	if err != nil || string(b) != want {
		t.Fatalf("写出的规则与 RenderGuard 不同：%v", err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("权限 %v", fi.Mode().Perm())
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Errorf("目录里有 %d 项，留下了临时文件", len(es))
	}
	if err := PersistGuard(p, cfg); err != nil {
		t.Fatal(err)
	}
	if fi2, _ := os.Stat(p); !os.SameFile(fi, fi2) {
		t.Error("内容没变也重写了")
	}
	other := GuardConfig{TunName: "qiao0", Overlay: netip.MustParsePrefix("10.88.0.0/24")}
	if err := PersistGuard(p, other); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "10.88.0.0/24") {
		t.Error("网段变了没有重写")
	}
	if err := PersistGuard(p, GuardConfig{TunName: "bad name", Overlay: cfg.Overlay}); !errors.Is(err, ErrBadIfName) {
		t.Errorf("不合规的接口名：%v", err)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "10.88.0.0/24") {
		t.Error("不合规的配置改了文件")
	}
}
