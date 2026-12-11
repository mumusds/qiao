package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/hostnet"
)

type fakeBackend struct {
	mu     sync.Mutex
	ops    []Op
	denied []string
	events []grants.Event
	row    grants.Row // 唯一的一条入站申请
	audit  []grants.AuditFilter
	// exportFail：""、before、after，见 AuditExport
	exportFail string
	exports    int
}

func (f *fakeBackend) Status(context.Context) (*Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &Status{Gateway: "connected", Inbound: []Row{{Row: f.row, Direction: "in"}}}, nil
}

// Do 模拟主循环：串行执行，批准须与当前修订、摘要相符，且只能批准一次。
func (f *fakeBackend) Do(_ context.Context, _ Caller, op Op) (*OpResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, op)
	if op.Kind == OpApprove {
		if op.ID != f.row.RequestID {
			return nil, grants.ErrNotFound
		}
		if op.ExpectRevision != f.row.Revision || op.ExpectDigest != f.row.Digest {
			return nil, Errf(CodeConflict, "已变化")
		}
		if f.row.State != grants.StPending {
			return nil, grants.ErrState
		}
		f.row.State = grants.StApproved
	}
	return &OpResult{RequestID: op.ID}, nil
}

func (f *fakeBackend) Links(_ context.Context, peer string, limit int) ([]Link, error) {
	return []Link{{Link: grants.Link{ID: int64(limit), Peer: peer, Path: "direct", Up: 1}}}, nil
}

func (f *fakeBackend) Events(_ context.Context, after int64) ([]grants.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []grants.Event{}
	for _, e := range f.events {
		if e.Seq > after {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeBackend) Check(context.Context, string) (*Service, error) {
	return &Service{State: "open", At: 1}, nil
}

func (f *fakeBackend) Audit(_ context.Context, fl grants.AuditFilter) (*grants.AuditLog, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audit = append(f.audit, fl)
	return &grants.AuditLog{Entries: []grants.AuditEntry{{Seq: 1, Kind: "grant.approved", Peer: fl.Peer}}, Matched: 1}, nil
}

// AuditExport 模拟导出：exportFail 为 before 时什么都没写就失败，为 after 时写到一半失败。
func (f *fakeBackend) AuditExport(_ context.Context, w io.Writer) error {
	f.mu.Lock()
	mode := f.exportFail
	f.exports++
	f.mu.Unlock()
	if mode == "before" {
		return Errf(CodeFailed, "本机还没有授权事件可导出")
	}
	io.WriteString(w, `{"format":"x","batches":[`)
	if mode == "after" {
		return errors.New("中途出错")
	}
	_, err := io.WriteString(w, strings.Repeat(`"AAAA",`, 1000)+`"AAAA"]}`)
	return err
}

func (f *fakeBackend) Denied(_ context.Context, c Caller, action, object string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.denied = append(f.denied, fmt.Sprintf("%d/%s/%s", c.UID, action, object))
}

func start(t *testing.T, auth *Authorizer) (*fakeBackend, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "qipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	sock := filepath.Join(dir, "s")
	ln, err := hostnet.ListenUnix(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	be := &fakeBackend{row: grants.Row{RequestID: "req-1", Revision: 2, Digest: strings.Repeat("ab", 32), State: grants.StPending}}
	srv := &Server{Backend: be, Auth: auth, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	go srv.Serve(ctx, ln)
	return be, sock
}

func selfAuth() *Authorizer {
	return &Authorizer{ReadGroup: "qiao", OperatorGroup: "qiao-operator", SelfUID: uint32(os.Geteuid())}
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestRoleOf(t *testing.T) {
	groups := map[uint32][]string{1000: {"users", "qiao"}, 1001: {"qiao", "qiao-operator"}, 1002: {"users"}, 1003: {""}}
	a := &Authorizer{ReadGroup: "qiao", OperatorGroup: "qiao-operator", SelfUID: 777, Groups: func(uid uint32) ([]string, error) {
		g, ok := groups[uid]
		if !ok {
			return nil, errors.New("没有这个账户")
		}
		return g, nil
	}}
	for uid, want := range map[uint32]Role{0: RoleOperate, 777: RoleOperate, 1000: RoleRead, 1001: RoleOperate, 1002: RoleNone, 1003: RoleNone, 4242: RoleNone} {
		if got := a.RoleOf(uid); got != want {
			t.Errorf("uid %d：得到 %v，应为 %v", uid, got, want)
		}
	}
	// 组名没配置（空串）时不能让“没有组名的组”碰巧匹配上。
	empty := &Authorizer{SelfUID: 777, Groups: func(uint32) ([]string, error) { return []string{""}, nil }}
	if empty.RoleOf(1000) != RoleNone {
		t.Error("空组名不应授予任何权限")
	}
}

// TestSystemGroups 核对查系统账户库的结果与 /etc/passwd、/etc/group 的原文一致。发行构建关掉 cgo，
// 账户与组改由纯 Go 读这两个文件（看不到 LDAP、SSSD 里的账户与组，见 docs/evidence/M3-A 的限度），
// scripts/release/build.sh 用 CGO_ENABLED=0 跑这一项。
func TestSystemGroups(t *testing.T) {
	uid := os.Getuid()
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil {
		t.Skip("没有 /etc/passwd")
	}
	name, gid := "", ""
	for _, l := range strings.Split(string(passwd), "\n") {
		if f := strings.Split(l, ":"); len(f) >= 4 && f[2] == fmt.Sprint(uid) {
			name, gid = f[0], f[3]
			break
		}
	}
	if name == "" {
		t.Skip("当前账户不在 /etc/passwd 里")
	}
	group, err := os.ReadFile("/etc/group")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, l := range strings.Split(string(group), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 4 {
			continue
		}
		if f[2] == gid || slices.Contains(strings.Split(f[3], ","), name) {
			want[f[0]] = true
		}
	}
	got, err := systemGroups(uint32(uid))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, g := range got {
		have[g] = true
	}
	if !maps.Equal(have, want) {
		t.Errorf("账户 %s 的组：查得 %v，/etc/group 里是 %v", name, got, want)
	}
}

func TestSocketMode(t *testing.T) {
	_, sock := start(t, selfAuth())
	fi, err := os.Stat(sock)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o666 {
		t.Fatalf("套接字 %v %v", fi.Mode(), err)
	}
	// 同一路径上已有服务时拒绝再起一个；不是套接字的文件不动。
	if _, err := hostnet.ListenUnix(sock); err == nil {
		t.Error("已有服务在运行时应拒绝")
	}
	f := filepath.Join(filepath.Dir(sock), "plain")
	os.WriteFile(f, []byte("x"), 0o600)
	if _, err := hostnet.ListenUnix(f); err == nil {
		t.Error("普通文件不应被当作旧套接字删除")
	}
	if b, _ := os.ReadFile(f); string(b) != "x" {
		t.Error("普通文件被改动")
	}
}

func TestOperateFlow(t *testing.T) {
	be, sock := start(t, selfAuth())
	c := NewClient(sock)
	ctx := context.Background()
	st, err := c.Status(ctx)
	if err != nil || st.Caller != "operate" || len(st.Inbound) != 1 {
		t.Fatalf("%+v %v", st, err)
	}
	r := st.Inbound[0]
	// 摘要或修订不符：冲突，不改状态。
	if _, err := c.Do(ctx, Op{Kind: OpApprove, ID: r.RequestID, Seconds: 3600, ExpectRevision: r.Revision - 1, ExpectDigest: r.Digest}); code(err) != CodeConflict {
		t.Fatalf("旧修订应冲突：%v", err)
	}
	// 两个客户端同时批准同一条：只有一方成功，另一方得到冲突（T22）。
	var wg sync.WaitGroup
	res := make([]error, 2)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, res[i] = NewClient(sock).Do(ctx, Op{Kind: OpApprove, ID: r.RequestID, Seconds: 3600, ExpectRevision: r.Revision, ExpectDigest: r.Digest})
		}()
	}
	wg.Wait()
	if (res[0] == nil) == (res[1] == nil) {
		t.Fatalf("应恰好一方成功：%v / %v", res[0], res[1])
	}
	for _, e := range res {
		if e != nil && code(e) != CodeConflict {
			t.Fatalf("落败的一方应得到冲突：%v", e)
		}
	}
	if _, err := c.Do(ctx, Op{Kind: OpApprove, ID: "nope", ExpectRevision: 1, ExpectDigest: "x"}); code(err) != CodeNotFound {
		t.Fatalf("不存在的申请：%v", err)
	}
	if _, err := c.Do(ctx, Op{Kind: "format-disk"}); code(err) != CodeBadRequest {
		t.Fatalf("不认识的操作：%v", err)
	}
	if svc, err := c.Check(ctx, "req-1"); err != nil || svc.State != "open" {
		t.Fatalf("%+v %v", svc, err)
	}
	if len(be.denied) != 0 {
		t.Fatalf("有权调用不应留下越权记录：%v", be.denied)
	}
}

// TestAudit：查看与导出本机授权日志（X04）。筛选条件原样到达后端；不合规的条件被拒；
// 导出在写出之前失败时回带原因的错误，写到一半失败时客户端报错而不是当作完整文件。
func TestAudit(t *testing.T) {
	be, sock := start(t, selfAuth())
	c := NewClient(sock)
	ctx := context.Background()
	f := grants.AuditFilter{Since: 100, Until: 200, Peer: "设备 a", Kind: "grant.", Limit: 5}
	got, err := c.Audit(ctx, f)
	if err != nil || got.Matched != 1 || len(got.Entries) != 1 || got.Entries[0].Peer != "设备 a" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := c.Audit(ctx, grants.AuditFilter{Limit: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	be.mu.Lock()
	if len(be.audit) != 2 || be.audit[0] != f || be.audit[1].Limit != grants.MaxAuditList {
		t.Fatalf("到达后端的筛选条件 %+v", be.audit)
	}
	be.mu.Unlock()
	for _, q := range []string{"since=-1", "limit=x", "kind=GRANT", "kind=grant%3Bdrop", "peer=" + strings.Repeat("x", 257), "kind=" + strings.Repeat("a", 33)} {
		resp := rawGet(t, sock, "/v1/audit?"+q)
		if resp.StatusCode != 400 {
			t.Errorf("%s：%d", q, resp.StatusCode)
		}
	}
	var buf strings.Builder
	if err := c.AuditExport(ctx, &buf); err != nil || !strings.HasSuffix(buf.String(), `"AAAA"]}`) {
		t.Fatalf("导出：%v %d", err, buf.Len())
	}
	be.mu.Lock()
	be.exportFail = "before"
	be.mu.Unlock()
	buf.Reset()
	if err := c.AuditExport(ctx, &buf); code(err) != CodeFailed || !strings.Contains(err.Error(), "没有授权事件") || buf.Len() != 0 {
		t.Fatalf("写出之前失败：%v %q", err, buf.String())
	}
	be.mu.Lock()
	be.exportFail = "after"
	be.mu.Unlock()
	buf.Reset()
	c.AuditExport(ctx, &buf)
	var v any
	if json.Unmarshal([]byte(buf.String()), &v) == nil {
		t.Fatal("写到一半失败时得到的不应是完整的 JSON")
	}
}

func rawGet(t *testing.T, sock, path string) *http.Response {
	t.Helper()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
	resp, err := hc.Get("http://qiaod" + path)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestEventsLongPoll(t *testing.T) {
	be, sock := start(t, selfAuth())
	c := NewClient(sock)
	t0 := time.Now()
	evs, err := c.Events(context.Background(), 0, 0)
	if err != nil || len(evs) != 0 || time.Since(t0) > time.Second {
		t.Fatalf("不等待时应立即返回空：%v %v", evs, err)
	}
	go func() {
		time.Sleep(400 * time.Millisecond)
		be.mu.Lock()
		be.events = append(be.events, grants.Event{Seq: 5, Kind: grants.EvRequestNew})
		be.mu.Unlock()
	}()
	evs, err = c.Events(context.Background(), 0, 5*time.Second)
	if err != nil || len(evs) != 1 || evs[0].Seq != 5 || time.Since(t0) > 4*time.Second {
		t.Fatalf("长轮询应在事件出现后返回：%v %v", evs, err)
	}
}

// 浏览器发来的请求总带 Origin；本接口不给浏览器用。未知路径、超大请求体也都拒绝。
func TestRejectsBrowserAndOversize(t *testing.T) {
	be, sock := start(t, selfAuth())
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	req, _ := http.NewRequest("POST", "http://x/v1/ops", strings.NewReader(`{"kind":"approve","id":"req-1"}`))
	req.Header.Set("Origin", "http://evil.example")
	resp, err := hc.Do(req)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("带 Origin 的请求应被拒：%v %v", resp, err)
	}
	resp, _ = hc.Post("http://x/v1/ops", "application/json", strings.NewReader(`{"kind":"deny","id":"`+strings.Repeat("a", maxBody)+`"}`))
	if resp.StatusCode != 400 {
		t.Fatalf("超大请求体：%d", resp.StatusCode)
	}
	resp, _ = hc.Get("http://x/v1/secret")
	if resp.StatusCode != 404 {
		t.Fatalf("未知路径：%d", resp.StatusCode)
	}
	resp, _ = hc.Post("http://x/v1/ops", "application/json", strings.NewReader(`{"kind":"approve","id":"req-1","extra":1}`))
	if resp.StatusCode != 400 {
		t.Fatalf("未知字段：%d", resp.StatusCode)
	}
	if len(be.ops) != 0 {
		t.Fatalf("被拒的请求不应到达后端：%+v", be.ops)
	}
}

func TestClientWhenDown(t *testing.T) {
	_, err := NewClient(filepath.Join(t.TempDir(), "none.sock")).Status(context.Background())
	if code(err) != CodeUnavailable {
		t.Fatalf("服务未运行：%v", err)
	}
}

// 以另一个 OS 账户真实连接：内核给出的 uid 不是 root、不是服务账户、不在任何授权组里。
// 该账户查看与批准都被拒，且留下越权记录（T24，发布阻断项 3）。需要 root 才能切换账户。
func TestOtherAccountDenied(t *testing.T) {
	if os.Getenv("QIAO_IPC_HELPER") != "" {
		helperClient()
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("需要 root 才能以另一个账户发起连接")
	}
	const other = 65534
	groups := func(uid uint32) ([]string, error) {
		if uid == other+1 {
			return []string{"qiao"}, nil
		}
		return []string{"nogroup"}, nil
	}
	be, sock := start(t, &Authorizer{ReadGroup: "qiao", OperatorGroup: "qiao-operator", SelfUID: 0, Groups: groups})
	// 测试程序所在的临时目录别的账户进不去：复制一份到套接字旁边（目录 0755）。
	bin := filepath.Join(filepath.Dir(sock), "helper")
	data, err := os.ReadFile(os.Args[0])
	if err != nil || os.WriteFile(bin, data, 0o755) != nil {
		t.Fatalf("准备辅助程序失败：%v", err)
	}
	run := func(uid uint32) map[string]string {
		cmd := exec.Command(bin, "-test.run=TestOtherAccountDenied")
		cmd.Dir = "/"
		cmd.Env = []string{"QIAO_IPC_HELPER=" + sock}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("辅助进程：%v %s", err, out)
		}
		var res map[string]string
		line := strings.TrimSpace(string(out))
		if i := strings.Index(line, "{"); i >= 0 {
			line = line[i:]
		}
		if err := json.Unmarshal([]byte(strings.SplitN(line, "\n", 2)[0]), &res); err != nil {
			t.Fatalf("辅助进程输出 %q", out)
		}
		return res
	}
	// 无任何组的业务账户：什么都做不了。
	got := run(other)
	if got["status"] != CodeForbidden || got["approve"] != CodeForbidden || got["withdraw"] != CodeForbidden || got["shorten"] != CodeForbidden ||
		got["check"] != CodeForbidden || got["events"] != CodeForbidden || got["audit"] != CodeForbidden || got["export"] != CodeForbidden {
		t.Fatalf("无权账户得到 %v", got)
	}
	be.mu.Lock()
	denied, state, ops := strings.Join(be.denied, " "), be.row.State, len(be.ops)
	be.mu.Unlock()
	if state != grants.StPending || ops != 0 {
		t.Fatalf("无权账户的调用到达了后端：state=%s ops=%d", state, ops)
	}
	for _, want := range []string{"65534/status/", "65534/approve/req-1", "65534/withdraw/req-1", "65534/shorten/req-1", "65534/check/", "65534/events/",
		"65534/audit/", "65534/audit.export/"} {
		if !strings.Contains(denied, want) {
			t.Errorf("越权记录缺少 %s：%s", want, denied)
		}
	}
	// 只读组的账户：能看，不能批准。
	got = run(other + 1)
	if got["status"] != "read" || got["approve"] != CodeForbidden || got["withdraw"] != CodeForbidden || got["shorten"] != CodeForbidden || got["events"] != "ok" ||
		got["audit"] != "ok" || got["export"] != CodeForbidden {
		t.Fatalf("只读账户得到 %v", got)
	}
	be.mu.Lock()
	defer be.mu.Unlock()
	if be.exports != 0 {
		t.Fatal("没有操作权限的账户触发了导出（导出会封批签名）")
	}
	if be.row.State != grants.StPending || len(be.ops) != 0 {
		t.Fatal("只读账户的批准生效了")
	}
}

func helperClient() {
	c := NewClient(os.Getenv("QIAO_IPC_HELPER"))
	ctx := context.Background()
	res := map[string]string{}
	set := func(k string, err error, ok string) {
		if err != nil {
			res[k] = code(err)
		} else {
			res[k] = ok
		}
	}
	st, err := c.Status(ctx)
	if err == nil {
		res["status"] = st.Caller
	} else {
		res["status"] = code(err)
	}
	_, err = c.Do(ctx, Op{Kind: OpApprove, ID: "req-1", Seconds: 3600, ExpectRevision: 2, ExpectDigest: strings.Repeat("ab", 32)})
	set("approve", err, "ok")
	_, err = c.Do(ctx, Op{Kind: OpWithdraw, ID: "req-1"})
	set("withdraw", err, "ok")
	_, err = c.Do(ctx, Op{Kind: OpShorten, ID: "req-1", Seconds: 3600})
	set("shorten", err, "ok")
	_, err = c.Check(ctx, "req-1")
	set("check", err, "ok")
	_, err = c.Events(ctx, 0, 0)
	set("events", err, "ok")
	_, err = c.Audit(ctx, grants.AuditFilter{})
	set("audit", err, "ok")
	err = c.AuditExport(ctx, io.Discard)
	set("export", err, "ok")
	json.NewEncoder(os.Stdout).Encode(res)
	os.Exit(0)
}
