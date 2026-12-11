package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/hostnet"
)

// countBackend 只记下每个方法被调用的次数与收到的操作，不做别的。
type countBackend struct {
	mu    sync.Mutex
	calls map[string]int
	ops   []Op
}

func (c *countBackend) hit(m string) {
	c.mu.Lock()
	c.calls[m]++
	c.mu.Unlock()
}
func (c *countBackend) Status(context.Context) (*Status, error) {
	c.hit("Status")
	return &Status{}, nil
}
func (c *countBackend) Do(_ context.Context, _ Caller, op Op) (*OpResult, error) {
	c.mu.Lock()
	c.calls["Do"]++
	c.ops = append(c.ops, op)
	c.mu.Unlock()
	return &OpResult{RequestID: op.ID}, nil
}
func (c *countBackend) Events(context.Context, int64) ([]grants.Event, error) {
	c.hit("Events")
	return []grants.Event{}, nil
}
func (c *countBackend) Links(context.Context, string, int) ([]Link, error) {
	c.hit("Links")
	return []Link{}, nil
}
func (c *countBackend) Check(context.Context, string) (*Service, error) {
	c.hit("Check")
	return &Service{}, nil
}
func (c *countBackend) Denied(context.Context, Caller, string, string) { c.hit("Denied") }
func (c *countBackend) Audit(context.Context, grants.AuditFilter) (*grants.AuditLog, error) {
	c.hit("Audit")
	return &grants.AuditLog{}, nil
}
func (c *countBackend) AuditExport(_ context.Context, w io.Writer) error {
	c.hit("AuditExport")
	_, err := io.WriteString(w, "{}")
	return err
}

// 路由与它要求的角色、它会调用的后端方法。
var fuzzRoutes = []struct {
	method, path, backend string
	need                  Role
}{
	{"POST", "/v1/ops", "Do", RoleOperate},
	{"POST", "/v1/check", "Check", RoleOperate},
	{"POST", "/v1/audit/export", "AuditExport", RoleOperate},
	{"GET", "/v1/audit", "Audit", RoleRead},
	{"GET", "/v1/connections", "Links", RoleRead},
	{"GET", "/v1/status", "Status", RoleRead},
}

// FuzzLocalRequest：本机接口的请求体与查询串（dev/08 第 1 节“模糊测试”；CL-03、OPS-02、CL-05）。任意输入都不得让服务崩溃；
// 应答是带已知错误码的 JSON 或 200；角色不够、带 Origin 或取不到调用者凭据时后端一个方法都不被调用（默认拒绝）；
// 后端只会收到种类合法的操作。
func FuzzLocalRequest(f *testing.F) {
	f.Add(uint8(0), uint8(2), false, []byte(`{"kind":"approve","id":"req-1","seconds":3600,"expect_revision":2,"expect_digest":"ab"}`), "")
	f.Add(uint8(0), uint8(1), false, []byte(`{"kind":"withdraw","id":"req-1"}`), "")
	f.Add(uint8(0), uint8(2), false, []byte(`{"kind":"request","peer":"dev-b","proto":"tcp","port":22,"seconds":0,"note":"维护\u202e"}`), "")
	f.Add(uint8(0), uint8(2), true, []byte(`{"kind":"deny","id":"req-1"}`), "")
	f.Add(uint8(0), uint8(2), false, []byte(`{"kind":"deny","id":"req-1","extra":1}`), "")
	f.Add(uint8(0), uint8(2), false, []byte(`{"kind":"shorten","id":"req-1","seconds":3600}{"kind":"x"}`), "")
	f.Add(uint8(1), uint8(2), false, []byte(`{"id":"req-1"}`), "")
	f.Add(uint8(2), uint8(1), false, []byte(``), "")
	f.Add(uint8(3), uint8(1), false, []byte(``), "since=1&until=2&peer=dev-b&kind=grant.&limit=10")
	f.Add(uint8(3), uint8(1), false, []byte(``), "since=-1&kind=GRANT")
	f.Add(uint8(4), uint8(1), false, []byte(``), "peer=%00&limit=-5")
	f.Add(uint8(5), uint8(3), false, []byte(``), "")
	be := &countBackend{}
	auth := &Authorizer{ReadGroup: "qiao", OperatorGroup: "qiao-operator", SelfUID: 777,
		Groups: func(uid uint32) ([]string, error) {
			return map[uint32][]string{1000: {"qiao"}, 1001: {"qiao-operator"}}[uid], nil
		}}
	h := (&Server{Backend: be, Auth: auth, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}).routes()
	f.Fuzz(func(t *testing.T, route, who uint8, origin bool, body []byte, query string) {
		rt := fuzzRoutes[int(route)%len(fuzzRoutes)]
		be.calls, be.ops = map[string]int{}, nil

		// who：0 无权限、1 只读、2 可操作、3 取不到凭据。
		uid, role := []uint32{1002, 1000, 1001, 0}[who%4], []Role{RoleNone, RoleRead, RoleOperate, RoleNone}[who%4]
		req := httptest.NewRequest(rt.method, "/", bytes.NewReader(body))
		req.URL = &url.URL{Path: rt.path, RawQuery: query}
		if who%4 != 3 {
			req = req.WithContext(context.WithValue(req.Context(), callerKey{}, hostnet.PeerCred{UID: uid, PID: 1}))
		}
		if origin {
			req.Header.Set("Origin", "http://example.invalid")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		allowed := role >= rt.need && !origin && who%4 != 3
		for m, n := range be.calls {
			if m == "Denied" {
				continue
			}
			if !allowed {
				t.Fatalf("%s %s：角色 %v、Origin %v，后端 %s 仍被调用 %d 次", rt.method, rt.path, role, origin, m, n)
			}
			if m != rt.backend {
				t.Fatalf("%s %s 调用了后端 %s", rt.method, rt.path, m)
			}
		}
		for _, op := range be.ops {
			if !validKind(op.Kind) {
				t.Fatalf("后端收到了种类不合法的操作 %q", op.Kind)
			}
		}
		if rec.Code == 200 {
			return
		}
		var e Error
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || httpCode[e.Code] != rec.Code || e.Message == "" {
			t.Fatalf("%s %s：应答 %d %q 不是带已知错误码的 JSON", rt.method, rt.path, rec.Code, rec.Body.String())
		}
		if !allowed && rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s：越权调用得到 %d，应为 403", rt.method, rt.path, rec.Code)
		}
	})
}
