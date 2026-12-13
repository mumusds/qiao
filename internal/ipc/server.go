package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/hostnet"
)

// Backend 是本机接口背后的服务（qiaod 的主循环）。每个方法都在主循环里串行执行，
// 所以 CLI 与托盘同时操作同一条申请时只有先到的一方成功（T22）。
type Backend interface {
	Status(ctx context.Context) (*Status, error)
	Do(ctx context.Context, c Caller, op Op) (*OpResult, error)
	Events(ctx context.Context, after int64) ([]grants.Event, error)
	// Links 读本机连接日志，新的在前。peer 为空则全部；可以是设备编号、组网地址或名称。
	Links(ctx context.Context, peer string, limit int) ([]Link, error)
	// Check 对一条已授权的出口行做一次连接检查（限频）。
	Check(ctx context.Context, id string) (*Service, error)
	// Denied 记下一次被拒的越权调用。
	Denied(ctx context.Context, c Caller, action, object string)
	// Audit 列出本机授权日志（CL-05、X04）。f.Peer 是调用者给的对端：设备编号、组网地址或名称。
	// 它与 AuditExport 只在主循环里取本机身份，读库、验签在主循环之外做：队列大时不拖住别的操作。
	Audit(ctx context.Context, f grants.AuditFilter) (*grants.AuditLog, error)
	// AuditExport 先把还没封批的事件封批签名，再把导出文件逐批写到 w。还没写出任何内容时返回的错误照常回给调用者。
	AuditExport(ctx context.Context, w io.Writer) error
}

const (
	maxBody  = 16 << 10
	maxConns = 64
	// maxConnsPerUID 是同一个本机账户同时打开的连接数上限：一个账户占不满全部名额，
	// 别的账户（尤其是要撤回、拒绝的操作者）仍然连得上。root 另算，不占也不受别人挤占。
	maxConnsPerUID = 16
	// denyLogEvery 是同一账户的同一种越权调用记事件与日志的最小间隔：被拒的调用不能拿来刷本机库和主循环。
	denyLogEvery = 10 * time.Second
	maxWait      = 60 * time.Second
	pollEvery    = 300 * time.Millisecond
	headerLimit  = 8 << 10
)

type callerKey struct{}

// Server 是本机接口的服务端。
type Server struct {
	Backend Backend
	Auth    *Authorizer
	Log     *slog.Logger

	denyMu   sync.Mutex
	denySeen map[denyKey]time.Time
}

type denyKey struct {
	uid    uint32
	action string
}

// limitListener 限制同时打开的连接数，避免本机进程用大量连接拖住服务：总数有上限，每个账户另有上限。
// 调用者账户在接受连接时就从内核取（SO_PEERCRED）；取不到的连接只占总名额，之后的请求一律被拒。
type limitListener struct {
	net.Listener
	mu    sync.Mutex
	total int            // 非 root 的连接数
	per   map[uint32]int // 各账户的连接数（含 root）
}

func (l *limitListener) take(uid uint32, known bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if known && l.per[uid] >= maxConnsPerUID {
		return false
	}
	if !(known && uid == 0) {
		if l.total >= maxConns {
			return false
		}
		l.total++
	}
	if known {
		l.per[uid]++
	}
	return true
}

func (l *limitListener) give(uid uint32, known bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !(known && uid == 0) {
		l.total--
	}
	if known {
		if l.per[uid]--; l.per[uid] <= 0 {
			delete(l.per, uid)
		}
	}
}

type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error { c.release(); return c.Conn.Close() }

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		cred, cerr := hostnet.UnixPeerCred(c)
		uid, known := cred.UID, cerr == nil
		if !l.take(uid, known) {
			c.Close() // 已满：直接关掉
			continue
		}
		var once sync.Once // 关停时 Shutdown 与连接自己的协程可能同时 Close
		return &limitConn{Conn: c, release: func() { once.Do(func() { l.give(uid, known) }) }}, nil
	}
}

// routes 是本机接口的路由表。调用者凭据由 Serve 放进请求上下文；没有凭据的请求一律拒绝。
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.guard(RoleRead, "status", s.status))
	mux.HandleFunc("GET /v1/events", s.guard(RoleRead, "events", s.events))
	mux.HandleFunc("GET /v1/connections", s.guard(RoleRead, "connections", s.links))
	mux.HandleFunc("POST /v1/ops", s.guard(RoleOperate, "", s.ops))
	mux.HandleFunc("POST /v1/check", s.guard(RoleOperate, "check", s.check))
	mux.HandleFunc("GET /v1/audit", s.guard(RoleRead, "audit", s.audit))
	// 导出会把还没封批的事件封批并用本机日志密钥签名：改动本机库，所以要操作权限。
	mux.HandleFunc("POST /v1/audit/export", s.guard(RoleOperate, "audit.export", s.auditExport))
	return mux
}

// Serve 在 ln 上提供服务，直到 ctx 结束。
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    headerLimit,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnContext: func(c context.Context, conn net.Conn) context.Context {
			inner := conn
			if lc, ok := conn.(*limitConn); ok {
				inner = lc.Conn
			}
			cred, err := hostnet.UnixPeerCred(inner)
			if err != nil {
				return c // 取不到凭据：没有调用者，后面一律拒绝
			}
			return context.WithValue(c, callerKey{}, hostnet.PeerCred(cred))
		},
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		srv.Shutdown(sctx)
		srv.Close()
	}()
	err := srv.Serve(&limitListener{Listener: ln, per: map[uint32]int{}})
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

var httpCode = map[string]int{CodeBadRequest: 400, CodeForbidden: 403, CodeNotFound: 404, CodeConflict: 409, CodeFailed: 422, CodeUnavailable: 503}

func writeErr(w http.ResponseWriter, err error) {
	e := AsError(err)
	writeJSON(w, httpCode[e.Code], e)
}

type handler func(w http.ResponseWriter, r *http.Request, c Caller)

// guard 认定调用者并核对角色。带 Origin 的请求一律拒绝：这个接口不给浏览器用。
// action 为空时由处理函数自己在读出操作种类后留痕。
func (s *Server) guard(need Role, action string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cred, ok := r.Context().Value(callerKey{}).(hostnet.PeerCred)
		if !ok || r.Header.Get("Origin") != "" {
			writeErr(w, Errf(CodeForbidden, "无法确认调用者的本机账户"))
			return
		}
		c := Caller{UID: cred.UID, PID: cred.PID, Role: s.Auth.RoleOf(cred.UID)}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		if c.Role < need {
			act, object := action, "" // 每次请求各自的局部变量：处理函数被并发调用
			if act == "" {
				var op Op
				json.NewDecoder(r.Body).Decode(&op)
				act = "op"
				if validKind(op.Kind) {
					act = op.Kind
				}
				object = safeID(op.ID)
			}
			s.deny(r.Context(), c, act, object)
			writeErr(w, Errf(CodeForbidden, "本机账户（uid %d）没有这项权限：查看需属于 %s 组，操作需属于 %s 组或为 root", c.UID, s.Auth.ReadGroup, s.Auth.OperatorGroup))
			return
		}
		h(w, r, c)
	}
}

func (s *Server) deny(ctx context.Context, c Caller, action, object string) {
	now := time.Now()
	s.denyMu.Lock()
	k := denyKey{c.UID, action}
	last, seen := s.denySeen[k]
	quiet := seen && now.Sub(last) < denyLogEvery
	if !quiet {
		if s.denySeen == nil || len(s.denySeen) > 1024 {
			s.denySeen = map[denyKey]time.Time{}
		}
		s.denySeen[k] = now
	}
	s.denyMu.Unlock()
	if quiet {
		return // 照样拒绝，只是不重复留痕
	}
	s.Log.Warn("本机接口拒绝越权调用", "uid", c.UID, "pid", c.PID, "action", action, "object", object)
	s.Backend.Denied(ctx, c, action, object)
}

func validKind(k string) bool {
	switch k {
	case OpRequest, OpDraft, OpSubmit, OpEdit, OpCancel, OpApprove, OpDeny, OpWithdraw, OpShorten, OpDelete:
		return true
	}
	return false
}

// safeID 只保留像申请编号的内容，避免把调用者给的任意文字写进事件与日志。
func safeID(s string) string {
	if len(s) > 64 {
		return ""
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' || r == '_') {
			return ""
		}
	}
	return s
}

func (s *Server) status(w http.ResponseWriter, r *http.Request, c Caller) {
	st, err := s.Backend.Status(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	st.Caller = c.Role.String()
	writeJSON(w, 200, st)
}

// links：GET /v1/connections?peer=对端&limit=条数。本机连接日志，新的在前。
func (s *Server) links(w http.ResponseWriter, r *http.Request, _ Caller) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	ls, err := s.Backend.Links(r.Context(), r.URL.Query().Get("peer"), limit)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"connections": ls})
}

// events：GET /v1/events?after=序号&wait=秒。没有新事件时最多等 wait 秒（长轮询）。
func (s *Server) events(w http.ResponseWriter, r *http.Request, _ Caller) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	waitSec, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	wait := min(max(time.Duration(waitSec)*time.Second, 0), maxWait)
	deadline := time.Now().Add(wait)
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Time{})
	for {
		evs, err := s.Backend.Events(r.Context(), after)
		if err != nil {
			writeErr(w, err)
			return
		}
		if len(evs) > 0 || !time.Now().Before(deadline) {
			writeJSON(w, 200, map[string]any{"events": evs})
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(pollEvery):
		}
	}
}

func (s *Server) ops(w http.ResponseWriter, r *http.Request, c Caller) {
	var op Op
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&op); err != nil || !validKind(op.Kind) {
		writeErr(w, Errf(CodeBadRequest, "请求格式不对或操作种类不认识"))
		return
	}
	res, err := s.Backend.Do(r.Context(), c, op)
	s.Log.Info("本机操作", "uid", c.UID, "kind", op.Kind, "request", safeID(op.ID), "ok", err == nil)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) check(w http.ResponseWriter, r *http.Request, _ Caller) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		writeErr(w, Errf(CodeBadRequest, "需要申请编号"))
		return
	}
	res, err := s.Backend.Check(r.Context(), req.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

// audit：GET /v1/audit?since=&until=&peer=&kind=&limit=。时间是 Unix 秒。
func (s *Server) audit(w http.ResponseWriter, r *http.Request, _ Caller) {
	q := r.URL.Query()
	var f grants.AuditFilter
	var bad bool
	num := func(k string) int64 {
		v := q.Get(k)
		if v == "" {
			return 0
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			bad = true
		}
		return n
	}
	f.Since, f.Until, f.Limit = num("since"), num("until"), int(min(num("limit"), grants.MaxAuditList))
	f.Peer, f.Kind = q.Get("peer"), q.Get("kind")
	if bad || len(f.Peer) > 256 || !validAuditKind(f.Kind) {
		writeErr(w, Errf(CodeBadRequest, "筛选条件不对：时间与条数须为非负整数，种类形如 grant.withdrawn 或 grant."))
		return
	}
	res, err := s.Backend.Audit(r.Context(), f)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func validAuditKind(k string) bool {
	if len(k) > 32 {
		return false
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r == '.') {
			return false
		}
	}
	return true
}

// startWriter 在第一次写出时才发 200：导出在写出任何内容之前失败时，仍能回一个带原因的错误。
type startWriter struct {
	w       http.ResponseWriter
	started bool
}

func (s *startWriter) Write(p []byte) (int, error) {
	if !s.started {
		s.started = true
		s.w.Header().Set("Content-Type", "application/json; charset=utf-8")
		s.w.Header().Set("Cache-Control", "no-store")
		s.w.WriteHeader(200)
	}
	return s.w.Write(p)
}

// auditExport：POST /v1/audit/export。应答就是导出文件，可能很大，逐批写出。
func (s *Server) auditExport(w http.ResponseWriter, r *http.Request, c Caller) {
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Time{})
	sw := &startWriter{w: w}
	err := s.Backend.AuditExport(r.Context(), sw)
	s.Log.Info("本机操作", "uid", c.UID, "kind", "audit.export", "ok", err == nil)
	if err != nil && !sw.started {
		writeErr(w, err)
	}
}
