package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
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
}

const (
	maxBody     = 16 << 10
	maxConns    = 64
	maxWait     = 60 * time.Second
	pollEvery   = 300 * time.Millisecond
	headerLimit = 8 << 10
)

type callerKey struct{}

// Server 是本机接口的服务端。
type Server struct {
	Backend Backend
	Auth    *Authorizer
	Log     *slog.Logger
}

// limitListener 限制同时打开的连接数，避免本机进程用大量连接拖住服务。
type limitListener struct {
	net.Listener
	sem chan struct{}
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
		select {
		case l.sem <- struct{}{}:
			var once bool
			return &limitConn{Conn: c, release: func() {
				if !once {
					once = true
					<-l.sem
				}
			}}, nil
		default:
			c.Close() // 已满：直接关掉
		}
	}
}

// Serve 在 ln 上提供服务，直到 ctx 结束。
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.guard(RoleRead, "status", s.status))
	mux.HandleFunc("GET /v1/events", s.guard(RoleRead, "events", s.events))
	mux.HandleFunc("GET /v1/connections", s.guard(RoleRead, "connections", s.links))
	mux.HandleFunc("POST /v1/ops", s.guard(RoleOperate, "", s.ops))
	mux.HandleFunc("POST /v1/check", s.guard(RoleOperate, "check", s.check))
	srv := &http.Server{
		Handler:           mux,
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
	err := srv.Serve(&limitListener{Listener: ln, sem: make(chan struct{}, maxConns)})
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
	s.Log.Warn("本机接口拒绝越权调用", "uid", c.UID, "pid", c.PID, "action", action, "object", object)
	s.Backend.Denied(ctx, c, action, object)
}

func validKind(k string) bool {
	switch k {
	case OpRequest, OpDraft, OpSubmit, OpEdit, OpCancel, OpApprove, OpDeny, OpWithdraw, OpDelete:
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
