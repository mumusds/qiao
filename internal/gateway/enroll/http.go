package enroll

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/recovery"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/tunnel/nebcert"
)

// Handler 返回只含入网接口的处理器。日志只记动作与结果，不记邀请码、申请原文或凭据。
func (s *Service) Handler(l *slog.Logger) http.Handler { return s.Mux(l) }

// Mux 返回挂好入网接口的路由，供网关再挂其他服务的接口。
func (s *Service) Mux(l *slog.Logger) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+control.PathHealth, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, control.Health{NetworkID: s.trust.NetworkID, Time: s.now().Unix()})
	})
	mux.HandleFunc("POST "+control.PathEnroll, func(w http.ResponseWriter, r *http.Request) {
		// 按来源地址限速（GW-01）：邀请码是 160 位随机数猜不出来，限速是为了不让一个来源
		// 用大量无效申请占满日志与验签开销。只取连接的对端地址，不信任转发头。
		if lim, src := s.limit.Load(), sourceOf(r); lim != nil && !s.limiter.Allow("enroll/"+SourceKey(r.RemoteAddr), *lim, s.now()) {
			l.Info("入网申请被限速", "source", src)
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusTooManyRequests, control.APIError{Code: control.CodeRateLimited, Message: "请求过于频繁，请稍后再试"})
			return
		}
		var req control.EnrollRequest
		if !readJSON(w, r, &req) {
			return
		}
		e, err := s.Enroll(r.Context(), req.Invite, req.Request)
		if err != nil {
			l.Info("入网申请被拒", "reason", codeOf(err))
			writeErr(w, err)
			return
		}
		l.Info("入网申请", "enrollment", e.ID, "state", string(e.State))
		writeJSON(w, http.StatusOK, statusOf(e))
	})
	admin := func(path, action string, fn func(r *http.Request, payload []byte) (any, error)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			var env control.AdminEnvelope
			if !readJSON(w, r, &env) {
				return
			}
			if err := s.CheckAdmin(r.Context(), env.Auth, action, env.Payload); err != nil {
				l.Warn("管理调用凭据无效", "action", action)
				writeErr(w, err)
				return
			}
			out, err := fn(r, env.Payload)
			if err != nil {
				l.Info("管理调用失败", "action", action, "reason", codeOf(err))
				writeErr(w, err)
				return
			}
			l.Info("管理调用", "action", action)
			if out == nil {
				out = struct{}{}
			}
			writeJSON(w, http.StatusOK, out)
		})
	}
	admin(control.PathAdminPending, control.ActionPending, func(r *http.Request, _ []byte) (any, error) {
		list, err := s.Pending(r.Context())
		if err != nil {
			return nil, err
		}
		resp := control.PendingResponse{Items: []control.PendingItem{}}
		for _, e := range list {
			resp.Items = append(resp.Items, control.PendingItem{EnrollmentID: e.ID, CandidateIP: e.VirtualIP, Request: e.Request, CreatedAt: e.CreatedAt.Unix()})
		}
		return resp, nil
	})
	admin(control.PathAdminIssue, control.ActionIssue, func(r *http.Request, payload []byte) (any, error) {
		var p control.IssuePayload
		if err := json.Unmarshal(payload, &p); err != nil {
			return nil, ErrBadRequest
		}
		return nil, s.Issue(r.Context(), p.EnrollmentID, p.Binding, []byte(p.CertPEM), p.Name)
	})
	admin(control.PathAdminRenew, control.ActionRenew, func(r *http.Request, payload []byte) (any, error) {
		var p control.RenewPayload
		if err := json.Unmarshal(payload, &p); err != nil {
			return nil, ErrBadRequest
		}
		var b core.DeviceBinding
		if err := s.Renew(r.Context(), p.Binding, []byte(p.CertPEM)); err != nil {
			return nil, err
		}
		if core.Verify(p.Binding, s.trust.NetworkID, s.trust.Resolver(), &b) == nil {
			s.event(r.Context(), sourceOf(r), "device.renew", b.DeviceID,
				fmt.Sprintf("换发隧道证书：绑定第 %d 版，证书指纹 %s，有效至 %s", b.BindingVersion, b.CertFingerprint, time.Unix(b.NotAfter, 0).Format("2006-01-02 15:04")))
		}
		return nil, nil
	})
	admin(control.PathAdminName, control.ActionName, func(r *http.Request, payload []byte) (any, error) {
		var p control.NamePayload
		if err := json.Unmarshal(payload, &p); err != nil {
			return nil, ErrBadRequest
		}
		old, err := s.Rename(r.Context(), p.Name)
		if err != nil {
			return nil, err
		}
		var n core.DeviceName
		if old != "" && core.Verify(p.Name, s.trust.NetworkID, s.trust.Resolver(), &n) == nil {
			s.event(r.Context(), sourceOf(r), "device.rename", n.DeviceID, fmt.Sprintf("%s → %s（名称第 %d 版）", old, n.Name, n.NameVersion))
		}
		return nil, nil
	})
	admin(control.PathAdminRedeliver, control.ActionRedeliver, func(r *http.Request, payload []byte) (any, error) {
		var p control.RedeliverPayload
		if err := json.Unmarshal(payload, &p); err != nil {
			return nil, ErrBadRequest
		}
		if err := s.Redeliver(r.Context(), p.Binding, []byte(p.CertPEM), p.Name); err != nil {
			return nil, err
		}
		var b core.DeviceBinding
		if core.Verify(p.Binding, s.trust.NetworkID, s.trust.Resolver(), &b) == nil {
			s.event(r.Context(), sourceOf(r), "device.redeliver", b.DeviceID, fmt.Sprintf("网关恢复后补登：地址 %s，绑定第 %d 版", b.VirtualIP, b.BindingVersion))
		}
		return nil, nil
	})
	admin(control.PathAdminReject, control.ActionReject, func(r *http.Request, payload []byte) (any, error) {
		var p control.RejectPayload
		if err := json.Unmarshal(payload, &p); err != nil {
			return nil, ErrBadRequest
		}
		return nil, s.Reject(r.Context(), p.EnrollmentID, p.Reason)
	})
	return mux
}

func statusOf(e *Enrollment) control.EnrollStatus {
	st := control.EnrollStatus{EnrollmentID: e.ID, State: string(e.State), Name: e.Name, VirtualIP: e.VirtualIP, Reason: e.Reason}
	if e.State == StateIssued {
		st.Binding, st.CertPEM = e.Binding, e.CertPEM
	}
	return st
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, control.MaxBody))
	if err != nil || json.Unmarshal(data, v) != nil {
		writeJSON(w, http.StatusBadRequest, control.APIError{Code: control.CodeBadRequest, Message: "请求体无法解析或过大"})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func codeOf(err error) string {
	_, ae := toAPIError(err)
	return ae.Code
}

func toAPIError(err error) (int, control.APIError) {
	var nt *NameTakenError
	switch {
	case errors.As(err, &nt):
		return http.StatusConflict, control.APIError{Code: control.CodeNameTaken, Message: nt.Error(), Suggestion: nt.Suggestion}
	case errors.Is(err, ErrInviteInvalid):
		return http.StatusForbidden, control.APIError{Code: control.CodeInviteInvalid, Message: ErrInviteInvalid.Error()}
	case errors.Is(err, ErrAdminAuth):
		return http.StatusUnauthorized, control.APIError{Code: control.CodeAdminAuth, Message: ErrAdminAuth.Error()}
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, control.APIError{Code: control.CodeNotFound, Message: ErrNotFound.Error()}
	case errors.Is(err, ErrState):
		return http.StatusConflict, control.APIError{Code: control.CodeState, Message: err.Error()}
	case errors.Is(err, recovery.ErrActive):
		return http.StatusConflict, control.APIError{Code: control.CodeRecovering, Message: recovery.ErrActive.Error()}
	case errors.Is(err, ErrPoolFull):
		return http.StatusConflict, control.APIError{Code: control.CodePoolFull, Message: ErrPoolFull.Error()}
	case errors.Is(err, ErrBadRequest), errors.Is(err, identity.ErrIssuedMismatch), errors.Is(err, nebcert.ErrNonConforming), isVerifyErr(err):
		return http.StatusBadRequest, control.APIError{Code: control.CodeBadRequest, Message: err.Error()}
	}
	if store.IsStorage(err) {
		return http.StatusServiceUnavailable, control.APIError{Code: control.CodeStorage, Message: control.StorageText}
	}
	// 内部错误的细节不回给调用方。
	return http.StatusInternalServerError, control.APIError{Code: control.CodeInternal, Message: "网关内部错误"}
}

func isVerifyErr(err error) bool {
	for _, e := range []error{core.ErrMalformed, core.ErrBadSignature, core.ErrUnknownKey, core.ErrWrongPurpose, core.ErrWrongNetwork,
		core.ErrNotCanonical, core.ErrTooLarge, core.ErrWrongMsgType, core.ErrUnsupportedAlg} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func writeErr(w http.ResponseWriter, err error) {
	status, ae := toAPIError(err)
	writeJSON(w, status, ae)
}

// sourceOf 取连接的对端地址（不信任转发头），写进日志与操作记录。
func sourceOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// SourceKey 把对端地址换成按来源限速用的键：IPv4 取整个地址；IPv6 取 /64，
// 因为一个 IPv6 用户通常握有整个 /64，逐个地址计数等于不限。网站的登录限速用同一个键。
func SourceKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	p, _ := ip.Prefix(64)
	return p.String()
}
