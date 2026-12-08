// Package control 是设备与可信管理端访问网关控制接口的客户端，以及双方共用的报文定义。
//
// 控制通路独立于业务隧道：走 TLS 1.3，目的地址是安装时固定的网关地址（PRIV-01），
// 服务端身份靠引导文件里的公钥指纹确认，不使用系统根证书、不访问任何公共服务。
// 通路只保护传输；经它取回的对象一律另行验签（docs/dev/11 第 5 节）。
//
// 需求：CL-01、GW-01、POL-05（冷启动控制通路不依赖业务授权）、PRIV-01。
package control

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/keystore"
)

// 路径。邀请码与凭据只放请求体，不进 URL（GW-01、PRIV-01）。
const (
	PathHealth       = "/v1/health"
	PathEnroll       = "/v1/enroll"
	PathAdminPending = "/v1/admin/enroll/pending"
	PathAdminIssue   = "/v1/admin/enroll/issue"
	PathAdminReject  = "/v1/admin/enroll/reject"

	PathAdminPolicy = "/v1/admin/policy/publish"
	PathState       = "/v1/state"
	PathSync        = "/v1/sync"

	ActionPolicy  = "policy.publish"
	ActionSync    = "sync"
	ActionPending = "enroll.pending"
	ActionIssue   = "enroll.issue"
	ActionReject  = "enroll.reject"

	MaxBody = 128 << 10
)

// EnrollRequest 是设备提交入网申请的请求体。
type EnrollRequest struct {
	Invite  string `json:"invite"`
	Request []byte `json:"request"` // 设备签名的 EnrollmentRequest 原文
}

// EnrollStatus 是入网申请的当前状态。
type EnrollStatus struct {
	EnrollmentID string `json:"enrollment_id"`
	State        string `json:"state"` // pending / issued / rejected
	Name         string `json:"name"`
	VirtualIP    string `json:"virtual_ip"`
	Binding      []byte `json:"binding,omitempty"`
	CertPEM      string `json:"cert_pem,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// AdminEnvelope 是管理调用的请求体：正文加上签发端对它的签名凭据。
type AdminEnvelope struct {
	Auth    []byte `json:"auth"`    // 签名的 IssuerRequest
	Payload []byte `json:"payload"` // 具体动作的 JSON 正文
}

type PendingItem struct {
	EnrollmentID string `json:"enrollment_id"`
	CandidateIP  string `json:"candidate_ip"`
	Request      []byte `json:"request"`
	CreatedAt    int64  `json:"created_at"`
}

type PendingResponse struct {
	Items []PendingItem `json:"items"`
}

type IssuePayload struct {
	EnrollmentID string `json:"enrollment_id"`
	Binding      []byte `json:"binding"`
	CertPEM      string `json:"cert_pem"`
}

type RejectPayload struct {
	EnrollmentID string `json:"enrollment_id"`
	Reason       string `json:"reason"`
}

// PolicyPayload 是发布策略的正文：签名的策略快照原文。
type PolicyPayload struct {
	Policy []byte `json:"policy"`
}

// SyncRequest 是设备同步请求：设备授权密钥签署的 DeviceRequest。
type SyncRequest struct {
	Auth []byte `json:"auth"`
	// Ack 可选：设备对“某个策略版本在本机的应用结果”的签名确认（qiao.policy-ack.v1，GW-03）。
	Ack []byte `json:"ack,omitempty"`
}

// StateBundle 是状态签名器交给网关转发的整组对象：一份短期证明与它所绑定的策略、成员、撤销（POL-05、POL-07）。
// 上传不需要调用凭据：每份对象都有签名，网关逐份验证，版本与提交序号不回退。
type StateBundle struct {
	Proof      []byte `json:"proof"`
	Policy     []byte `json:"policy"`
	Membership []byte `json:"membership"`
	Revocation []byte `json:"revocation"`
}

// SyncResponse 是网关给一台设备的同步数据。全部是签名对象的原文，设备逐个验证，不信网关的转述。
// Peers 只含与请求设备之间存在规则的对端的绑定（GW-02：只提供必要的信息）。
//
// Proof、Membership、Revocation 与 Policy 是签名器证明所绑定的同一组对象；没有证明时三者为空，
// 设备此时不放行任何业务流量。
type SyncResponse struct {
	Policy     []byte   `json:"policy,omitempty"`
	Peers      [][]byte `json:"peers"`
	Proof      []byte   `json:"proof,omitempty"`
	Membership []byte   `json:"membership,omitempty"`
	Revocation []byte   `json:"revocation,omitempty"`
}

type Health struct {
	NetworkID string `json:"network_id"`
	Time      int64  `json:"time"`
}

// APIError 是网关返回的错误。Code 稳定，供程序判断；Message 给人看。
type APIError struct {
	Status     int    `json:"-"`
	Code       string `json:"error"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion,omitempty"`
}

func (e *APIError) Error() string { return fmt.Sprintf("网关返回 %s：%s", e.Code, e.Message) }

// 错误码。
const (
	CodeInviteInvalid = "invite_invalid"
	CodeBadRequest    = "bad_request"
	CodeNameTaken     = "name_taken"
	CodePoolFull      = "pool_full"
	CodeNotFound      = "not_found"
	CodeState         = "state_conflict"
	CodeAdminAuth     = "admin_auth"
	CodeDeviceAuth    = "device_auth"
	CodeStale         = "stale_version"
	CodeInternal      = "internal"
)

// ErrPin 表示对端出示的 TLS 公钥不是引导文件里登记的那一把。
var ErrPin = errors.New("control: 网关 TLS 公钥与引导信息中的指纹不符")

// Client 是控制接口客户端。
type Client struct {
	base string
	http *http.Client
}

// NewClient 创建只接受指定公钥指纹的客户端。
func NewClient(gatewayURL, pinHex string) (*Client, error) {
	pin, err := hex.DecodeString(pinHex)
	if err != nil || len(pin) != 32 {
		return nil, fmt.Errorf("control: 指纹格式不正确")
	}
	if !strings.HasPrefix(gatewayURL, "https://") {
		return nil, fmt.Errorf("control: 网关地址必须是 https://")
	}
	tr := &http.Transport{
		Proxy: nil, // 不读环境变量里的代理：控制通路的目的地是固定的
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// 不用系统根证书链；身份完全由下面的公钥指纹比对确定。
			InsecureSkipVerify: true, //nolint:gosec // 见 VerifyPeerCertificate
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return ErrPin
				}
				leaf, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return ErrPin
				}
				got, _ := hex.DecodeString(keystore.TLSPin(leaf))
				if subtle.ConstantTimeCompare(got, pin) != 1 {
					return ErrPin
				}
				return nil
			},
		},
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        2,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Client{base: strings.TrimRight(gatewayURL, "/"), http: &http.Client{Transport: tr, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, ErrPin) || strings.Contains(err.Error(), ErrPin.Error()) {
			return ErrPin
		}
		return fmt.Errorf("control: 无法连接网关 %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return err
	}
	if len(data) > MaxBody {
		return fmt.Errorf("control: 响应过大")
	}
	if resp.StatusCode != http.StatusOK {
		ae := &APIError{Status: resp.StatusCode, Code: CodeInternal, Message: resp.Status}
		_ = json.Unmarshal(data, ae)
		return ae
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// Health 探测网关控制接口。
func (c *Client) Health(ctx context.Context) (*Health, error) {
	var h Health
	return &h, c.do(ctx, http.MethodGet, PathHealth, nil, &h)
}

// Enroll 提交（或重复提交以查询）入网申请。
func (c *Client) Enroll(ctx context.Context, invite string, rawRequest []byte) (*EnrollStatus, error) {
	var s EnrollStatus
	return &s, c.do(ctx, http.MethodPost, PathEnroll, EnrollRequest{Invite: invite, Request: rawRequest}, &s)
}

// Signer 为管理调用生成凭据；由 internal/admin 实现。
type Signer interface {
	SignRequest(action string, body []byte) ([]byte, error)
}

func (c *Client) admin(ctx context.Context, s Signer, path, action string, payload, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	auth, err := s.SignRequest(action, body)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, AdminEnvelope{Auth: auth, Payload: body}, out)
}

// Pending 拉取等待签发的申请。
func (c *Client) Pending(ctx context.Context, s Signer) ([]PendingItem, error) {
	var r PendingResponse
	err := c.admin(ctx, s, PathAdminPending, ActionPending, struct{}{}, &r)
	return r.Items, err
}

// Issue 把签发结果送回网关。
func (c *Client) Issue(ctx context.Context, s Signer, p IssuePayload) error {
	return c.admin(ctx, s, PathAdminIssue, ActionIssue, p, nil)
}

// Reject 拒绝一条申请。
func (c *Client) Reject(ctx context.Context, s Signer, p RejectPayload) error {
	return c.admin(ctx, s, PathAdminReject, ActionReject, p, nil)
}

// PublishPolicy 把签名的策略快照交给网关分发。
func (c *Client) PublishPolicy(ctx context.Context, s Signer, policy []byte) error {
	return c.admin(ctx, s, PathAdminPolicy, ActionPolicy, PolicyPayload{Policy: policy}, nil)
}

// Sync 拉取本设备的同步数据。auth 是设备签署的 DeviceRequest。
func (c *Client) Sync(ctx context.Context, auth []byte) (*SyncResponse, error) {
	return c.SyncAck(ctx, auth, nil)
}

// SyncAck 同步并顺带交上本机的策略应用确认。
func (c *Client) SyncAck(ctx context.Context, auth, ack []byte) (*SyncResponse, error) {
	var r SyncResponse
	err := c.do(ctx, http.MethodPost, PathSync, SyncRequest{Auth: auth, Ack: ack}, &r)
	return &r, err
}

// PushState 把签名器的一组对象交给网关。
func (c *Client) PushState(ctx context.Context, b StateBundle) error {
	return c.do(ctx, http.MethodPost, PathState, b, nil)
}
