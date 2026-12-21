// Package endpoint 是设备端的本地状态与入网流程（CL-01）。
//
// 目录布局（默认 /var/lib/qiao，0700）：
//
//	bootstrap.json   引导信息（信任根 + 网关地址与 TLS 指纹），公开内容
//	auth.key audit.key tunnel.key   三把私钥，各自加密保存（internal/keystore）
//	invite.pending   尚未完成入网时保存的邀请码，0600；入网完成或放弃后删除
//	state.json       入网阶段与结果摘要
//	binding.cbor cert.pem   签发端签发、本机验证过的设备绑定与隧道证书
package endpoint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/keystore"
)

// 客户端状态目录里数据库之外的文件（本包与 freshness、hostnet 写的 .json、.cbor、guard.nft）的格式版本，
// 记在 format.json（store.CheckFormat；ADR 0028“限度”）。改这些文件的格式时：
//   - 只加旧程序会忽略的内容、旧程序照样读得对：StateFormat 加一，StateFormatMinReader 不动；
//   - 旧程序会读错：两个都抬到新版本，并在 ADR 0028 写明回退时要换回快照。
const (
	StateFormat          = 1
	StateFormatMinReader = 1
)

const (
	fileBootstrap = "bootstrap.json"
	fileAuth      = "auth.key"
	fileAudit     = "audit.key"
	fileTunnel    = "tunnel.key"
	fileInvite    = "invite.pending"
	fileState     = "state.json"
	fileBinding   = "binding.cbor"
	fileCert      = "cert.pem"
)

// Phase 是入网阶段。
type Phase string

const (
	PhaseNone     Phase = ""         // 尚未提交申请
	PhasePending  Phase = "pending"  // 已提交，等待签发端批准
	PhaseEnrolled Phase = "enrolled" // 已注册待激活：持有验证过的绑定与证书
	PhaseRejected Phase = "rejected" // 被签发端拒绝
)

var (
	ErrTrustMismatch = errors.New("endpoint: 引导信息的信任根指纹与带外核对的值不符")
	ErrOtherNetwork  = errors.New("endpoint: 本机已属于另一个网络，重新入网前须先明确退网")
	ErrNoInvite      = errors.New("endpoint: 需要邀请码")
	ErrRejected      = errors.New("endpoint: 入网申请已被拒绝")
)

// State 是 state.json 的内容。不含任何秘密。
type State struct {
	Phase        Phase  `json:"phase"`
	NetworkID    string `json:"network_id"`
	Name         string `json:"name"`
	EnrollmentID string `json:"enrollment_id,omitempty"`
	VirtualIP    string `json:"virtual_ip,omitempty"`
	DeviceID     string `json:"device_id,omitempty"`
	Fingerprint  string `json:"fingerprint"` // 本机授权公钥完整指纹
	Reason       string `json:"reason,omitempty"`
	UpdatedAt    int64  `json:"updated_at"`
}

// Options 是一次安装/入网调用的输入。
type Options struct {
	Dir           string
	Bootstrap     *core.Bootstrap // 首次必填；重入时可为 nil，使用已保存的
	ExpectTrustFP string          // 带外核对的信任根指纹；首次必填
	Invite        string          // 首次必填；重入时使用已保存的
	Name          string
	Secret        []byte // 密钥文件的解锁秘密
	KDF           keystore.KDFParams
	Now           func() time.Time
	NewClient     func(url, pin string) (Enroller, error) // 测试注入；默认 control.NewClient
}

// Enroller 是入网需要的网关接口。
type Enroller interface {
	Enroll(ctx context.Context, invite string, rawRequest []byte) (*control.EnrollStatus, error)
}

// Enroll 执行（或继续）入网。它可以反复调用：
//   - 首次：保存引导信息、生成密钥、提交申请；
//   - 待批准时：重新查询，批准后验证并保存签发结果；
//   - 已注册：不联系网关，直接返回当前状态，密钥与身份原样保留。
func Enroll(ctx context.Context, o Options) (*State, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.NewClient == nil {
		o.NewClient = func(url, pin string) (Enroller, error) { return control.NewClient(url, pin) }
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(o.Dir, 0o700); err != nil {
		return nil, err
	}

	// 1. 引导信息与信任根。
	boot, err := loadBootstrap(o.Dir)
	switch {
	case err == nil:
		if o.Bootstrap != nil && o.Bootstrap.Trust.Fingerprint() != boot.Trust.Fingerprint() {
			return nil, ErrOtherNetwork
		}
	case errors.Is(err, os.ErrNotExist):
		if o.Bootstrap == nil {
			return nil, fmt.Errorf("endpoint: 需要引导文件")
		}
		if err := o.Bootstrap.Validate(); err != nil {
			return nil, err
		}
		// 信任根不能因为“文件是这么写的”就接受：必须与操作者带外拿到的指纹一致。
		if !core.EqualFingerprint(o.Bootstrap.Trust.Fingerprint(), o.ExpectTrustFP) {
			return nil, ErrTrustMismatch
		}
		boot = o.Bootstrap
		data, _ := json.MarshalIndent(boot, "", "  ")
		if err := writeAtomic(filepath.Join(o.Dir, fileBootstrap), data, 0o644); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}

	// 2. 已注册：验证落盘的结果仍然自洽后直接返回。
	st, _ := LoadState(o.Dir)
	if st != nil && st.Phase == PhaseEnrolled {
		if _, err := LoadEnrolled(o.Dir, o.Now()); err != nil {
			return nil, fmt.Errorf("endpoint: 已保存的身份无法通过验证: %w", err)
		}
		return st, nil
	}

	// 3. 密钥：已有则沿用，没有才生成。
	keys, err := ensureKeys(o.Dir, o.Secret, o.KDF)
	if err != nil {
		return nil, err
	}
	fp := core.KeyFingerprint(keys.auth.Public())
	// 被拒绝后：不带新邀请码的重入照旧报被拒；带了新邀请码就是重新申请（密钥沿用，网关让旧申请让位）。
	if st != nil && st.Phase == PhaseRejected && o.Invite == "" {
		return st, ErrRejected
	}

	// 4. 邀请码：首次保存到受限文件，之后重入从文件读。
	invite := o.Invite
	if invite == "" {
		b, err := keystore.ReadSecretFile(filepath.Join(o.Dir, fileInvite))
		if err != nil {
			return nil, ErrNoInvite
		}
		invite = string(b)
	} else if err := writeAtomic(filepath.Join(o.Dir, fileInvite), []byte(invite+"\n"), 0o600); err != nil {
		return nil, err
	}
	name := o.Name
	if name == "" && st != nil {
		name = st.Name
	}
	display, _, err := identity.NormalizeName(name)
	if err != nil {
		return nil, err
	}

	// 5. 提交或查询。
	raw, err := core.Sign(keys.auth, core.EnrollmentRequest{NetworkID: boot.Trust.NetworkID, Challenge: core.EnrollChallenge(invite),
		RequestedName: display, TunnelPublicKey: keys.tunnel.Public(), AuthPublicKey: keys.auth.Public(), AuditPublicKey: keys.audit.Public(), CreatedAt: o.Now().Unix()})
	if err != nil {
		return nil, err
	}
	cl, err := o.NewClient(boot.GatewayURL, boot.GatewayPin)
	if err != nil {
		return nil, err
	}
	res, err := cl.Enroll(ctx, invite, raw)
	if err != nil {
		return nil, err
	}
	out := &State{NetworkID: boot.Trust.NetworkID, Name: res.Name, EnrollmentID: res.EnrollmentID, Fingerprint: fp, UpdatedAt: o.Now().Unix()}
	switch res.State {
	case "pending":
		out.Phase, out.VirtualIP = PhasePending, ""
	case "rejected":
		out.Phase, out.Reason = PhaseRejected, res.Reason
		_ = os.Remove(filepath.Join(o.Dir, fileInvite))
		if err := saveState(o.Dir, out); err != nil {
			return nil, err
		}
		return out, ErrRejected
	case "issued":
		// 网关给的东西不因为来自网关就可信：用信任根验签，并核对确实是签给本机这三把公钥的。
		b, _, err := identity.VerifyIssued(&boot.Trust, res.Binding, []byte(res.CertPEM),
			identity.DeviceKeys{Tunnel: keys.tunnel.Public(), Auth: keys.auth.Public(), Audit: keys.audit.Public()}, o.Now())
		if err != nil {
			return nil, fmt.Errorf("endpoint: 网关返回的签发结果未通过验证，未保存: %w", err)
		}
		if err := writeAtomic(filepath.Join(o.Dir, fileBinding), res.Binding, 0o644); err != nil {
			return nil, err
		}
		if err := writeAtomic(filepath.Join(o.Dir, fileCert), []byte(res.CertPEM), 0o644); err != nil {
			return nil, err
		}
		out.Phase, out.VirtualIP, out.DeviceID = PhaseEnrolled, b.VirtualIP, b.DeviceID
	default:
		return nil, fmt.Errorf("endpoint: 网关返回了未知状态 %q", res.State)
	}
	if err := saveState(o.Dir, out); err != nil {
		return nil, err
	}
	if out.Phase == PhaseEnrolled {
		_ = os.Remove(filepath.Join(o.Dir, fileInvite)) // 邀请已用完，不再保留
	}
	return out, nil
}

// Abandon 清除未完成的入网：删除保存的邀请码与待批准状态。密钥保留，已注册的身份不受影响。
func Abandon(dir string) error {
	st, _ := LoadState(dir)
	if st != nil && st.Phase == PhaseEnrolled {
		return fmt.Errorf("endpoint: 本机已注册；退网请走撤销流程")
	}
	for _, f := range []string{fileInvite, fileState} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

type keySet struct {
	auth, audit *keystore.Key
	tunnel      *keystore.TunnelKey
}

func ensureKeys(dir string, secret []byte, kdf keystore.KDFParams) (*keySet, error) {
	ks := &keySet{}
	sign := func(file string, p core.Purpose) (*keystore.Key, error) {
		path := filepath.Join(dir, file)
		k, err := keystore.Load(path, secret, p)
		if errors.Is(err, os.ErrNotExist) {
			if k, err = keystore.Generate(p); err != nil {
				return nil, err
			}
			blob, err := keystore.Seal(k, secret, kdf)
			if err != nil {
				return nil, err
			}
			return k, keystore.Save(path, blob)
		}
		return k, err
	}
	var err error
	if ks.auth, err = sign(fileAuth, core.PurposeDeviceAuth); err != nil {
		return nil, fmt.Errorf("授权密钥: %w", err)
	}
	if ks.audit, err = sign(fileAudit, core.PurposeDeviceAudit); err != nil {
		return nil, fmt.Errorf("审计密钥: %w", err)
	}
	tpath := filepath.Join(dir, fileTunnel)
	ks.tunnel, err = keystore.LoadTunnel(tpath, secret)
	if errors.Is(err, os.ErrNotExist) {
		if ks.tunnel, err = keystore.GenerateTunnel(); err != nil {
			return nil, err
		}
		blob, err := keystore.SealTunnel(ks.tunnel, secret, kdf)
		if err != nil {
			return nil, err
		}
		if err := keystore.Save(tpath, blob); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, fmt.Errorf("隧道密钥: %w", err)
	}
	return ks, nil
}

func loadBootstrap(dir string) (*core.Bootstrap, error) {
	data, err := os.ReadFile(filepath.Join(dir, fileBootstrap))
	if err != nil {
		return nil, err
	}
	return core.ParseBootstrap(data)
}

// LoadBootstrap 读取已保存的引导信息。
func LoadBootstrap(dir string) (*core.Bootstrap, error) { return loadBootstrap(dir) }

// LoadState 读取 state.json。
func LoadState(dir string) (*State, error) {
	data, err := os.ReadFile(filepath.Join(dir, fileState))
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func saveState(dir string, s *State) error {
	data, _ := json.MarshalIndent(s, "", "  ")
	return writeAtomic(filepath.Join(dir, fileState), data, 0o644)
}

// Enrolled 是一台已注册设备经验证的身份。不需要解锁秘密即可载入。
type Enrolled struct {
	Bootstrap  *core.Bootstrap
	Binding    *core.DeviceBinding
	BindingRaw []byte // 设备绑定的签名原文：导出审计日志时随附，供离线验证
	State      *State
	CertPEM    []byte
}

// LoadEnrolled 载入并重新验证已注册的身份：绑定的签名、证书、两者的一致性，
// 以及它们对应的确实是本机密钥文件里的公钥。state.json 只是摘要，不作为依据。
func LoadEnrolled(dir string, now time.Time) (*Enrolled, error) {
	boot, err := loadBootstrap(dir)
	if err != nil {
		return nil, err
	}
	st, err := LoadState(dir)
	if err != nil {
		return nil, err
	}
	if st.Phase != PhaseEnrolled {
		return nil, fmt.Errorf("endpoint: 本机尚未完成入网（当前阶段 %q）", st.Phase)
	}
	p, err := loadPair(dir, now) // 续证替换到一半时取续证日志里的一对
	if err != nil {
		return nil, err
	}
	return &Enrolled{Bootstrap: boot, Binding: p.binding, BindingRaw: p.bindingRaw, State: st, CertPEM: p.certPEM}, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// 改名也要落盘：高水位“先落盘再使用”，断电后不能退回旧值。
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
