package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 发行元数据（ADR 0027）。两份文件都按收到的原始字节验签，验过才解析；解析拒绝未知字段与重复键。

const (
	TypeRoot     = "qiao-release-root"
	TypeManifest = "qiao-release-manifest"
	// MaxMetaSize 与 MaxSigSize：先查大小再读，元数据不会把内存撑满。
	MaxMetaSize = 1 << 20
	MaxSigSize  = 64 << 10
)

var (
	ErrSignature = errors.New("release: 签名不足阈值")
	ErrExpired   = errors.New("release: 元数据已过期")
	ErrRollback  = errors.New("release: 比本机已见过的旧")
	ErrBadMeta   = errors.New("release: 元数据不合规")
	ErrFile      = errors.New("release: 文件与清单不符")
	ErrPackage   = errors.New("release: 包的内容不合规")
)

// Key 是元数据里登记的一把公钥。ID 是它的指纹（与 ssh-keygen -l 的写法相同）。
type Key struct {
	ID     string `json:"id"`
	Public string `json:"public"`
}

// Role 是一个签署角色：哪些密钥、至少几把签名。
type Role struct {
	Keys      []string `json:"keys"`
	Threshold int      `json:"threshold"`
}

// Root 是发布根（root.json）：发布者的密钥与两个角色。由 root 角色签。
type Root struct {
	Type    string    `json:"type"`
	Version uint64    `json:"version"`
	Expires time.Time `json:"expires"`
	Keys    []Key     `json:"keys"`
	Root    Role      `json:"root"`
	Release Role      `json:"release"`
}

// File 是清单里的一个分发文件。
type File struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Component string `json:"component,omitempty"`
	Platform  string `json:"platform,omitempty"`
}

// Manifest 是发行清单（release.json）。由 release 角色签。
type Manifest struct {
	Type            string    `json:"type"`
	Version         string    `json:"version"`
	Sequence        uint64    `json:"sequence"`
	Expires         time.Time `json:"expires"`
	MinSecure       string    `json:"min_secure_version"`
	Commit          string    `json:"commit"`
	SourceDateEpoch int64     `json:"source_date_epoch"`
	Files           []File    `json:"files"`
}

// Encode 写出元数据原文（缩进的 JSON，末尾换行）。签名针对这份原文。
func Encode(v any) ([]byte, error) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// decodeStrict 解析 JSON：拒绝未知字段、重复键与尾随内容。
func decodeStrict(raw []byte, v any) error {
	if len(raw) > MaxMetaSize {
		return fmt.Errorf("%w：超过 %d 字节", ErrBadMeta, MaxMetaSize)
	}
	if err := noDuplicateKeys(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("%w：%v", ErrBadMeta, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("%w：JSON 之后还有内容", ErrBadMeta)
	}
	return nil
}

// noDuplicateKeys 逐个记号走一遍，任何对象里出现重复键即拒绝（encoding/json 默认取最后一个，不报错）。
func noDuplicateKeys(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		obj  bool
		keys map[string]bool
		key  bool // 下一个记号是键
	}
	var stack []*frame
	for {
		t, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w：%v", ErrBadMeta, err)
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if d, ok := t.(json.Delim); top != nil && top.obj && top.key && !(ok && d == '}') {
			k, _ := t.(string)
			if top.keys[k] {
				return fmt.Errorf("%w：重复的键 %q", ErrBadMeta, k)
			}
			top.keys[k] = true
			top.key = false
			continue
		}
		switch t {
		case json.Delim('{'):
			stack = append(stack, &frame{obj: true, keys: map[string]bool{}, key: true})
			continue
		case json.Delim('['):
			stack = append(stack, &frame{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 && stack[len(stack)-1].obj {
			stack[len(stack)-1].key = true
		}
	}
}

// ParseRoot 解析并检查一份根（不验签）。
func ParseRoot(raw []byte) (*Root, error) {
	var r Root
	if err := decodeStrict(raw, &r); err != nil {
		return nil, err
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	return &r, nil
}

func (r *Root) check() error {
	if r.Type != TypeRoot || r.Version == 0 || r.Expires.IsZero() {
		return fmt.Errorf("%w：根的类型、版本或到期时刻不对", ErrBadMeta)
	}
	if len(r.Keys) == 0 {
		return fmt.Errorf("%w：根里没有密钥", ErrBadMeta)
	}
	known := map[string]bool{}
	for _, k := range r.Keys {
		pub, err := ParseAuthorizedKey(k.Public)
		if err != nil {
			return fmt.Errorf("%w：%v", ErrBadMeta, err)
		}
		if KeyID(pub) != k.ID || known[k.ID] {
			return fmt.Errorf("%w：密钥 %s 的指纹不符或重复", ErrBadMeta, k.ID)
		}
		known[k.ID] = true
	}
	inRoot := map[string]bool{}
	for name, role := range map[string]Role{"root": r.Root, "release": r.Release} {
		if role.Threshold < 1 || role.Threshold > len(role.Keys) {
			return fmt.Errorf("%w：%s 角色的阈值 %d 不在 1～%d", ErrBadMeta, name, role.Threshold, len(role.Keys))
		}
		seen := map[string]bool{}
		for _, id := range role.Keys {
			if !known[id] || seen[id] {
				return fmt.Errorf("%w：%s 角色的密钥 %s 未登记或重复", ErrBadMeta, name, id)
			}
			seen[id] = true
		}
		if name == "root" {
			inRoot = seen
		}
	}
	// 签根的密钥与签清单的密钥分开（ID-02）：同一把不能兼任两个角色。
	for _, id := range r.Release.Keys {
		if inRoot[id] {
			return fmt.Errorf("%w：密钥 %s 同时在 root 与 release 角色里", ErrBadMeta, id)
		}
	}
	return nil
}

func (r *Root) role(ro Role) map[string]ed25519.PublicKey {
	m := map[string]ed25519.PublicKey{}
	for _, id := range ro.Keys {
		for _, k := range r.Keys {
			if k.ID == id {
				pub, _ := ParseAuthorizedKey(k.Public) // check 已核对过
				m[id] = pub
			}
		}
	}
	return m
}

func (r *Root) verifyRole(ro Role, msg, sig []byte) error {
	if len(sig) > MaxSigSize {
		return fmt.Errorf("%w：签名文件过大", ErrSignature)
	}
	n, err := countValid(msg, sig, r.role(ro))
	if err != nil {
		return fmt.Errorf("%w：%v", ErrSignature, err)
	}
	if n < ro.Threshold {
		return fmt.Errorf("%w：有效签名 %d 个，须 %d 个", ErrSignature, n, ro.Threshold)
	}
	return nil
}

// TrustRoot 核对首次给出的根：原文的 SHA-256 须等于经独立途径得到的指纹，并且由它自己的 root 角色签署。
func TrustRoot(raw, sig []byte, fingerprint string) (*Root, error) {
	if Fingerprint(raw) != strings.TrimSpace(fingerprint) {
		return nil, fmt.Errorf("%w：根的指纹是 %s，与给出的 %s 不符", ErrSignature, Fingerprint(raw), fingerprint)
	}
	r, err := ParseRoot(raw)
	if err != nil {
		return nil, err
	}
	if err := r.verifyRole(r.Root, raw, sig); err != nil {
		return nil, err
	}
	return r, nil
}

// Fingerprint 是根原文的指纹：SHA256: 加十六进制。发布者经独立途径公布它。
func Fingerprint(raw []byte) string {
	s := sha256.Sum256(raw)
	return "SHA256:" + hex.EncodeToString(s[:])
}

// Advance 从当前根前进到下一版：版本须恰好加一，并同时满足当前根与新根各自的 root 阈值（TUF 的根轮换）。
// 中间版本过期不要紧，链上最后一版的到期由调用方核对。
func Advance(cur *Root, raw, sig []byte) (*Root, error) {
	next, err := ParseRoot(raw)
	if err != nil {
		return nil, err
	}
	if next.Version != cur.Version+1 {
		return nil, fmt.Errorf("%w：根的版本 %d 不是 %d 的下一版", ErrRollback, next.Version, cur.Version)
	}
	if err := cur.verifyRole(cur.Root, raw, sig); err != nil {
		return nil, fmt.Errorf("第 %d 版根未获第 %d 版根认可：%w", next.Version, cur.Version, err)
	}
	if err := next.verifyRole(next.Root, raw, sig); err != nil {
		return nil, fmt.Errorf("第 %d 版根未获自己的密钥认可：%w", next.Version, err)
	}
	return next, nil
}

// State 是本机记下的高水位：只增不减。
type State struct {
	RootVersion    uint64 `json:"root_version"`
	Sequence       uint64 `json:"sequence"`
	ManifestSHA256 string `json:"manifest_sha256"`
	MinSecure      string `json:"min_secure_version"`
}

var (
	versionRE = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?$`)
	commitRE  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hashRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
)

// ValidVersion 判断版本号写法（vX.Y.Z 或 vX.Y.Z-预发布）。
func ValidVersion(v string) bool { return versionRE.MatchString(v) }

// CompareVersions 按语义化版本比较：-1、0、1。预发布低于同号的正式版；预发布标识逐段比较。
// 调用方须先用 ValidVersion 核对。
func CompareVersions(a, b string) int {
	ma, mb := versionRE.FindStringSubmatch(a), versionRE.FindStringSubmatch(b)
	for i := 1; i <= 3; i++ {
		x, _ := strconv.ParseUint(ma[i], 10, 64)
		y, _ := strconv.ParseUint(mb[i], 10, 64)
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	pa, pb := ma[4], mb[4]
	switch {
	case pa == pb:
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	}
	sa, sb := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < len(sa) && i < len(sb); i++ {
		if c := comparePre(sa[i], sb[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(sa) < len(sb):
		return -1
	case len(sa) > len(sb):
		return 1
	}
	return 0
}

func comparePre(a, b string) int {
	x, ea := strconv.ParseUint(a, 10, 64)
	y, eb := strconv.ParseUint(b, 10, 64)
	switch {
	case ea == nil && eb == nil:
		if x < y {
			return -1
		} else if x > y {
			return 1
		}
		return 0
	case ea == nil:
		return -1 // 数字标识低于字母标识
	case eb == nil:
		return 1
	}
	return strings.Compare(a, b)
}

// VerifyManifest 核对清单（ADR 0027 第 6 节第 2～4 步）：release 角色的签名达到阈值、清单与根都未过期、
// 序号不低于本机高水位（相等时原文须相同）、载荷版本不低于最低安全版本与本机记下的最高最低安全版本。
func VerifyManifest(root *Root, raw, sig []byte, now time.Time, st State) (*Manifest, error) {
	if !now.Before(root.Expires) {
		return nil, fmt.Errorf("%w：发布根第 %d 版已于 %s 到期", ErrExpired, root.Version, root.Expires.UTC().Format(time.RFC3339))
	}
	if err := root.verifyRole(root.Release, raw, sig); err != nil {
		return nil, err
	}
	var m Manifest
	if err := decodeStrict(raw, &m); err != nil {
		return nil, err
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	if !now.Before(m.Expires) {
		return nil, fmt.Errorf("%w：清单已于 %s 到期", ErrExpired, m.Expires.UTC().Format(time.RFC3339))
	}
	sum := sha256.Sum256(raw)
	switch {
	case m.Sequence < st.Sequence:
		return nil, fmt.Errorf("%w：清单序号 %d 低于本机已见过的 %d", ErrRollback, m.Sequence, st.Sequence)
	case m.Sequence == st.Sequence && st.ManifestSHA256 != "" && hex.EncodeToString(sum[:]) != st.ManifestSHA256:
		return nil, fmt.Errorf("%w：同一序号 %d 的清单内容不同", ErrRollback, m.Sequence)
	}
	if CompareVersions(m.Version, m.MinSecure) < 0 {
		return nil, fmt.Errorf("%w：版本 %s 低于清单自己的最低安全版本 %s", ErrRollback, m.Version, m.MinSecure)
	}
	if st.MinSecure != "" && CompareVersions(m.Version, st.MinSecure) < 0 {
		return nil, fmt.Errorf("%w：版本 %s 低于本机记下的最低安全版本 %s", ErrRollback, m.Version, st.MinSecure)
	}
	return &m, nil
}

func (m *Manifest) check() error {
	if m.Type != TypeManifest || m.Sequence == 0 || m.Expires.IsZero() {
		return fmt.Errorf("%w：清单的类型、序号或到期时刻不对", ErrBadMeta)
	}
	if !ValidVersion(m.Version) || !ValidVersion(m.MinSecure) || !commitRE.MatchString(m.Commit) {
		return fmt.Errorf("%w：版本、最低安全版本或提交的写法不对", ErrBadMeta)
	}
	if len(m.Files) == 0 {
		return fmt.Errorf("%w：清单里没有文件", ErrBadMeta)
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !nameRE.MatchString(f.Name) || seen[f.Name] || f.Size <= 0 || !hashRE.MatchString(f.SHA256) {
			return fmt.Errorf("%w：文件 %q 的名字、大小或摘要不合规", ErrBadMeta, f.Name)
		}
		seen[f.Name] = true
	}
	return nil
}

// Next 返回接受这份清单之后的高水位。
func (st State) Next(root *Root, raw []byte, m *Manifest) State {
	sum := sha256.Sum256(raw)
	n := State{RootVersion: root.Version, Sequence: m.Sequence, ManifestSHA256: hex.EncodeToString(sum[:]), MinSecure: st.MinSecure}
	if n.MinSecure == "" || CompareVersions(m.MinSecure, n.MinSecure) > 0 {
		n.MinSecure = m.MinSecure
	}
	return n
}

// Find 找清单里某组件、某平台的包。
func (m *Manifest) Find(component, platform string) (File, bool) {
	for _, f := range m.Files {
		if f.Component == component && f.Platform == platform && strings.HasSuffix(f.Name, ".tar.gz") {
			return f, true
		}
	}
	return File{}, false
}
