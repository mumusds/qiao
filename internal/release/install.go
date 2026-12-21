package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// 本机安装布局（相对安装根，正式安装时为 /；实验网与打包时可指向暂存目录）：
//
//	var/lib/qiao/installed/trust.json            本机信任的发布根（链上最后一版）、首版指纹与高水位
//	opt/qiao/<组件>/releases/<版本>/              解开的包（bin/、systemd/、许可证）
//	opt/qiao/<组件>/current -> releases/<版本>    当前版本，原子切换
//	usr/local/bin/<程序> -> ../../../opt/qiao/<组件>/current/bin/<程序>
//	etc/systemd/system/<单元>                     包里的 systemd 单元
//
// 一台主机可以装几个组件（比如网关主机上也放签名器），所以按组件分目录。
const (
	TrustDir  = "var/lib/qiao/installed"
	TrustFile = "trust.json"
	OptDir    = "opt/qiao"
	BinDir    = "usr/local/bin"
	UnitDir   = "etc/systemd/system"

	// MaxUnpacked 是一个包解开后的总大小上限；MaxEntries 是条目数上限。
	MaxUnpacked = 512 << 20
	MaxEntries  = 1000
)

// Components 是发行的三个组件。
var Components = []string{"qiao-gateway", "qiao-client", "qiao-admin"}

// Trust 是本机保存的发布信任。
type Trust struct {
	Fingerprint string `json:"fingerprint"` // 第 1 版根的指纹：首次安装时经独立途径核对过
	RootRaw     []byte `json:"root"`        // 链上最后一版根的原文
	RootSig     []byte `json:"root_sig"`
	State       State  `json:"state"`
	Root        *Root  `json:"-"`
}

// FirstTrust 首次安装：第 1 版根的原文须与经独立途径得到的指纹相符，并由它自己的根密钥签署。
func FirstTrust(raw, sig []byte, fingerprint string) (*Trust, error) {
	r, err := TrustRoot(raw, sig, fingerprint)
	if err != nil {
		return nil, err
	}
	if r.Version != 1 {
		return nil, fmt.Errorf("%w：首次安装须从第 1 版根起步，给出的是第 %d 版", ErrBadMeta, r.Version)
	}
	return &Trust{Fingerprint: Fingerprint(raw), RootRaw: raw, RootSig: sig, Root: r}, nil
}

// LoadTrust 读本机保存的信任；从没装过时返回 nil, nil。保存的根再按它自己的根密钥核对一遍，防止文件被换。
func LoadTrust(root string) (*Trust, error) {
	raw, err := readSmall(filepath.Join(root, TrustDir, TrustFile), 4*MaxMetaSize)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var t Trust
	if err := decodeStrict(raw, &t); err != nil {
		return nil, fmt.Errorf("本机保存的发布信任：%w", err)
	}
	r, err := ParseRoot(t.RootRaw)
	if err != nil {
		return nil, fmt.Errorf("本机保存的发布根：%w", err)
	}
	if err := r.verifyRole(r.Root, t.RootRaw, t.RootSig); err != nil {
		return nil, fmt.Errorf("本机保存的发布根：%w", err)
	}
	if r.Version != t.State.RootVersion && t.State.RootVersion != 0 {
		return nil, fmt.Errorf("%w：本机保存的根是第 %d 版，高水位记的是第 %d 版", ErrBadMeta, r.Version, t.State.RootVersion)
	}
	t.Root = r
	return &t, nil
}

// Accept 返回接受一次核对过的发行之后的信任：根换成链上最后一版，高水位前进。
func (t *Trust) Accept(v *Verified) *Trust {
	return &Trust{Fingerprint: t.Fingerprint, RootRaw: v.RootRaw, RootSig: v.RootSig, State: v.State, Root: v.Root}
}

// Save 原子地写出本机信任。内容是公开的（发布根原文与高水位），0644：网关的维护页以网关账户读它，
// 显示发布根指纹（L152）。
func (t *Trust) Save(root string) error {
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	dir, err := EnsureTrustDir(root)
	if err != nil {
		return err
	}
	return replaceFile(filepath.Join(dir, TrustFile), append(b, '\n'), 0o644)
}

// EnsureTrustDir 建好本机信任目录并设为 0755，返回它的路径。目录里只有本机信任可供别的账户读；
// 快照与锁目录 0700，升级日志与退网说明 0600，各自收紧。
func EnsureTrustDir(root string) (string, error) {
	dir := filepath.Join(root, TrustDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, os.Chmod(dir, 0o755)
}

// EnsureLockDir 建好安装器加锁用的目录（本机信任目录下的 .lock，0700），返回它的路径。
// 锁不加在 0755 的信任目录本身上：别的账户也能打开它、占住锁，让安装器一直报忙。
func EnsureLockDir(root string) (string, error) {
	dir, err := EnsureTrustDir(root)
	if err != nil {
		return "", err
	}
	l := filepath.Join(dir, ".lock")
	if err := os.Mkdir(l, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	return l, os.Chmod(l, 0o700)
}

// OpenWith 用本机信任核对一个发行目录。
func (t *Trust) OpenWith(dir string, now time.Time) (*Verified, error) {
	return Open(dir, t.Root, t.RootRaw, t.RootSig, t.State, now)
}

// Check 就地核对清单里的一个文件（大小与 SHA-256）。安装时不用它，用 Stage 的副本。
func (v *Verified) Check(f File) error {
	p := filepath.Join(v.Dir, f.Name)
	fi, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("%w：%s：%v", ErrFile, f.Name, err)
	}
	if !fi.Mode().IsRegular() || fi.Size() != f.Size {
		return fmt.Errorf("%w：%s 的大小 %d 不是清单里的 %d", ErrFile, f.Name, fi.Size(), f.Size)
	}
	in, err := os.Open(p)
	if err != nil {
		return err
	}
	defer in.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(in, f.Size+1)); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return fmt.Errorf("%w：%s 的摘要与清单不符", ErrFile, f.Name)
	}
	return nil
}

// Extras 列出发行目录里清单没有列出、也不属于元数据的文件：安装器不读它们。
func (v *Verified) Extras() ([]string, error) {
	// .qiao-release 是发行构建输出目录的标记（scripts/release/build.sh）。
	listed := map[string]bool{ManifestName: true, ManifestName + SigSuffix: true, "allowed_signers": true, RootsDir: true, ".qiao-release": true}
	for _, f := range v.Manifest.Files {
		listed[f.Name] = true
	}
	es, err := os.ReadDir(v.Dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		if !listed[e.Name()] {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// Installed 是一次安装的结果。
type Installed struct {
	Component, Version string
	Dir                string   // opt/qiao/<组件>/releases/<版本>（相对安装根）
	Commands           []string // 链到 usr/local/bin 的程序
	Units              []string // 放进 etc/systemd/system 的单元
	Replaced           []string // 被替换的原有文件（例如手工放进 usr/local/bin 的程序）
	// KeptUnits 是没有覆盖的单元（路径以 / 开头，相对安装根）：管理员改过，与任何已解开版本里的都不同。
	// 这个版本的单元写在旁边的 <单元>.new 里，由管理员比对后自行合并。
	KeptUnits []string
	Previous  string // 切换前 current 指向的版本；首次安装为空
	Reused    bool   // 同版本已解开且内容相同，沿用
}

// Install 把核对过的发行里某组件、某平台的包装到安装根 root 下（ADR 0027 第 6 节第 5～7 步）：先 Prepare 再 Activate。
func Install(v *Verified, component, platform, root string) (*Installed, error) {
	res, err := Prepare(v, component, platform, root)
	if err != nil {
		return nil, err
	}
	return res, Activate(root, res)
}

// Prepare 把包解开到 opt/qiao/<组件>/releases/<版本>，不切换 current，不动程序链接与单元：
// 包先边读边算摘要地复制进暂存目录，只从这份副本解包；解包只接受目录与普通文件，路径不得越出包目录。
// 任何一步失败都不留下解开的文件与这次新建的目录。
func Prepare(v *Verified, component, platform, root string) (_ *Installed, err error) {
	if !slices.Contains(Components, component) {
		return nil, fmt.Errorf("没有组件 %q；可选 %s", component, strings.Join(Components, "、"))
	}
	f, ok := v.Manifest.Find(component, platform)
	if !ok {
		return nil, fmt.Errorf("%w：清单里没有 %s 的 %s 包", ErrFile, component, platform)
	}
	comp := filepath.Join(root, OptDir, component)
	made, err := mkdirAll(filepath.Join(comp, "releases"))
	defer func() {
		if err != nil { // 失败时把这次新建、仍为空的目录也收回
			for i := len(made) - 1; i >= 0; i-- {
				os.Remove(made[i])
			}
		}
	}()
	if err != nil {
		return nil, err
	}
	// 上一次安装被强行终止时留下的暂存目录：安装器同一时刻只跑一个，见到的都是残留。
	if old, _ := filepath.Glob(filepath.Join(comp, ".stage-*")); len(old) > 0 {
		for _, o := range old {
			os.RemoveAll(o)
		}
	}
	stage, err := os.MkdirTemp(comp, ".stage-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	pkg, err := v.Stage(f, stage)
	if err != nil {
		return nil, err
	}
	tree := filepath.Join(stage, "tree")
	if _, err := unpack(pkg, strings.TrimSuffix(f.Name, ".tar.gz"), tree); err != nil {
		return nil, err
	}
	res, err := describe(tree, component, v.Manifest.Version)
	if err != nil {
		return nil, fmt.Errorf("%w：%s：%v", ErrPackage, f.Name, err)
	}
	target := filepath.Join(root, res.Dir)
	if _, err := os.Lstat(target); err == nil {
		same, err := sameTree(tree, target)
		if err != nil {
			return nil, err
		}
		if !same {
			return nil, fmt.Errorf("%s 已存在且内容与这个包不同；先移走它再装", target)
		}
		res.Reused = true
	} else if err := os.Rename(tree, target); err != nil {
		return nil, err
	}
	res.Previous = CurrentVersion(root, component)
	return res, nil
}

// CurrentVersion 返回组件 current 指向的版本；没装过时为空。
func CurrentVersion(root, component string) string {
	if old, err := os.Readlink(filepath.Join(root, OptDir, component, "current")); err == nil {
		return path.Base(old)
	}
	return ""
}

// Describe 读出已解开的某个版本：程序与单元。回退时用它重新激活旧版本。
func Describe(root, component, version string) (*Installed, error) {
	if !ValidVersion(version) {
		return nil, fmt.Errorf("%w：版本 %q", ErrBadMeta, version)
	}
	return describe(filepath.Join(root, OptDir, component, "releases", version), component, version)
}

func describe(dir, component, version string) (*Installed, error) {
	res := &Installed{Component: component, Version: version, Dir: filepath.Join(OptDir, component, "releases", version)}
	for sub, dst := range map[string]*[]string{"bin": &res.Commands, "systemd": &res.Units} {
		es, err := os.ReadDir(filepath.Join(dir, sub))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		for _, e := range es {
			if e.Type().IsRegular() {
				*dst = append(*dst, e.Name())
			}
		}
	}
	if len(res.Commands) == 0 {
		return nil, errors.New("里面没有程序")
	}
	return res, nil
}

// UnitNewSuffix 是“没有覆盖管理员改过的单元”时，新版本的单元写到的旁边那个文件的后缀。systemd 不读它。
const UnitNewSuffix = ".new"

// Activate 让 res 成为当前版本：原子切换 current，程序链到 usr/local/bin，单元原子替换进 etc/systemd/system。
// 中途失败时重新运行即可补齐（每一步都是幂等的）。
//
// 单元只在“原样是包里带来的”时替换：现有的单元与任何已解开版本里的都不同，就是管理员改过的（单元的注释与
// deploy/README 本来就要求按部署改它，例如 --unlock-local 的部署要删掉 LoadCredential）。改过的不覆盖，
// 新版本的单元写到 <单元>.new，记进 res.KeptUnits，由调用方提示。升级、回退、重装走的都是这里，行为一致：
// 否则升级会把改动冲掉，新服务起不来，回退时再冲一次，旧服务也起不来。
func Activate(root string, res *Installed) error {
	comp := filepath.Join(root, OptDir, res.Component)
	if err := replaceLink(filepath.Join(comp, "current"), path.Join("releases", res.Version)); err != nil {
		return err
	}
	bin := filepath.Join(root, BinDir)
	if err := os.MkdirAll(bin, 0o755); err != nil {
		return err
	}
	res.Replaced = nil
	for _, c := range res.Commands {
		p := filepath.Join(bin, c)
		want := path.Join("../../..", OptDir, res.Component, "current", "bin", c)
		if old, err := os.Readlink(p); err == nil && old == want {
			continue
		} else if _, err := os.Lstat(p); err == nil {
			res.Replaced = append(res.Replaced, filepath.Join("/", BinDir, c))
		}
		if err := replaceLink(p, want); err != nil {
			return err
		}
	}
	units := filepath.Join(root, UnitDir)
	if err := os.MkdirAll(units, 0o755); err != nil {
		return err
	}
	shipped, err := ShippedUnits(root, res.Component)
	if err != nil {
		return err
	}
	res.KeptUnits = nil
	// 状态目录不在默认位置的安装（statedir.go）：覆盖文件跟着这个版本的单元重新生成。
	stateDir, err := componentStateDir(root, res.Units)
	if err != nil {
		return err
	}
	for _, u := range res.Units {
		data, err := os.ReadFile(filepath.Join(root, res.Dir, "systemd", u))
		if err != nil {
			return err
		}
		// 覆盖文件对每个单元都重新生成，不管单元文件本身这次换不换（没变、或管理员改过而保留）。
		if stateDir != "" {
			if _, err := writeDropin(root, res.Component, u, data, stateDir); err != nil {
				return err
			}
		}
		p := filepath.Join(units, u)
		have, err := os.ReadFile(p)
		switch {
		case err == nil && bytes.Equal(have, data):
			os.Remove(p + UnitNewSuffix) // 已经一致：上次留下的 .new 不再有意义
			continue
		case err == nil && !slices.ContainsFunc(shipped[u], func(want []byte) bool { return bytes.Equal(have, want) }):
			if err := replaceFile(p+UnitNewSuffix, data, 0o644); err != nil {
				return err
			}
			res.KeptUnits = append(res.KeptUnits, filepath.Join("/", UnitDir, u))
			continue
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return err
		}
		if err := replaceFile(p, data, 0o644); err != nil {
			return err
		}
		os.Remove(p + UnitNewSuffix)
	}
	return nil
}

// mkdirAll 同 os.MkdirAll（0755），并返回其中新建的目录（由外到内）。
func mkdirAll(p string) ([]string, error) {
	var missing []string
	for d := filepath.Clean(p); ; d = filepath.Dir(d) {
		if _, err := os.Lstat(d); err == nil {
			break
		}
		missing = append(missing, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	slices.Reverse(missing)
	var made []string
	for _, d := range missing {
		if err := os.Mkdir(d, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return made, err
		}
		made = append(made, d)
	}
	return made, nil
}

// unpack 解开规范化的 tar.gz：只接受 base/ 下的目录与普通文件（权限 0755 或 0644），
// 拒绝链接、设备、越出 base 的路径、重复条目，总大小与条目数有上限。返回解出的文件（相对 base）。
func unpack(pkg, base, dst string) ([]string, error) {
	in, err := os.Open(pkg)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	zr, err := gzip.NewReader(in)
	if err != nil {
		return nil, fmt.Errorf("%w：%v", ErrPackage, err)
	}
	if err := os.Mkdir(dst, 0o755); err != nil {
		return nil, err
	}
	tr := tar.NewReader(zr)
	var files []string
	seen := map[string]bool{}
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w：%v", ErrPackage, err)
		}
		if n >= MaxEntries {
			return nil, fmt.Errorf("%w：包里的条目超过 %d 个", ErrPackage, MaxEntries)
		}
		rel, ok := strings.CutPrefix(h.Name, base+"/")
		if !ok {
			return nil, fmt.Errorf("%w：%q 不在 %s/ 下", ErrPackage, h.Name, base)
		}
		rel = strings.TrimSuffix(rel, "/")
		if rel == "" && h.Typeflag == tar.TypeDir {
			continue
		}
		if !fs.ValidPath(rel) || rel == "." || seen[rel] {
			return nil, fmt.Errorf("%w：路径 %q 不合规或重复", ErrPackage, h.Name)
		}
		seen[rel] = true
		p := filepath.Join(dst, filepath.FromSlash(rel))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o755); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			mode := os.FileMode(h.Mode) & os.ModePerm
			if (mode != 0o755 && mode != 0o644) || h.Mode&^0o777 != 0 {
				return nil, fmt.Errorf("%w：%s 的权限 %o 不是 0755 或 0644", ErrPackage, rel, h.Mode)
			}
			if total += h.Size; h.Size < 0 || total > MaxUnpacked {
				return nil, fmt.Errorf("%w：解开后超过 %d 字节", ErrPackage, MaxUnpacked)
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return nil, err
			}
			if err := writeExact(p, tr, h.Size, mode); err != nil {
				return nil, err
			}
			files = append(files, rel)
		default:
			return nil, fmt.Errorf("%w：%s 不是目录或普通文件", ErrPackage, rel)
		}
	}
	if _, err := io.Copy(io.Discard, zr); err != nil { // 读完 gzip 尾部，核对它的校验和
		return nil, fmt.Errorf("%w：%v", ErrPackage, err)
	}
	return files, nil
}

func writeExact(p string, r io.Reader, size int64, mode os.FileMode) error {
	out, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(r, size))
	if err == nil && n != size {
		err = fmt.Errorf("%w：%s 不完整", ErrPackage, filepath.Base(p))
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(p, mode) // 不受 umask 影响
	}
	return err
}

// sameTree 判断两棵目录树的文件、权限与内容是否完全相同。
func sameTree(a, b string) (bool, error) {
	ta, err := treeSums(a)
	if err != nil {
		return false, err
	}
	tb, err := treeSums(b)
	if err != nil {
		return false, err
	}
	return maps.Equal(ta, tb), nil
}

func treeSums(dir string) (map[string]string, error) {
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		fi, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			out[rel] = "dir"
		case fi.Mode().IsRegular():
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			s := sha256.Sum256(data)
			out[rel] = fmt.Sprintf("%o %x", fi.Mode().Perm(), s)
		default:
			out[rel] = "other"
		}
		return nil
	})
	return out, err
}

// replaceLink 用同目录的临时链接加改名原子地替换 p。
func replaceLink(p, target string) error {
	tmp := p + ".new-" + randHex()
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(p))
}

// replaceFile 用同目录的临时文件加改名原子地替换 p。
func replaceFile(p string, data []byte, mode os.FileMode) error {
	tmp := p + ".new-" + randHex()
	if err := writeExact(tmp, strings.NewReader(string(data)), int64(len(data)), mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(p))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func randHex() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}
