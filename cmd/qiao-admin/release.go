package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/release"
	"github.com/mumusds/qiao/internal/store"
)

// qiao-admin release：发布者的离线工具（SC-03、ADR 0027）。发布根密钥与发布密钥存在单独的目录里，
// 与网络的角色密钥分开（ID-02）；只在离线的可信管理端使用。

const releaseUsage = `用法：qiao-admin release <init|sign|rotate-root|fingerprint> [选项]

  init         生成发布根密钥与发布密钥，写出第 1 版发布根（roots/1.json 与签名），打印根指纹
  sign 目录     为发行构建的输出目录（make release 的 dist/）签发行清单：release.json、release.json.sig，
               并放入全部发布根与 allowed_signers（供 ssh-keygen -Y verify 独立核对）
  rotate-root  轮换：生成新的根密钥（--new-release 时连发布密钥一起换），写出下一版发布根，由新旧根密钥共同签署
  fingerprint  打印第 1 版发布根的指纹（经独立途径交给安装者）与当前根的密钥

公共选项：--dir 发布者目录（默认 ` + cli.DefaultReleaseDir + `）  --unlock-file 解锁秘密文件  --unlock-local
`

const (
	releaseKeysDir   = "keys"
	releaseStateFile = "state.json"
	// 默认有效期（ADR 0027 第 8 节，dev/10）：根 3 年，清单 365 天。
	defaultRootLife     = 3 * 365 * 24 * time.Hour
	defaultManifestLife = 365 * 24 * time.Hour
)

// publisherState 是发布者这边记下的：最近一份清单的序号与最低安全版本。只增不减。
type publisherState struct {
	Sequence  uint64 `json:"sequence"`
	MinSecure string `json:"min_secure_version"`
}

func runRelease(args []string, now func() time.Time) error {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, releaseUsage)
		os.Exit(cli.ExitUsage)
	}
	sub, args := args[0], args[1:]
	if cli.IsHelp(sub) {
		fmt.Print(releaseUsage)
		return nil
	}
	fs := cli.NewFlagSet(program, "release "+sub, "")
	dir := fs.String("dir", cli.DefaultReleaseDir, "发布者目录")
	unlockFile := fs.String("unlock-file", "", "解锁秘密文件（仅属主可读）")
	unlockLocal := fs.Bool("unlock-local", false, "把随机解锁秘密存在发布者目录内（保护弱）")
	secret := func() ([]byte, error) {
		s, local, err := cli.Unlock(*dir, *unlockFile, *unlockLocal)
		if err == nil && local {
			fmt.Println("注意：解锁秘密存放在发布者目录内，发布密钥的保护只相当于文件权限。")
		}
		return s, err
	}
	switch sub {
	case "init":
		rootN := fs.Int("root-keys", 1, "发布根密钥的把数")
		rootT := fs.Int("root-threshold", 1, "签根至少要几把根密钥")
		relN := fs.Int("release-keys", 1, "发布密钥的把数")
		relT := fs.Int("release-threshold", 1, "签清单至少要几把发布密钥")
		life := fs.Duration("expires", defaultRootLife, "发布根的有效期")
		cli.ParseFlags(fs, args, 0)
		s, err := secret()
		if err != nil {
			return err
		}
		fp, err := releaseInit(*dir, s, *rootN, *rootT, *relN, *relT, now().Add(*life))
		if err != nil {
			return err
		}
		fmt.Printf("已写出第 1 版发布根：%s\n发布根指纹（经独立途径交给安装者，安装时用 --release-root-fingerprint 核对）：\n  %s\n", release.RootPath(*dir, 1), fp)
		return nil
	case "sign":
		minSecure := fs.String("min-secure", "", "最低安全版本；不给时沿用上一份清单的，第一份取本次版本")
		life := fs.Duration("expires", defaultManifestLife, "清单的有效期")
		pos := cli.ParseFlags(fs, args, 1)
		if len(pos) != 1 {
			return cli.Usagef("须给出发行构建的输出目录，例如 qiao-admin release sign dist")
		}
		s, err := secret()
		if err != nil {
			return err
		}
		m, err := releaseSign(*dir, pos[0], s, *minSecure, now(), *life)
		if err != nil {
			return err
		}
		fmt.Printf("已签发行清单：版本 %s，序号 %d，最低安全版本 %s，%d 个文件，到期 %s。\n",
			m.Version, m.Sequence, m.MinSecure, len(m.Files), m.Expires.Format(time.RFC3339))
		fmt.Printf("独立核对（不用本产品的程序）：\n  sha256sum %s/roots/1.json   # 与发布根指纹比对\n  ssh-keygen -Y verify -f %s/allowed_signers -I qiao-release -n %s -s %s/release.json.sig < %s/release.json\n",
			pos[0], pos[0], release.Namespace, pos[0], pos[0])
		return nil
	case "rotate-root":
		rootN := fs.Int("root-keys", 1, "新根密钥的把数")
		rootT := fs.Int("root-threshold", 1, "签根至少要几把根密钥")
		newRel := fs.Bool("new-release", false, "连发布密钥一起换")
		relN := fs.Int("release-keys", 1, "新发布密钥的把数（与 --new-release 一起用）")
		relT := fs.Int("release-threshold", 1, "签清单至少要几把发布密钥（与 --new-release 一起用）")
		life := fs.Duration("expires", defaultRootLife, "新发布根的有效期")
		cli.ParseFlags(fs, args, 0)
		s, err := secret()
		if err != nil {
			return err
		}
		v, err := releaseRotate(*dir, s, *rootN, *rootT, *newRel, *relN, *relT, now().Add(*life))
		if err != nil {
			return err
		}
		fmt.Printf("已写出第 %d 版发布根：%s\n以后签的发行目录会带上它；已装的主机按新旧两版根密钥的共同签名接受它。\n", v, release.RootPath(*dir, v))
		return nil
	case "fingerprint":
		cli.ParseFlags(fs, args, 0)
		raw, err := os.ReadFile(release.RootPath(*dir, 1))
		if err != nil {
			return err
		}
		fmt.Printf("发布根指纹（第 1 版）：%s\n", release.Fingerprint(raw))
		cur, _, _, err := latestRoot(*dir)
		if err != nil {
			return err
		}
		fmt.Printf("当前发布根：第 %d 版，到期 %s\n", cur.Version, cur.Expires.Format(time.RFC3339))
		for _, r := range []struct {
			name string
			role release.Role
		}{{"根", cur.Root}, {"发布", cur.Release}} {
			fmt.Printf("  %s密钥（%d 把里至少 %d 把）：%s\n", r.name, len(r.role.Keys), r.role.Threshold, strings.Join(r.role.Keys, "、"))
		}
		return nil
	default:
		fmt.Fprint(os.Stderr, releaseUsage)
		os.Exit(cli.ExitUsage)
	}
	return nil
}

// releaseKDF 是加密存放发布密钥的派生参数；测试改成下限以免太慢。
var releaseKDF = keystore.DefaultKDF

// newKeys 生成 n 把指定用途的密钥并加密存进 keys/，文件名带根版本与角色。
// 上次中断留下的同名密钥（还没有写进任何一版根）继续用，不覆盖。
func newKeys(dir string, secret []byte, purpose core.Purpose, tag string, n int) ([]*keystore.Key, error) {
	if n < 1 || n > 16 {
		return nil, fmt.Errorf("密钥把数 %d 不在 1～16", n)
	}
	var out []*keystore.Key
	for i := 1; i <= n; i++ {
		path := filepath.Join(dir, releaseKeysDir, fmt.Sprintf("%s-%d.key", tag, i))
		k, err := keystore.Load(path, secret, purpose)
		if errors.Is(err, os.ErrNotExist) {
			if k, err = keystore.Generate(purpose); err != nil {
				return nil, err
			}
			blob, err := keystore.Seal(k, secret, releaseKDF)
			if err != nil {
				return nil, err
			}
			if err := keystore.Save(path, blob); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, fmt.Errorf("%s：%w", path, err)
		}
		out = append(out, k)
	}
	return out, nil
}

func roleOf(keys []*keystore.Key, t int) (release.Role, []release.Key) {
	r := release.Role{Threshold: t}
	var ks []release.Key
	for _, k := range keys {
		id := release.KeyID(k.Public())
		r.Keys = append(r.Keys, id)
		ks = append(ks, release.Key{ID: id, Public: release.AuthorizedKey(k.Public())})
	}
	return r, ks
}

// signAll 用给出的每把密钥签一次，签名块按顺序拼在一个文件里。
func signAll(msg []byte, keys ...*keystore.Key) ([]byte, error) {
	var out []byte
	for _, k := range keys {
		s, err := release.Sign(k, msg)
		if err != nil {
			return nil, err
		}
		out = append(out, s...)
	}
	return out, nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return store.SyncDir(filepath.Dir(path))
}

// writeRoot 写第 v 版发布根与它的签名：先签名、后根文件，根文件在就表示这一版已经写成。
// 上一次中途失败留下的孤立签名（根文件不在）先清掉：还没有任何东西据它验证过，重跑不该卡在“文件已存在”。
func writeRoot(dir string, v uint64, raw, sig []byte) error {
	root := release.RootPath(dir, v)
	if _, err := os.Stat(root); err == nil {
		return fmt.Errorf("%s 已存在", root)
	}
	if err := os.Remove(root + release.SigSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeNew(root+release.SigSuffix, sig, 0o644); err != nil {
		return err
	}
	return writeNew(root, raw, 0o644)
}

func releaseInit(dir string, secret []byte, rootN, rootT, relN, relT int, expires time.Time) (string, error) {
	if _, err := os.Stat(release.RootPath(dir, 1)); err == nil {
		return "", fmt.Errorf("%s 已经初始化过；要换密钥用 qiao-admin release rotate-root", dir)
	}
	for _, d := range []string{dir, filepath.Join(dir, releaseKeysDir), filepath.Join(dir, release.RootsDir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", err
		}
	}
	rootKeys, err := newKeys(dir, secret, core.PurposeReleaseRoot, "v1-root", rootN)
	if err != nil {
		return "", err
	}
	relKeys, err := newKeys(dir, secret, core.PurposeRelease, "v1-release", relN)
	if err != nil {
		return "", err
	}
	r := &release.Root{Type: release.TypeRoot, Version: 1, Expires: expires.UTC().Truncate(time.Second)}
	var k1, k2 []release.Key
	r.Root, k1 = roleOf(rootKeys, rootT)
	r.Release, k2 = roleOf(relKeys, relT)
	r.Keys = append(k1, k2...)
	raw, err := release.Encode(r)
	if err != nil {
		return "", err
	}
	if _, err := release.ParseRoot(raw); err != nil { // 阈值等由同一套检查把关
		return "", err
	}
	sig, err := signAll(raw, rootKeys...)
	if err != nil {
		return "", err
	}
	if err := writeRoot(dir, 1, raw, sig); err != nil {
		return "", err
	}
	return release.Fingerprint(raw), nil
}

// latestRoot 读出发布者目录里最新的一版根，并按链核对一遍（第 1 版用自己的根密钥核对）。
func latestRoot(dir string) (*release.Root, []byte, []byte, error) {
	raw, err := os.ReadFile(release.RootPath(dir, 1))
	if err != nil {
		return nil, nil, nil, err
	}
	sig, err := os.ReadFile(release.RootPath(dir, 1) + release.SigSuffix)
	if err != nil {
		return nil, nil, nil, err
	}
	cur, err := release.TrustRoot(raw, sig, release.Fingerprint(raw))
	if err != nil {
		return nil, nil, nil, err
	}
	for {
		p := release.RootPath(dir, cur.Version+1)
		nraw, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			return cur, raw, sig, nil
		}
		if err != nil {
			return nil, nil, nil, err
		}
		nsig, err := os.ReadFile(p + release.SigSuffix)
		if err != nil {
			return nil, nil, nil, err
		}
		next, err := release.Advance(cur, nraw, nsig)
		if err != nil {
			return nil, nil, nil, err
		}
		cur, raw, sig = next, nraw, nsig
	}
}

// keyFile 把密钥文件名里的角色对应到用途：v<N>-root-<i>.key、v<N>-release-<i>.key。
var keyFile = regexp.MustCompile(`^v[0-9]+-(root|release)-[0-9]+\.key$`)

// loadKeys 解锁 keys/ 下用途为 purpose、且公钥在 ids 里的密钥（按文件名排序）。
func loadKeys(dir string, secret []byte, purpose core.Purpose, ids []string) ([]*keystore.Key, error) {
	ents, err := os.ReadDir(filepath.Join(dir, releaseKeysDir))
	if err != nil {
		return nil, err
	}
	role := map[core.Purpose]string{core.PurposeReleaseRoot: "root", core.PurposeRelease: "release"}[purpose]
	var out []*keystore.Key
	for _, e := range ents {
		if m := keyFile.FindStringSubmatch(e.Name()); m == nil || m[1] != role {
			continue
		}
		k, err := keystore.Load(filepath.Join(dir, releaseKeysDir, e.Name()), secret, purpose)
		if err != nil {
			return nil, fmt.Errorf("%s：%w", e.Name(), err)
		}
		if slices.Contains(ids, release.KeyID(k.Public())) {
			out = append(out, k)
		}
	}
	return out, nil
}

func releaseRotate(dir string, secret []byte, rootN, rootT int, newRel bool, relN, relT int, expires time.Time) (uint64, error) {
	cur, _, _, err := latestRoot(dir)
	if err != nil {
		return 0, err
	}
	oldRoot, err := loadKeys(dir, secret, core.PurposeReleaseRoot, cur.Root.Keys)
	if err != nil {
		return 0, err
	}
	if len(oldRoot) < cur.Root.Threshold {
		return 0, fmt.Errorf("第 %d 版根要 %d 把根密钥签，这里只有 %d 把", cur.Version, cur.Root.Threshold, len(oldRoot))
	}
	v := cur.Version + 1
	tag := fmt.Sprintf("v%d", v)
	newRoot, err := newKeys(dir, secret, core.PurposeReleaseRoot, tag+"-root", rootN)
	if err != nil {
		return 0, err
	}
	next := &release.Root{Type: release.TypeRoot, Version: v, Expires: expires.UTC().Truncate(time.Second)}
	var ks []release.Key
	next.Root, ks = roleOf(newRoot, rootT)
	next.Keys = ks
	if newRel {
		relKeys, err := newKeys(dir, secret, core.PurposeRelease, tag+"-release", relN)
		if err != nil {
			return 0, err
		}
		next.Release, ks = roleOf(relKeys, relT)
		next.Keys = append(next.Keys, ks...)
	} else {
		next.Release = cur.Release
		for _, k := range cur.Keys {
			if slices.Contains(cur.Release.Keys, k.ID) {
				next.Keys = append(next.Keys, k)
			}
		}
	}
	raw, err := release.Encode(next)
	if err != nil {
		return 0, err
	}
	sig, err := signAll(raw, append(oldRoot[:cur.Root.Threshold:cur.Root.Threshold], newRoot...)...)
	if err != nil {
		return 0, err
	}
	if _, err := release.Advance(cur, raw, sig); err != nil { // 写出之前按安装方的规则核对一遍
		return 0, err
	}
	return v, writeRoot(dir, v, raw, sig)
}

var pkgName = regexp.MustCompile(`^(qiao-gateway|qiao-client|qiao-admin)_(v[^_]+)_(linux-(?:amd64|arm64))\.(tar\.gz|spdx\.json)$`)

// releaseSign 为发行构建的输出目录签清单：文件与大小、摘要取自 SHA256SUMS 并逐个重算核对，
// 版本、提交与提交时间取自 BUILD-INFO.json。
func releaseSign(dir, dist string, secret []byte, minSecure string, now time.Time, life time.Duration) (*release.Manifest, error) {
	cur, _, _, err := latestRoot(dir)
	if err != nil {
		return nil, err
	}
	keys, err := loadKeys(dir, secret, core.PurposeRelease, cur.Release.Keys)
	if err != nil {
		return nil, err
	}
	if len(keys) < cur.Release.Threshold {
		return nil, fmt.Errorf("签清单要 %d 把发布密钥，这里只有 %d 把", cur.Release.Threshold, len(keys))
	}
	var info struct {
		Version         string `json:"version"`
		Commit          string `json:"commit"`
		SourceDateEpoch int64  `json:"source_date_epoch"`
	}
	raw, err := os.ReadFile(filepath.Join(dist, "BUILD-INFO.json"))
	if err != nil {
		return nil, fmt.Errorf("%s 不像发行构建的输出：%w", dist, err)
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, err
	}
	var st publisherState
	if b, err := os.ReadFile(filepath.Join(dir, releaseStateFile)); err == nil {
		if err := json.Unmarshal(b, &st); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if minSecure == "" {
		minSecure = st.MinSecure
	}
	if minSecure == "" {
		minSecure = info.Version
	}
	if st.MinSecure != "" && release.ValidVersion(minSecure) && release.CompareVersions(minSecure, st.MinSecure) < 0 {
		return nil, fmt.Errorf("最低安全版本 %s 低于上一份清单的 %s，不能调低", minSecure, st.MinSecure)
	}
	files, err := distFiles(dist, info.Version)
	if err != nil {
		return nil, err
	}
	m := &release.Manifest{
		Type: release.TypeManifest, Version: info.Version, Sequence: st.Sequence + 1,
		Expires: now.Add(life).UTC().Truncate(time.Second), MinSecure: minSecure,
		Commit: info.Commit, SourceDateEpoch: info.SourceDateEpoch, Files: files,
	}
	mraw, err := release.Encode(m)
	if err != nil {
		return nil, err
	}
	sig, err := signAll(mraw, keys[:cur.Release.Threshold]...)
	if err != nil {
		return nil, err
	}
	// 写出之前按安装方的规则核对一遍（版本写法、最低安全版本、阈值）
	if _, err := release.VerifyManifest(cur, mraw, sig, now, release.State{}); err != nil {
		return nil, err
	}
	if err := copyRoots(dir, dist, cur.Version); err != nil {
		return nil, err
	}
	var allowed strings.Builder
	allowed.WriteString("# 第 " + fmt.Sprint(cur.Version) + " 版发布根的发布密钥。先按发布根指纹核对 roots/1.json，再逐版核对到这一版，确认这些密钥在里面。\n")
	for _, k := range cur.Keys {
		if slices.Contains(cur.Release.Keys, k.ID) {
			fmt.Fprintf(&allowed, "qiao-release namespaces=\"%s\" %s\n", release.Namespace, k.Public)
		}
	}
	// 序号先落盘、再写清单：写出清单之后才记序号的话，其间崩溃或写失败，下次会用同一个序号签出另一份内容
	// 不同的清单。先记则至多空掉一个序号，序号只要求递增。
	st.Sequence, st.MinSecure = m.Sequence, m.MinSecure
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := store.WriteFileAtomic(filepath.Join(dir, releaseStateFile), append(b, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("没有签出清单：序号写不进 %s：%w", releaseStateFile, err)
	}
	// 同一目录重签时清单与签名一起换：先删旧的两份，最后写清单本身
	os.Remove(filepath.Join(dist, release.ManifestName))
	os.Remove(filepath.Join(dist, release.ManifestName+release.SigSuffix))
	os.Remove(filepath.Join(dist, "allowed_signers"))
	for _, w := range []struct {
		name string
		data []byte
	}{{"allowed_signers", []byte(allowed.String())}, {release.ManifestName + release.SigSuffix, sig}, {release.ManifestName, mraw}} {
		if err := writeNew(filepath.Join(dist, w.name), w.data, 0o644); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// distFiles 按 SHA256SUMS 列出要签的文件，逐个重算大小与摘要；SHA256SUMS 本身也列进去。
func distFiles(dist, version string) ([]release.File, error) {
	f, err := os.Open(filepath.Join(dist, "SHA256SUMS"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names := []string{"SHA256SUMS"}
	want := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			return nil, fmt.Errorf("SHA256SUMS 的行不对：%q", sc.Text())
		}
		names = append(names, fields[1])
		want[fields[1]] = fields[0]
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []release.File
	for _, n := range names {
		sum, size, err := hashFile(filepath.Join(dist, n))
		if err != nil {
			return nil, err
		}
		if w, ok := want[n]; ok && w != sum {
			return nil, fmt.Errorf("%s 的摘要与 SHA256SUMS 不符：输出目录在构建后被改动过", n)
		}
		rf := release.File{Name: n, Size: size, SHA256: sum}
		if m := pkgName.FindStringSubmatch(n); m != nil {
			if m[2] != version {
				return nil, fmt.Errorf("%s 的版本不是 %s", n, version)
			}
			rf.Component, rf.Platform = m[1], m[3]
		}
		out = append(out, rf)
	}
	return out, nil
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// copyRoots 把第 1 版到第 upto 版的根与签名放进发行目录；已有的须逐字节相同。
func copyRoots(dir, dist string, upto uint64) error {
	if err := os.MkdirAll(filepath.Join(dist, release.RootsDir), 0o755); err != nil {
		return err
	}
	for v := uint64(1); v <= upto; v++ {
		for _, suffix := range []string{"", release.SigSuffix} {
			src := release.RootPath(dir, v) + suffix
			dst := release.RootPath(dist, v) + suffix
			data, err := os.ReadFile(src)
			if err != nil {
				return err
			}
			if old, err := os.ReadFile(dst); err == nil {
				if string(old) != string(data) {
					return fmt.Errorf("%s 与发布者目录里的不同", dst)
				}
				continue
			}
			if err := writeNew(dst, data, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}
