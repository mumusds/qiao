package release

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// 发行目录的布局（qiao-admin release sign 写出，安装器读）：
//
//	roots/<N>.json、roots/<N>.json.sig   第 1 版起的全部发布根
//	release.json、release.json.sig       发行清单
//	<清单里列出的文件>                    包、SBOM、离线构建材料等
//
// 目录里清单没有列出的文件一律不读。
const (
	ManifestName = "release.json"
	RootsDir     = "roots"
	SigSuffix    = ".sig"
)

// readSmall 读一个不超过 max 字节的普通文件（不跟随符号链接）。
func readSmall(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w：%s 不是普通文件", ErrBadMeta, path)
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%w：%s 超过 %d 字节", ErrBadMeta, path, max)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max+1))
}

// RootPath 是第 n 版根在发行目录里的位置。
func RootPath(dir string, n uint64) string {
	return filepath.Join(dir, RootsDir, strconv.FormatUint(n, 10)+".json")
}

// Verified 是核对过的一次发行。
type Verified struct {
	Dir         string
	Root        *Root  // 链上最后一版根
	RootRaw     []byte // 它的原文，安装后存为本机信任的根
	RootSig     []byte
	Manifest    *Manifest
	ManifestRaw []byte
	State       State // 接受之后的高水位
}

// Open 按本机信任的根与高水位核对一个发行目录（ADR 0027 第 6 节第 1～4 步）：根链从本机的版本逐版前进，
// 链上最后一版须未过期；清单由它的 release 角色签署并通过回退检查。任何一步失败都返回错误。
func Open(dir string, trusted *Root, trustedRaw, trustedSig []byte, st State, now time.Time) (*Verified, error) {
	if trusted.Version < st.RootVersion {
		return nil, fmt.Errorf("%w：本机信任的根第 %d 版低于记下的第 %d 版", ErrRollback, trusted.Version, st.RootVersion)
	}
	cur, curRaw, curSig := trusted, trustedRaw, trustedSig
	for {
		p := RootPath(dir, cur.Version+1)
		raw, err := readSmall(p, MaxMetaSize)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, err
		}
		sig, err := readSmall(p+SigSuffix, MaxSigSize)
		if err != nil {
			return nil, fmt.Errorf("第 %d 版根的签名：%w", cur.Version+1, err)
		}
		next, err := Advance(cur, raw, sig)
		if err != nil {
			return nil, err
		}
		cur, curRaw, curSig = next, raw, sig
	}
	raw, err := readSmall(filepath.Join(dir, ManifestName), MaxMetaSize)
	if err != nil {
		return nil, fmt.Errorf("发行清单：%w", err)
	}
	sig, err := readSmall(filepath.Join(dir, ManifestName+SigSuffix), MaxSigSize)
	if err != nil {
		return nil, fmt.Errorf("发行清单的签名：%w", err)
	}
	m, err := VerifyManifest(cur, raw, sig, now, st)
	if err != nil {
		return nil, err
	}
	return &Verified{Dir: dir, Root: cur, RootRaw: curRaw, RootSig: curSig, Manifest: m, ManifestRaw: raw, State: st.Next(cur, raw, m)}, nil
}

// Stage 把清单里的一个文件边读边算摘要地复制进暂存目录（新建，0600），大小与 SHA-256 都符合才留下。
// 之后只用暂存的副本，核对与使用之间原文件被换掉也不影响。
func (v *Verified) Stage(f File, stageDir string) (string, error) {
	src := filepath.Join(v.Dir, f.Name)
	fi, err := os.Lstat(src)
	if err != nil {
		return "", fmt.Errorf("%w：%s：%v", ErrFile, f.Name, err)
	}
	if !fi.Mode().IsRegular() || fi.Size() != f.Size {
		return "", fmt.Errorf("%w：%s 的大小 %d 不是清单里的 %d", ErrFile, f.Name, fi.Size(), f.Size)
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	dst := filepath.Join(stageDir, f.Name)
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, f.Size+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && (n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256) {
		err = fmt.Errorf("%w：%s 的摘要或大小与清单不符", ErrFile, f.Name)
	}
	if err != nil {
		os.Remove(dst)
		return "", err
	}
	return dst, nil
}
