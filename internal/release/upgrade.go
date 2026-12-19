package release

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// 升级的中断恢复与状态快照（L341、T13；ADR 0028）。
//
// 升级在停服务之后、改动任何东西之前写下日志 var/lib/qiao/installed/upgrade-<组件>.json，记下从哪个版本到哪个版本、
// 状态目录与快照在哪、进行到哪一步。进程中途被杀时，下次运行安装器先按日志回到旧版本：切回 current、
// 恢复快照、启动服务，然后删掉日志。成功的升级最后删掉日志。

// 升级的阶段。
const (
	PhaseStopped  = "stopped"  // 服务已停，快照已完整写出；current 与状态目录都还没动
	PhaseSwitched = "switched" // current 已切到新版本；新程序可能已经启动并改了状态目录
)

// SnapshotsDir 存放升级前的状态快照（相对安装根），只有 root 可读。
const SnapshotsDir = TrustDir + "/snapshots"

// Journal 是一次进行中的升级。快照路径相对安装根；状态目录是绝对路径（实验网里不在安装根下）。
type Journal struct {
	Component string `json:"component"`
	From      string `json:"from"`
	To        string `json:"to"`
	Unit      string `json:"unit"`
	WasActive bool   `json:"was_active"`
	StateDir  string `json:"state_dir"`
	Snapshot  string `json:"snapshot"`
	Phase     string `json:"phase"`
	Started   int64  `json:"started"`
	// Enabled 是这次升级设为开机启动的新增单元；回退时取消。
	Enabled []string `json:"enabled,omitempty"`
}

func journalPath(root, component string) string {
	return filepath.Join(root, TrustDir, "upgrade-"+component+".json")
}

// LoadJournal 读组件进行中的升级；没有时返回 nil, nil。
func LoadJournal(root, component string) (*Journal, error) {
	raw, err := readSmall(journalPath(root, component), MaxMetaSize)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j Journal
	if err := decodeStrict(raw, &j); err != nil {
		return nil, fmt.Errorf("升级日志：%w", err)
	}
	if j.Component != component || (j.Phase != PhaseStopped && j.Phase != PhaseSwitched) || !ValidVersion(j.To) || (j.From != "" && !ValidVersion(j.From)) {
		return nil, fmt.Errorf("%w：升级日志内容不对", ErrBadMeta)
	}
	return &j, nil
}

// Save 原子地写出升级日志。
func (j *Journal) Save(root string) error {
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	if _, err := EnsureTrustDir(root); err != nil {
		return err
	}
	return replaceFile(journalPath(root, j.Component), append(b, '\n'), 0o600)
}

// Done 删掉升级日志。
func (j *Journal) Done(root string) error {
	err := os.Remove(journalPath(root, j.Component))
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return syncDir(filepath.Join(root, TrustDir))
	}
	return err
}

// Snapshot 把状态目录 stateDir（绝对路径）完整复制一份（目录、普通文件、符号链接，保留权限与属主；套接字不复制），
// 返回快照相对安装根的路径。调用方须先停服务，复制时没有进程在写。
func Snapshot(root, stateDir, component, from string, now time.Time) (string, error) {
	// 名字带纳秒：中断恢复后紧接着再升级时，两份快照可能在同一秒里，不能重名。
	rel := filepath.Join(SnapshotsDir, fmt.Sprintf("%s-%s-%d", component, from, now.UnixNano()))
	dst := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	tmp := dst + ".partial"
	// 上一次复制到一半被打断留下的半份（名字带时间，不会重名）：里面是状态目录的副本，不留着。
	if old, _ := filepath.Glob(filepath.Join(filepath.Dir(dst), component+"-*.partial")); len(old) > 0 {
		for _, o := range old {
			os.RemoveAll(o)
		}
	}
	if err := copyTree(stateDir, tmp); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	return rel, syncDir(filepath.Dir(dst))
}

// RestoreSnapshot 用快照换回状态目录 stateDir（绝对路径）：先完整复制到旁边，再两次改名，最后删掉换下来的目录。
func RestoreSnapshot(root, snapshot, stateDir string) error {
	dir := filepath.Clean(stateDir)
	tmp, old := dir+".restore", dir+".replaced"
	os.RemoveAll(tmp)
	if err := copyTree(filepath.Join(root, snapshot), tmp); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	os.RemoveAll(old)
	if err := os.Rename(dir, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		os.RemoveAll(tmp)
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	return os.RemoveAll(old)
}

// PruneSnapshots 每个组件只留最近 keep 份快照（快照里有加密的私钥，不无限累积）。
func PruneSnapshots(root, component string, keep int) error {
	es, err := os.ReadDir(filepath.Join(root, SnapshotsDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	type snap struct {
		name string
		at   int64
	}
	var mine []snap
	for _, e := range es {
		rest, ok := strings.CutPrefix(e.Name(), component+"-")
		if !ok || strings.HasSuffix(rest, ".partial") {
			continue
		}
		var at int64
		if i := strings.LastIndexByte(rest, '-'); i >= 0 {
			fmt.Sscan(rest[i+1:], &at)
		}
		mine = append(mine, snap{e.Name(), at})
	}
	slices.SortFunc(mine, func(a, b snap) int { return cmp.Compare(b.at, a.at) })
	for i, s := range mine {
		if i >= keep {
			if err := os.RemoveAll(filepath.Join(root, SnapshotsDir, s.name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// copyTree 复制目录树：目录、普通文件、符号链接，保留权限与属主；套接字与命名管道跳过（服务启动时重建）。
func copyTree(src, dst string) error {
	type dirMode struct {
		path string
		mode os.FileMode
	}
	var dirs []dirMode // 目录的权限最后再设，免得先收紧了写不进子项
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		out := filepath.Join(dst, rel)
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch m := fi.Mode(); {
		case m.IsDir():
			if err := os.Mkdir(out, m.Perm()|0o700); err != nil {
				return err
			}
		case m.IsRegular():
			if err := copyFile(p, out, m.Perm()); err != nil {
				return err
			}
		case m&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if err := os.Symlink(t, out); err != nil {
				return err
			}
		case m&(fs.ModeSocket|fs.ModeNamedPipe) != 0:
			return nil
		default:
			return fmt.Errorf("%s 不是目录、普通文件或链接，不复制", p)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if err := os.Lchown(out, int(st.Uid), int(st.Gid)); err != nil {
				return err
			}
		}
		if fi.Mode().IsDir() {
			dirs = append(dirs, dirMode{out, fi.Mode().Perm()})
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i].path, dirs[i].mode); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}
