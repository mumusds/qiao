package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// HandBack 把状态目录里以 root 新建的文件交还给目录的属主。
//
// 服务以专用账户运行、状态目录归这个账户时，管理员以 root 在同一个目录上跑管理命令会留下 root 属主的文件
// （数据库的日志文件、新写出的对象），服务随后就读写不了。本函数在命令结束时调用：调用者是 root 而目录属主
// 不是 root 时，把目录下属主不同的条目改回目录属主；不跟随符号链接。其他情况什么都不做。
func HandBack(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return nil // 目录还不存在（命令没走到建目录那一步）
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil
	}
	uid, gid := int(st.Uid), int(st.Gid)
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if s, ok := info.Sys().(*syscall.Stat_t); ok && int(s.Uid) == uid && int(s.Gid) == gid {
			return nil
		}
		return os.Lchown(p, uid, gid)
	})
}
