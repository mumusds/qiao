// Package cli 放各命令共用的小件：退出码、解锁秘密的来源、默认目录。
//
// 秘密从不经命令行参数或环境变量传入（OPS-01、PRIV-01）：进程参数对本机其他用户可见。
package cli

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mumusds/qiao/internal/keystore"
)

// 稳定退出码（OPS-02）。脚本可以依赖这些值。
const (
	ExitOK       = 0 // 成功；doctor 全部检查通过
	ExitFailed   = 1 // 操作失败；doctor 有未通过的检查
	ExitUsage    = 2 // 参数错误
	ExitPending  = 3 // 等待管理端：入网申请已提交、待签发端批准，或网关待带回信任根
	ExitConflict = 4 // 预检发现组网网段与本机已有网络重叠
	// 本机接口（qiaoctl）：
	ExitForbidden   = 5 // 当前 OS 账户没有这项权限
	ExitStale       = 6 // 申请已变化或状态不允许：重新查看后再操作
	ExitUnavailable = 7 // 本机服务 qiaod 没有运行
)

// 默认状态目录。部署时可用 --dir 改到别处，见 docs/dev/10。
const (
	DefaultClientDir  = "/var/lib/qiao/client"
	DefaultGatewayDir = "/var/lib/qiao/gateway"
	DefaultAdminDir   = "/var/lib/qiao/admin"
	DefaultReleaseDir = "/var/lib/qiao/release" // 发布者目录：发布根密钥与发布密钥（ADR 0027），与管理端目录分开
	DefaultTun        = "qiao0"
)

// LocalUnlockFile 是 --unlock-local 存放随机解锁秘密的文件名（在状态目录内）。
const LocalUnlockFile = "unlock.local"

// ErrNoUnlock 表示没有指定解锁秘密的来源。
var ErrNoUnlock = errors.New("需要解锁秘密：用 --unlock-file 指定一个仅属主可读的文件；" +
	"或显式加 --unlock-local，把随机秘密存在状态目录内（只靠文件权限保护，磁盘被复制即失守）")

// Unlock 取得保护密钥文件的解锁秘密。
//
// file 非空时从该文件读（文件须仅属主可读写）。否则若 dir 下已有本地秘密文件就用它；
// 再否则只有 local 为真才生成一份——这种方式的保护强度只相当于文件权限，
// 调用方要把这一点如实告诉操作者（KEY-01）。
func Unlock(dir, file string, local bool) (secret []byte, isLocal bool, err error) {
	if file != "" {
		s, err := keystore.ReadSecretFile(file)
		return s, false, err
	}
	p := filepath.Join(dir, LocalUnlockFile)
	if s, err := keystore.ReadSecretFile(p); err == nil {
		return s, true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, true, err
	}
	if !local {
		return nil, false, ErrNoUnlock
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, true, err
	}
	s := []byte(base64.RawStdEncoding.EncodeToString(raw))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, true, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, true, err
	}
	if _, err := f.Write(s); err != nil {
		f.Close()
		return nil, true, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, true, err
	}
	return s, true, f.Close()
}

// Die 把错误写到标准错误并以 code 退出。
func Die(program string, code int, err error) {
	fmt.Fprintf(os.Stderr, "%s：%v\n", program, err)
	os.Exit(code)
}

// WriteSecretFile 把一段秘密写进一个新建的、仅属主可读写的文件。已存在则失败，不覆盖。
func WriteSecretFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path) // 没写全的秘密文件不留：留着的话重跑会因“已存在”失败，使用者也可能把半份当整份
	}
	return err
}

// BackupSecret 取加密备份的秘密（T10、ADR 0020）：--secret-file 优先；否则用解锁秘密（--unlock-file）。
// 本机自动解锁的秘密存在状态目录里，用它加密的备份离开这台主机就打不开，所以不用。
func BackupSecret(dir, secretFile, unlockFile string, restoring bool) ([]byte, error) {
	if secretFile != "" {
		return keystore.ReadSecretFile(secretFile)
	}
	if unlockFile != "" {
		return keystore.ReadSecretFile(unlockFile)
	}
	if restoring {
		return nil, errors.New("需要 --secret-file（制作备份时用的秘密）或 --unlock-file（备份默认用解锁秘密加密）")
	}
	if _, local, err := Unlock(dir, "", false); err == nil && local {
		return nil, errors.New("本机用的是自动解锁（unlock.local），它不能用来加密备份：用 --secret-file 指定备份秘密，并把它另外保存")
	}
	return nil, errors.New("需要 --unlock-file 或 --secret-file")
}
