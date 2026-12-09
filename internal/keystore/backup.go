package keystore

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// 加密备份（T10、GW-05、ADR 0018、ADR 0020）。不新增算法：密钥用 Argon2id 从备份秘密派生，
// 正文按 64 KiB 分块做 AES-256-GCM，与密钥文件同一套。
//
//	"QIAOBAK1" | 头部长度（4 字节，大端） | 头部（CBOR） | 块 … 块
//	块 = 密文长度（4 字节，大端） | 密文
//
// 头部明文，但它的 SHA-256 参与每一块的认证：改动头部的任何字节（参数、清单、时间）都解不开。
// 每块的 nonce 是头部里的随机前缀加块序号；关联数据是头部摘要、块序号与“末块”标志，
// 所以块不能调换、删除、截断，末块之后不能再接任何东西。
// 正文是清单里各文件内容的顺序拼接；读出后逐个核对长度与 SHA-256。

const (
	backupMagic = "QIAOBAK1"
	backupChunk = 64 << 10
	// MaxBackupSize 是备份正文的上限。备份整个读进内存处理，超过时拒绝而不是截断。
	MaxBackupSize = 1 << 30
	maxHeader     = 1 << 20

	PurposeGatewayBackup = "gateway-backup"
	PurposeAdminBackup   = "admin-backup"
)

// ErrBackup 表示备份文件格式不对、被改动、秘密不对或用途不符。为不给猜测者提示，原因不细分。
var ErrBackup = errors.New("keystore: 备份文件无法打开（秘密不对、文件被改动或不是这一类备份）")

// BackupEntry 是清单里的一个文件。
type BackupEntry struct {
	Name   string `cbor:"1,keyasint"`
	Size   int64  `cbor:"2,keyasint"`
	SHA256 []byte `cbor:"3,keyasint"`
	Mode   uint32 `cbor:"4,keyasint"`
}

// BackupHeader 是备份的头部。Meta 放不涉密的说明（如网络编号、状态序号），恢复时显示给操作者。
type BackupHeader struct {
	Version     int               `cbor:"1,keyasint"`
	Purpose     string            `cbor:"2,keyasint"`
	KDF         KDFParams         `cbor:"3,keyasint"`
	Salt        []byte            `cbor:"4,keyasint"`
	NoncePrefix []byte            `cbor:"5,keyasint"`
	CreatedAt   int64             `cbor:"6,keyasint"`
	Files       []BackupEntry     `cbor:"7,keyasint"`
	Meta        map[string]string `cbor:"8,keyasint"`
}

// BackupFile 是备份里的一个文件。名称只能是单层文件名。
type BackupFile struct {
	Name string
	Mode uint32
	Data []byte
}

func validName(n string) bool {
	return n != "" && n != "." && n != ".." && filepath.Base(n) == n && len(n) <= 255
}

func chunkAD(hdrSum []byte, idx uint64, last bool) []byte {
	ad := make([]byte, 0, len(hdrSum)+9)
	ad = append(ad, hdrSum...)
	ad = binary.BigEndian.AppendUint64(ad, idx)
	if last {
		return append(ad, 1)
	}
	return append(ad, 0)
}

func chunkNonce(prefix []byte, idx uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), prefix...), idx)
}

// WriteBackup 把 files 加密写进 w。secret 是备份秘密（默认即解锁秘密）。
func WriteBackup(w io.Writer, purpose string, secret []byte, p KDFParams, now time.Time, meta map[string]string, files []BackupFile) error {
	if len(secret) == 0 {
		return errors.New("keystore: 备份秘密为空")
	}
	if !p.ok() {
		return errors.New("keystore: 备份的派生参数低于下限")
	}
	h := BackupHeader{Version: 1, Purpose: purpose, KDF: p, CreatedAt: now.Unix(), Meta: meta,
		Salt: make([]byte, saltLen), NoncePrefix: make([]byte, 4)}
	if _, err := rand.Read(h.Salt); err != nil {
		return err
	}
	if _, err := rand.Read(h.NoncePrefix); err != nil {
		return err
	}
	var total int64
	seen := map[string]bool{}
	for _, f := range files {
		if !validName(f.Name) || seen[f.Name] {
			return fmt.Errorf("keystore: 备份里的文件名不合法或重复: %q", f.Name)
		}
		seen[f.Name] = true
		sum := sha256.Sum256(f.Data)
		h.Files = append(h.Files, BackupEntry{Name: f.Name, Size: int64(len(f.Data)), SHA256: sum[:], Mode: f.Mode})
		total += int64(len(f.Data))
	}
	if total > MaxBackupSize {
		return fmt.Errorf("keystore: 备份正文超过上限 %d 字节", MaxBackupSize)
	}
	hdr, err := cbor.Marshal(h)
	if err != nil {
		return err
	}
	aead, err := deriveAEAD(secret, h.Salt, p)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	out.WriteString(backupMagic)
	out.Write(binary.BigEndian.AppendUint32(nil, uint32(len(hdr))))
	out.Write(hdr)
	hdrSum := sha256.Sum256(out.Bytes()) // 魔数、长度与头部一起
	plain := make([]byte, 0, total)
	for _, f := range files {
		plain = append(plain, f.Data...)
	}
	for idx := uint64(0); ; idx++ {
		n := min(backupChunk, len(plain))
		last := n == len(plain)
		ct := aead.Seal(nil, chunkNonce(h.NoncePrefix, idx), plain[:n], chunkAD(hdrSum[:], idx, last))
		out.Write(binary.BigEndian.AppendUint32(nil, uint32(len(ct))))
		out.Write(ct)
		plain = plain[n:]
		if last {
			break
		}
	}
	_, err = w.Write(out.Bytes())
	return err
}

// ReadBackupHeader 只读出头部（不解密），用于显示备份是什么、何时做的。头部未经认证，不可据此做任何判定。
func ReadBackupHeader(data []byte) (*BackupHeader, error) {
	h, _, err := splitBackup(data)
	return h, err
}

func splitBackup(data []byte) (*BackupHeader, []byte, error) {
	if len(data) < len(backupMagic)+4 || string(data[:len(backupMagic)]) != backupMagic {
		return nil, nil, ErrBackup
	}
	n := binary.BigEndian.Uint32(data[len(backupMagic):])
	rest := data[len(backupMagic)+4:]
	if n > maxHeader || int(n) > len(rest) {
		return nil, nil, ErrBackup
	}
	var h BackupHeader
	if err := cbor.Unmarshal(rest[:n], &h); err != nil || h.Version != 1 {
		return nil, nil, ErrBackup
	}
	return &h, data[:len(backupMagic)+4+int(n)], nil
}

// ReadBackup 解密并核对整份备份，返回头部与文件。用途不符、秘密不对、任何一处被改动、被截断都拒绝，
// 不返回任何部分内容。
func ReadBackup(data []byte, purpose string, secret []byte) (*BackupHeader, []BackupFile, error) {
	h, head, err := splitBackup(data)
	if err != nil {
		return nil, nil, err
	}
	if h.Purpose != purpose || !h.KDF.ok() || len(h.Salt) != saltLen || len(h.NoncePrefix) != 4 {
		return nil, nil, ErrBackup
	}
	var total int64
	seen := map[string]bool{}
	for _, f := range h.Files {
		if !validName(f.Name) || seen[f.Name] || f.Size < 0 || len(f.SHA256) != sha256.Size {
			return nil, nil, ErrBackup
		}
		seen[f.Name] = true
		total += f.Size
		if total > MaxBackupSize {
			return nil, nil, ErrBackup
		}
	}
	aead, err := deriveAEAD(secret, h.Salt, h.KDF)
	if err != nil {
		return nil, nil, ErrBackup
	}
	hdrSum := sha256.Sum256(head)
	body := data[len(head):]
	plain := make([]byte, 0, total)
	for idx := uint64(0); ; idx++ {
		if len(body) < 4 {
			return nil, nil, ErrBackup // 截断：没有末块
		}
		n := binary.BigEndian.Uint32(body)
		if int64(n) > backupChunk+int64(aead.Overhead()) || int(n) > len(body)-4 {
			return nil, nil, ErrBackup
		}
		ct := body[4 : 4+n]
		body = body[4+n:]
		last := len(body) == 0
		pt, err := aead.Open(nil, chunkNonce(h.NoncePrefix, idx), ct, chunkAD(hdrSum[:], idx, last))
		if err != nil {
			return nil, nil, ErrBackup // 含：末块之后又接了块、或把中间块当末块
		}
		plain = append(plain, pt...)
		if int64(len(plain)) > total {
			return nil, nil, ErrBackup
		}
		if last {
			break
		}
	}
	if int64(len(plain)) != total {
		return nil, nil, ErrBackup
	}
	out := make([]BackupFile, 0, len(h.Files))
	for _, f := range h.Files {
		d := plain[:f.Size]
		plain = plain[f.Size:]
		if sum := sha256.Sum256(d); !bytes.Equal(sum[:], f.SHA256) {
			return nil, nil, ErrBackup
		}
		out = append(out, BackupFile{Name: f.Name, Mode: f.Mode, Data: d})
	}
	return h, out, nil
}

// ReadDirFiles 读出 dir 里的普通文件（不进子目录、不跟随链接），skip 为真的跳过。
// 返回的 others 是没有备份的其他条目（子目录、链接等），由调用方告诉操作者。
// 密钥文件照原样读出：它们本身已用解锁秘密封存，这里只当作不透明的字节。
func ReadDirFiles(dir string, skip func(name string) bool) (files []BackupFile, others []string, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range ents {
		name := e.Name()
		if skip != nil && skip(name) {
			continue
		}
		if !e.Type().IsRegular() {
			others = append(others, name)
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, nil, err
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, err
		}
		files = append(files, BackupFile{Name: name, Mode: uint32(info.Mode().Perm()), Data: data})
	}
	return files, others, nil
}

// WriteDirFiles 把备份里的文件写进 dir。dir 须不存在或为空：恢复只往干净的目录里写，不覆盖任何现有文件。
// 目录建成 0700；文件按原权限写入，但去掉执行位与其他用户的全部权限。
func WriteDirFiles(dir string, files []BackupFile) error {
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return fmt.Errorf("keystore: 目标目录 %s 不是空的", dir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	for _, f := range files {
		if !validName(f.Name) {
			return fmt.Errorf("keystore: 文件名不合法: %q", f.Name)
		}
		mode := os.FileMode(f.Mode) & 0o660
		if mode&0o600 == 0 {
			mode = 0o600
		}
		p := filepath.Join(dir, f.Name)
		w, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		if _, err := w.Write(f.Data); err != nil {
			w.Close()
			return err
		}
		if err := w.Sync(); err != nil {
			w.Close()
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		if err := os.Chmod(p, mode); err != nil { // 不受 umask 影响
			return err
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
