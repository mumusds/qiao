package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/argon2"

	"github.com/mumusds/qiao/internal/core"
)

// 本文件实现“加密密钥文件 + 外部解锁秘密”这一种保护方式（KEY-01 的软件路径）。
// 解锁秘密从哪里来（systemd 凭据、TPM 解封、操作者输入）由部署决定，见 docs/dev/10；
// 本包只要求它经受限文件传入，不经命令行参数或环境变量。
// 硬件不可导出密钥是另一条路径，不在此文件内。

var (
	ErrWrongSecret   = errors.New("keystore: 解锁秘密不正确或密钥文件被改动")
	ErrBadFile       = errors.New("keystore: 密钥文件格式不正确")
	ErrLoosePerms    = errors.New("keystore: 文件权限过宽，要求仅属主可读写")
	ErrWeakParams    = errors.New("keystore: 密钥派生参数低于下限")
	ErrEmptySecret   = errors.New("keystore: 解锁秘密为空")
	ErrPurposeChange = errors.New("keystore: 密钥文件的用途与预期不符")
)

const (
	fileVersion = 1
	maxFileSize = 4 << 10
	saltLen     = 16
)

// KDFParams 是 Argon2id 的参数。默认取 RFC 9106 第 4 节的第二推荐组（64 MiB、3 轮、4 线程）。
type KDFParams struct {
	Time    uint32 `cbor:"1,keyasint"`
	MemKiB  uint32 `cbor:"2,keyasint"`
	Threads uint8  `cbor:"3,keyasint"`
}

// DefaultKDF 是生产默认值。
var DefaultKDF = KDFParams{Time: 3, MemKiB: 64 << 10, Threads: 4}

// 打开文件时接受的下限。低于它的文件一律拒绝，避免被替换成弱参数文件后离线猜解成本骤降。
var minKDF = KDFParams{Time: 1, MemKiB: 19 << 10, Threads: 1}

func (p KDFParams) ok() bool {
	return p.Time >= minKDF.Time && p.MemKiB >= minKDF.MemKiB && p.Threads >= minKDF.Threads &&
		p.Time <= 16 && p.MemKiB <= 1<<20 && p.Threads <= 16
}

type sealedFile struct {
	Version    int       `cbor:"1,keyasint"`
	Purpose    string    `cbor:"2,keyasint"`
	Public     []byte    `cbor:"3,keyasint"`
	KDF        KDFParams `cbor:"4,keyasint"`
	Salt       []byte    `cbor:"5,keyasint"`
	Nonce      []byte    `cbor:"6,keyasint"`
	Ciphertext []byte    `cbor:"7,keyasint"`
}

// Key 是一把已解锁的、限定单一用途的 Ed25519 签名密钥。
// 它实现 core.Signer；没有导出私钥字节的方法。
type Key struct {
	purpose core.Purpose
	priv    ed25519.PrivateKey
}

var _ core.Signer = (*Key)(nil)

// Generate 生成一把指定用途的新密钥。
func Generate(purpose core.Purpose) (*Key, error) {
	if purpose == "" {
		return nil, fmt.Errorf("keystore: 未指定用途")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Key{purpose: purpose, priv: priv}, nil
}

func (k *Key) Purpose() core.Purpose { return k.purpose }

// Public 返回公钥；密钥已销毁时返回 nil。
func (k *Key) Public() ed25519.PublicKey {
	if k.priv == nil {
		return nil
	}
	return k.priv.Public().(ed25519.PublicKey)
}
func (k *Key) KeyID() []byte { return core.KeyID(k.purpose, k.Public()) }
func (k *Key) Sign(msg []byte) ([]byte, error) {
	if k.priv == nil {
		return nil, errors.New("keystore: 密钥已销毁")
	}
	return ed25519.Sign(k.priv, msg), nil
}

// Destroy 覆写内存中的私钥。Go 运行时可能留有副本，这只是尽力而为。
func (k *Key) Destroy() {
	for i := range k.priv {
		k.priv[i] = 0
	}
	k.priv = nil
}

// String 与 GoString 防止私钥经 %v、%+v、%#v 进入日志。
func (k *Key) String() string   { return fmt.Sprintf("keystore.Key(%s)", k.purpose) }
func (k *Key) GoString() string { return k.String() }

// aad 把版本、用途、公钥与派生参数绑定到密文：改动其中任何一项都会导致解封失败。
func aad(f *sealedFile) ([]byte, error) {
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		return nil, err
	}
	return em.Marshal([]any{"qiao-keyfile-v1", f.Version, f.Purpose, f.Public, f.KDF, f.Salt})
}

func deriveAEAD(secret, salt []byte, p KDFParams) (cipher.AEAD, error) {
	kek := argon2.IDKey(secret, salt, p.Time, p.MemKiB, p.Threads, 32)
	defer clear(kek)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal 用解锁秘密加密密钥，返回密钥文件内容。
func Seal(k *Key, secret []byte, p KDFParams) ([]byte, error) {
	if k.priv == nil {
		return nil, errors.New("keystore: 密钥已销毁")
	}
	seed := k.priv.Seed()
	defer clear(seed)
	return sealRaw(string(k.purpose), k.Public(), seed, secret, p)
}

func sealRaw(purpose string, pub, priv, secret []byte, p KDFParams) ([]byte, error) {
	if len(secret) == 0 {
		return nil, ErrEmptySecret
	}
	if !p.ok() {
		return nil, ErrWeakParams
	}
	f := sealedFile{Version: fileVersion, Purpose: purpose, Public: pub, KDF: p, Salt: make([]byte, saltLen)}
	if _, err := rand.Read(f.Salt); err != nil {
		return nil, err
	}
	aead, err := deriveAEAD(secret, f.Salt, p)
	if err != nil {
		return nil, err
	}
	f.Nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(f.Nonce); err != nil {
		return nil, err
	}
	ad, err := aad(&f)
	if err != nil {
		return nil, err
	}
	f.Ciphertext = aead.Seal(nil, f.Nonce, priv, ad)
	em, _ := cbor.CoreDetEncOptions().EncMode()
	return em.Marshal(f)
}

// Open 解封密钥文件内容。want 是调用方预期的用途，不符则拒绝。
func Open(blob, secret []byte, want core.Purpose) (*Key, error) {
	pub, seed, err := openRaw(blob, secret, string(want))
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, ErrBadFile
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if !priv.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(pub)) {
		return nil, ErrBadFile
	}
	return &Key{purpose: want, priv: priv}, nil
}

func openRaw(blob, secret []byte, want string) (pub, priv []byte, err error) {
	if len(secret) == 0 {
		return nil, nil, ErrEmptySecret
	}
	if len(blob) > maxFileSize {
		return nil, nil, ErrBadFile
	}
	dm, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, ExtraReturnErrors: cbor.ExtraDecErrorUnknownField, IndefLength: cbor.IndefLengthForbidden}.DecMode()
	if err != nil {
		return nil, nil, err
	}
	var f sealedFile
	if err := dm.Unmarshal(blob, &f); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrBadFile, err)
	}
	if f.Version != fileVersion || len(f.Salt) != saltLen || len(f.Public) != 32 {
		return nil, nil, ErrBadFile
	}
	if !f.KDF.ok() {
		return nil, nil, ErrWeakParams
	}
	if f.Purpose != want {
		return nil, nil, fmt.Errorf("%w: 文件为 %q，预期 %q", ErrPurposeChange, f.Purpose, want)
	}
	aead, err := deriveAEAD(secret, f.Salt, f.KDF)
	if err != nil {
		return nil, nil, err
	}
	if len(f.Nonce) != aead.NonceSize() {
		return nil, nil, ErrBadFile
	}
	ad, err := aad(&f)
	if err != nil {
		return nil, nil, err
	}
	priv, err = aead.Open(nil, f.Nonce, f.Ciphertext, ad)
	if err != nil {
		return nil, nil, ErrWrongSecret
	}
	return f.Public, priv, nil
}

// Save 把密钥文件内容原子地写到 path，权限 0600。已存在则拒绝，避免静默覆盖现有身份。
func Save(path string, blob []byte) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("keystore: %s 已存在，拒绝覆盖", path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".qiao-key-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(blob); err != nil {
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
	// Link 在目标已存在时失败，不会像 Rename 那样替换它。
	if err := os.Link(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// readPrivate 读取一个必须是普通文件、且组与其他用户无任何权限的文件。
func readPrivate(path string, limit int64) ([]byte, error) {
	// 不跟随符号链接地打开，再对同一个描述符核对：检查的和读的是同一个文件。
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %s 不是普通文件", ErrBadFile, path)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s 不是普通文件", ErrBadFile, path)
	}
	if fi.Mode().Perm()&fs.FileMode(0o077) != 0 {
		return nil, fmt.Errorf("%w: %s 为 %04o", ErrLoosePerms, path, fi.Mode().Perm())
	}
	if fi.Size() > limit {
		return nil, ErrBadFile
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrBadFile
	}
	return data, nil
}

// Load 读取并解封 path 处的密钥文件。
func Load(path string, secret []byte, want core.Purpose) (*Key, error) {
	blob, err := readPrivate(path, maxFileSize)
	if err != nil {
		return nil, err
	}
	return Open(blob, secret, want)
}

// ReadSecretFile 从受限文件读取解锁秘密，去掉末尾一个换行。
// 用于 systemd LoadCredential（$CREDENTIALS_DIRECTORY 下的文件）或安装器写入的临时受限文件。
func ReadSecretFile(path string) ([]byte, error) {
	b, err := readPrivate(path, 4<<10)
	if err != nil {
		return nil, err
	}
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
	}
	if len(b) == 0 {
		return nil, ErrEmptySecret
	}
	return b, nil
}

// Erase 尽力擦除一个密钥文件（退网，CL-06）：用零覆盖原有长度、落盘，再删除。日志式或写时复制的文件系统、
// 固态盘不保证覆盖到原来的物理块；文件本身是用解锁秘密加密的，擦除只是多一道。不跟随符号链接；不存在不算错。
func Erase(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("keystore: %s 不是普通文件，不擦除", path)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	zero := make([]byte, 4096)
	for left := fi.Size(); left > 0; {
		n := int64(len(zero))
		if left < n {
			n = left
		}
		if _, err := f.Write(zero[:n]); err != nil {
			f.Close()
			return err
		}
		left -= n
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Remove(path)
}

func cborUnmarshal(b []byte, v any) error { return cbor.Unmarshal(b, v) }
