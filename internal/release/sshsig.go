package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// OpenSSH 签名格式（SSHSIG，OpenSSH 源码 PROTOCOL.sshsig）。只支持 Ed25519 密钥与 SHA-512 散列：
// 发布者与安装方都由本产品决定，没有兼容其他算法的需要；独立核对用 ssh-keygen -Y verify。

// Namespace 是发行元数据签名的命名空间。签名里写着它，别处的 SSH 签名不能挪来用。
const Namespace = "qiao-release"

const (
	sigMagic   = "SSHSIG"
	sigVersion = 1
	keyType    = "ssh-ed25519"
	hashAlg    = "sha512"
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
	// maxBlocks 限制一个签名文件里的签名块数，免得被塞进大量无用的块。
	maxBlocks = 32
)

var errSig = errors.New("release: 签名格式不对")

func putString(b *bytes.Buffer, s []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	b.Write(l[:])
	b.Write(s)
}

func getString(p []byte) (s, rest []byte, err error) {
	if len(p) < 4 {
		return nil, nil, errSig
	}
	n := binary.BigEndian.Uint32(p)
	if uint64(n) > uint64(len(p)-4) {
		return nil, nil, errSig
	}
	return p[4 : 4+n], p[4+n:], nil
}

// wirePublic 是 Ed25519 公钥的 SSH 线上编码。
func wirePublic(pub ed25519.PublicKey) []byte {
	var b bytes.Buffer
	putString(&b, []byte(keyType))
	putString(&b, pub)
	return b.Bytes()
}

func parseWirePublic(w []byte) (ed25519.PublicKey, error) {
	t, rest, err := getString(w)
	if err != nil || string(t) != keyType {
		return nil, fmt.Errorf("%w：只接受 %s 密钥", errSig, keyType)
	}
	k, rest, err := getString(rest)
	if err != nil || len(rest) != 0 || len(k) != ed25519.PublicKeySize {
		return nil, errSig
	}
	return ed25519.PublicKey(k), nil
}

// KeyID 是公钥的指纹，写法与 ssh-keygen -l 相同：SHA256: 加上无填充的 base64。
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(wirePublic(pub))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// AuthorizedKey 是公钥的 OpenSSH 文本写法（ssh-ed25519 AAAA…），用于 allowed_signers 与元数据里的密钥表。
func AuthorizedKey(pub ed25519.PublicKey) string {
	return keyType + " " + base64.StdEncoding.EncodeToString(wirePublic(pub))
}

// ParseAuthorizedKey 解析 “ssh-ed25519 AAAA…”（不带注释）。
func ParseAuthorizedKey(s string) (ed25519.PublicKey, error) {
	f := strings.Fields(s)
	if len(f) != 2 || f[0] != keyType {
		return nil, fmt.Errorf("%w：公钥须写作 “%s <base64>”", errSig, keyType)
	}
	w, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, errSig
	}
	return parseWirePublic(w)
}

// signedData 是 SSHSIG 实际被签的字节：魔数、命名空间、保留字段、散列算法、消息的 SHA-512。
func signedData(msg []byte) []byte {
	h := sha512.Sum512(msg)
	var b bytes.Buffer
	b.WriteString(sigMagic)
	putString(&b, []byte(Namespace))
	putString(&b, nil)
	putString(&b, []byte(hashAlg))
	putString(&b, h[:])
	return b.Bytes()
}

// Signer 是能做 Ed25519 签名的密钥（internal/keystore.Key 满足它）。私钥不离开它。
type Signer interface {
	Public() ed25519.PublicKey
	Sign(msg []byte) ([]byte, error)
}

// Sign 给消息签一个 SSHSIG 签名块（ASCII 铠装，与 ssh-keygen -Y sign 的输出同格式）。
func Sign(k Signer, msg []byte) ([]byte, error) {
	sig, err := k.Sign(signedData(msg))
	if err != nil {
		return nil, err
	}
	var inner bytes.Buffer
	putString(&inner, []byte(keyType))
	putString(&inner, sig)
	var b bytes.Buffer
	b.WriteString(sigMagic)
	binary.Write(&b, binary.BigEndian, uint32(sigVersion))
	putString(&b, wirePublic(k.Public()))
	putString(&b, []byte(Namespace))
	putString(&b, nil)
	putString(&b, []byte(hashAlg))
	putString(&b, inner.Bytes())
	enc := base64.StdEncoding.EncodeToString(b.Bytes())
	var out strings.Builder
	out.WriteString(armorBegin + "\n")
	for len(enc) > 70 {
		out.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	out.WriteString(enc + "\n" + armorEnd + "\n")
	return []byte(out.String()), nil
}

// sigBlock 是从签名文件里解出的一个签名：签名者的公钥与签名值。
type sigBlock struct {
	pub ed25519.PublicKey
	sig []byte
}

// parseSigFile 解出签名文件里的全部签名块。格式不对的块整份拒绝：签名文件由发布工具写出，不该有杂物。
func parseSigFile(data []byte) ([]sigBlock, error) {
	var out []sigBlock
	rest := string(data)
	for {
		i := strings.Index(rest, armorBegin)
		if i < 0 {
			if strings.TrimSpace(rest) != "" {
				return nil, fmt.Errorf("%w：签名块之外有多余内容", errSig)
			}
			break
		}
		if strings.TrimSpace(rest[:i]) != "" {
			return nil, fmt.Errorf("%w：签名块之外有多余内容", errSig)
		}
		rest = rest[i+len(armorBegin):]
		j := strings.Index(rest, armorEnd)
		if j < 0 {
			return nil, errSig
		}
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(rest[:j]), ""))
		if err != nil {
			return nil, errSig
		}
		rest = rest[j+len(armorEnd):]
		blk, err := parseBlob(raw)
		if err != nil {
			return nil, err
		}
		if out = append(out, blk); len(out) > maxBlocks {
			return nil, fmt.Errorf("%w：签名块超过 %d 个", errSig, maxBlocks)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w：没有签名块", errSig)
	}
	return out, nil
}

func parseBlob(p []byte) (sigBlock, error) {
	if !bytes.HasPrefix(p, []byte(sigMagic)) || len(p) < len(sigMagic)+4 {
		return sigBlock{}, errSig
	}
	p = p[len(sigMagic):]
	if binary.BigEndian.Uint32(p) != sigVersion {
		return sigBlock{}, fmt.Errorf("%w：版本不是 %d", errSig, sigVersion)
	}
	p = p[4:]
	var fields [5][]byte
	for i := range fields {
		var err error
		if fields[i], p, err = getString(p); err != nil {
			return sigBlock{}, err
		}
	}
	if len(p) != 0 {
		return sigBlock{}, errSig
	}
	pub, err := parseWirePublic(fields[0])
	if err != nil {
		return sigBlock{}, err
	}
	if string(fields[1]) != Namespace || len(fields[2]) != 0 || string(fields[3]) != hashAlg {
		return sigBlock{}, fmt.Errorf("%w：命名空间须为 %s、散列须为 %s", errSig, Namespace, hashAlg)
	}
	t, rest, err := getString(fields[4])
	if err != nil || string(t) != keyType {
		return sigBlock{}, errSig
	}
	sig, rest, err := getString(rest)
	if err != nil || len(rest) != 0 || len(sig) != ed25519.SignatureSize {
		return sigBlock{}, errSig
	}
	return sigBlock{pub: pub, sig: sig}, nil
}

// countValid 数出对 msg 有效、且来自 allowed 里不同密钥的签名个数。不在 allowed 里的、无效的都不算。
func countValid(msg, sigFile []byte, allowed map[string]ed25519.PublicKey) (int, error) {
	blocks, err := parseSigFile(sigFile)
	if err != nil {
		return 0, err
	}
	data := signedData(msg)
	seen := map[string]bool{}
	for _, b := range blocks {
		id := KeyID(b.pub)
		want, ok := allowed[id]
		if !ok || seen[id] || !want.Equal(b.pub) {
			continue
		}
		if ed25519.Verify(want, data, b.sig) {
			seen[id] = true
		}
	}
	return len(seen), nil
}
