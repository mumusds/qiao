package endpoint

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/checkpoint"
	"github.com/mumusds/qiao/internal/core"
)

// ExportState 把本机手里的签名对象导出成检查点格式（qiaoctl export-state），供签发端从备份恢复后核对（T10、ADR 0020）：
// 本机最近接受的状态证明（只适用于本机）与本机的策略视图、成员快照、撤销状态，本机与成员目录里的设备绑定、
// 本机隧道证书、显示名对象。策略视图里没有全网策略原文，所以它只能证明提交序号、成员与撤销，不能单独作为重建的基准（ADR 0026）。
// 只有签名对象，没有任何密钥；签发端逐份验签，验不过的不用。
func ExportState(dir string, trust *core.TrustBundle, now time.Time) (*checkpoint.File, error) {
	var err error
	read := func(name string) ([]byte, error) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return data, err
	}
	f := &checkpoint.File{Version: 1, Kind: checkpoint.KindEndpoint, NetworkID: trust.NetworkID, Generation: trust.Generation, CreatedAt: now.Unix(),
		Bindings: [][]byte{}, Certs: []string{}, Names: [][]byte{}}
	for _, it := range []struct {
		name string
		out  *[]byte
	}{{fileProof, &f.Proof}, {filePolicy, &f.Policy}, {fileMembership, &f.Membership}, {fileRevocation, &f.Revocation}} {
		if *it.out, err = read(it.name); err != nil {
			return nil, err
		}
	}
	if f.Proof == nil {
		f.Policy, f.Membership, f.Revocation = nil, nil, nil
	}
	own, err := read(fileBinding)
	if err != nil {
		return nil, err
	}
	if own == nil {
		return nil, errors.New("endpoint: 本机尚未入网，没有可导出的状态")
	}
	f.Bindings = append(f.Bindings, own)
	cert, err := read(fileCert)
	if err != nil {
		return nil, err
	}
	if cert != nil {
		f.Certs = append(f.Certs, string(cert))
	}
	data, err := read(fileDirectory)
	if err != nil {
		return nil, err
	}
	var df directoryFile
	if data != nil && cbor.Unmarshal(data, &df) == nil {
		f.Bindings = append(f.Bindings, df.Bindings...)
		f.Names = append(f.Names, df.Names...)
	}
	return f, nil
}
