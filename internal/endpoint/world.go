package endpoint

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/mumusds/qiao/internal/control"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/freshness"
	"github.com/mumusds/qiao/internal/grants"
	"github.com/mumusds/qiao/internal/identity"
	"github.com/mumusds/qiao/internal/keystore"
)

// Loaded 是从本机落盘的签名对象重新验证后得到的当前中央状态。
type Loaded struct {
	World *grants.World
	// Peers 是与本机之间有中央规则的对端（可以建立隧道、交换控制消息），按地址排序。
	Peers []Peer
	// PolicyVersion 是本机保存的策略版本；ProofSequence 是已接受证明的提交序号；
	// RevocationVersion 是随已接受证明执行的撤销名单版本（没有可用证明时为 0）。
	PolicyVersion, ProofSequence, RevocationVersion uint64
	// ProofIssuedAt、ProofExpiresAt 是已接受证明自己写的签发与截止时间（Unix 秒），只用于显示签名器健康：
	// 签发距今超过寿命的一半，说明签名器至少错过了一次续签（docs/dev/10）。没有已接受的证明时为 0。
	ProofIssuedAt, ProofExpiresAt int64
	// ProofProblem 非空时说明为什么没有可用的状态证明（此时 World.ValidUntil 为零，业务全部拒绝）。
	ProofProblem string
	// RevokedCerts 是已验证撤销名单里的隧道证书指纹（已排序）：交给隧道层挡在握手之外。
	RevokedCerts []string

	// 以下只用于显示，不参与任何判定（ADR 0008）。
	// Directory 是与本机没有规则的其他成员：绑定验签通过，且与已验证的成员快照登记的那一份一致。
	// 没有可用的状态证明时为空——对不上成员快照的条目不显示为成员。
	Directory []Peer
	// Names 是设备编号 → 已验签的显示名（对端、目录条目与本机）。没有的设备界面上显示地址。
	Names map[string]string
	// Presence 是网关上报的各设备最近一次同步时间（网关的时钟，未签名）；PresenceAt 是本机收到它的时间。
	Presence map[string]int64
	// TunnelUp：网关报告它的隧道与这台设备有已建立的会话（同样未签名、只作提示）。网关没有给出或报告没有的不在里面。
	TunnelUp   map[string]bool
	PresenceAt int64
}

// LoadWorld 从状态目录重新验证策略、对端绑定与状态证明，给出判定所需的 World。
//
// 没有可用证明（缺失、过期、与内容不匹配、被隔离）时仍返回对端列表——它们之间的隧道与控制消息
// 不依赖证明，这样拒绝与撤回通知在签名器停机时也送得出去——但 ValidUntil 为零，业务规则一条都不生效。
// 有可用证明时，对端还必须出现在成员快照里且不在撤销名单上（POL-01、POL-07）。
func LoadWorld(dir string, en *Enrolled, now time.Time) (*Loaded, error) {
	trust := &en.Bootstrap.Trust
	w := &grants.World{NetworkID: trust.NetworkID, Generation: trust.Generation, Self: *en.Binding, Peers: map[string]core.DeviceBinding{}}
	out := &Loaded{World: w, Peers: []Peer{}, Directory: []Peer{}, Names: map[string]string{}, Presence: map[string]int64{}, TunnelUp: map[string]bool{}}

	polRaw, err := os.ReadFile(filepath.Join(dir, filePolicy))
	if errors.Is(err, os.ErrNotExist) {
		out.ProofProblem = "还没有同步到策略"
		return out, nil
	}
	if err != nil {
		return out, err
	}
	// policy.cbor 是本机的策略视图（ADR 0026）：只含本机是来源或目的、或写了 * 的规则。判定只用到这些规则，
	// 在视图上与在全量策略上匹配的结果相同（core.ViewRules）。
	var view core.PolicyView
	if err := core.Verify(polRaw, trust.NetworkID, trust.Resolver(), &view); err != nil {
		return out, fmt.Errorf("endpoint: 本机保存的策略视图验证失败: %w", err)
	}
	if view.DeviceID != en.Binding.DeviceID {
		return out, fmt.Errorf("endpoint: 本机保存的策略视图属于另一台设备")
	}
	pol := view.Snapshot()
	out.PolicyVersion = pol.Version

	// 状态证明：整组重新验证。
	var st *freshness.State
	read := func(name string) []byte { b, _ := os.ReadFile(filepath.Join(dir, name)); return b }
	if proof := read(fileProof); proof == nil {
		out.ProofProblem = "没有状态证明（状态签名器未运行或尚未同步）"
	} else if v, err := newVerifier(dir, en, now); err != nil {
		out.ProofProblem = err.Error()
	} else if st, err = v.Accept(freshness.Bundle{Proof: proof, Policy: polRaw, Membership: read(fileMembership), Revocation: read(fileRevocation)}); err != nil {
		st = nil
		out.ProofProblem = "状态证明不可用：" + err.Error()
	}
	revoked := map[string]bool{}
	revokedFP := map[string]bool{}
	member := map[string][]byte{}
	if st != nil {
		out.ProofSequence, out.RevocationVersion = st.Proof.Sequence, st.Revocation.Version
		out.ProofIssuedAt, out.ProofExpiresAt = st.Proof.IssuedAt, st.Proof.ExpiresAt
		for _, id := range st.Revocation.RevokedDeviceIDs {
			revoked[id] = true
		}
		for _, fp := range st.Revocation.RevokedCertFingerprints {
			revokedFP[fp] = true
		}
		for _, m := range st.Membership.Members {
			member[m.DeviceID] = m.BindingDigest
		}
		selfOK := !revoked[en.Binding.DeviceID] && !revokedFP[en.Binding.CertFingerprint] && member[en.Binding.DeviceID] != nil
		switch {
		case !selfOK:
			out.ProofProblem = "本机不在成员名单里或已被撤销"
			w.SelfRevoked = true
		default:
			w.ValidUntil = st.ValidUntil
			if certEnd := time.Unix(en.Binding.NotAfter, 0); certEnd.Before(w.ValidUntil) {
				w.ValidUntil = certEnd // 取证书与证明两者较早的截止（POL-05）
			}
		}
	}

	if st == nil {
		// 证明不可用（过期、缺失）时，本机保存的撤销状态只要签名仍然有效就继续用：
		// 已知被撤销的设备不因为证明失效而重新成为隧道与控制消息的对端。这只会收紧。
		var rev core.RevocationState
		if raw := read(fileRevocation); raw != nil && core.Verify(raw, trust.NetworkID, trust.Resolver(), &rev) == nil {
			for _, id := range rev.RevokedDeviceIDs {
				revoked[id] = true
			}
			for _, fp := range rev.RevokedCertFingerprints {
				revokedFP[fp] = true
			}
		}
		if revoked[en.Binding.DeviceID] || revokedFP[en.Binding.CertFingerprint] {
			w.SelfRevoked = true // 证明不可用，但本机保存的撤销状态已列出本机
		}
	}

	var peersRaw [][]byte
	if data, err := os.ReadFile(filepath.Join(dir, filePeers)); err == nil {
		if err := cbor.Unmarshal(data, &peersRaw); err != nil {
			return out, fmt.Errorf("endpoint: 本机保存的对端表损坏")
		}
	}
	byID := map[string]Peer{}
	for fp := range revokedFP {
		out.RevokedCerts = append(out.RevokedCerts, fp)
	}
	sort.Strings(out.RevokedCerts)
	ipSeen := map[netip.Addr]bool{}
	for _, raw := range peersRaw {
		pb, err := verifyPeer(trust, raw, now)
		if err != nil || pb.DeviceID == en.Binding.DeviceID {
			continue
		}
		ip, err := netip.ParseAddr(pb.VirtualIP)
		if err != nil || ipSeen[ip] || pb.VirtualIP == en.Binding.VirtualIP {
			continue // 同一地址出现两个绑定：不采用后来的
		}
		if revoked[pb.DeviceID] || revokedFP[pb.CertFingerprint] {
			continue // 已撤销
		}
		if st != nil {
			if d := core.Digest(raw); !bytes.Equal(member[pb.DeviceID], d[:]) {
				continue // 不是成员快照登记的那一份绑定
			}
		}
		ipSeen[ip] = true
		byID[pb.DeviceID] = Peer{DeviceID: pb.DeviceID, IP: ip, Fingerprint: core.KeyFingerprint(pb.AuthPublicKey), CertFingerprint: pb.CertFingerprint}
		w.Peers[pb.DeviceID] = *pb
	}
	self := en.Binding.DeviceID
	for id := range w.Peers {
		// named：有一条两端都写明设备的规则把它与本机联系起来；wide：只靠写了 "*" 的规则（ADR 0016）。
		named, wide := false, false
		for i := range pol.Rules {
			if r := &pol.Rules[i]; r.Relates(self, id) {
				if r.Wide() {
					wide = true
				} else {
					named = true
				}
			}
		}
		if !named && !wide {
			delete(w.Peers, id) // 与本机没有规则的设备不当作对端
			continue
		}
		p := byID[id]
		p.Wide = !named
		out.Peers = append(out.Peers, p)
	}
	sort.Slice(out.Peers, func(i, j int) bool { return out.Peers[i].IP.Less(out.Peers[j].IP) })
	w.Policy = &pol

	// 成员目录与显示名。
	var df directoryFile
	if data, err := os.ReadFile(filepath.Join(dir, fileDirectory)); err == nil && cbor.Unmarshal(data, &df) != nil {
		df = directoryFile{} // 损坏：当作没有目录
	}
	nameVer := map[string]uint64{en.Binding.DeviceID: en.Binding.NameVersion} // 设备 → 绑定要求的最低名称版本
	for id, b := range w.Peers {
		nameVer[id] = b.NameVersion
	}
	if st != nil { // 目录条目必须对得上已验证的成员快照
		for _, raw := range df.Bindings {
			pb, err := verifyPeer(trust, raw, now)
			if err != nil || pb.DeviceID == en.Binding.DeviceID || revoked[pb.DeviceID] || revokedFP[pb.CertFingerprint] {
				continue
			}
			if d := core.Digest(raw); !bytes.Equal(member[pb.DeviceID], d[:]) {
				continue
			}
			ip, err := netip.ParseAddr(pb.VirtualIP)
			if _, related := w.Peers[pb.DeviceID]; err != nil || related || ipSeen[ip] || pb.VirtualIP == en.Binding.VirtualIP {
				continue
			}
			ipSeen[ip] = true
			nameVer[pb.DeviceID] = pb.NameVersion
			out.Directory = append(out.Directory, Peer{DeviceID: pb.DeviceID, IP: ip, Fingerprint: core.KeyFingerprint(pb.AuthPublicKey), CertFingerprint: pb.CertFingerprint})
		}
		sort.Slice(out.Directory, func(i, j int) bool { return out.Directory[i].IP.Less(out.Directory[j].IP) })
	}
	best := map[string]uint64{}
	for _, raw := range df.Names {
		var n core.DeviceName
		if core.Verify(raw, trust.NetworkID, trust.Resolver(), &n) != nil {
			continue
		}
		min, known := nameVer[n.DeviceID]
		if !known || n.NameVersion < min || n.NameVersion <= best[n.DeviceID] {
			continue // 不是可见设备、版本低于绑定要求、或已有更新的
		}
		// 签了名的名称也要过一遍规范化：含控制字符或双向控制符的不显示。
		if disp, _, err := identity.NormalizeName(n.Name); err != nil || disp != n.Name {
			continue
		}
		best[n.DeviceID], out.Names[n.DeviceID] = n.NameVersion, n.Name
	}
	for _, p := range df.Presence {
		if _, ok := nameVer[p.DeviceID]; ok && p.LastSync > 0 {
			out.Presence[p.DeviceID] = p.LastSync
			if p.Tunnel == control.PresenceTunnelUp {
				out.TunnelUp[p.DeviceID] = true
			}
		}
	}
	out.PresenceAt = df.At
	return out, nil
}

// SignAck 签一份“策略版本在本机的应用结果”（GW-03）。
// revocation 是本机已按其执行的撤销名单版本；未应用时不报（置零）。
func SignAck(auth *keystore.Key, network, deviceID string, version, revocation uint64, applied bool, reason string, now time.Time) ([]byte, error) {
	reason = core.TruncateReason(reason, 200)
	if !applied {
		revocation = 0
	}
	return core.Sign(auth, core.PolicyAck{NetworkID: network, DeviceID: deviceID, PolicyVersion: version, Applied: applied, Reason: reason, IssuedAt: now.Unix(),
		RevocationVersion: revocation})
}

// CurrentName 返回本机当前的显示名：目录里签发端签的本机名称对象中版本最高的一份（改过名的取新名），
// 没有时取入网时记下的名称。只验签、不看证明是否过期：重新入网（ADR 0022 第 4 条）沿用旧名时用。
func CurrentName(dir string) string {
	st, err := LoadState(dir)
	if err != nil {
		return ""
	}
	boot, err := loadBootstrap(dir)
	if err != nil || st.DeviceID == "" {
		return st.Name
	}
	var df directoryFile
	if data, err := os.ReadFile(filepath.Join(dir, fileDirectory)); err != nil || cbor.Unmarshal(data, &df) != nil {
		return st.Name
	}
	name, best := st.Name, uint64(0)
	for _, raw := range df.Names {
		var n core.DeviceName
		if core.Verify(raw, boot.Trust.NetworkID, boot.Trust.Resolver(), &n) != nil || n.DeviceID != st.DeviceID || n.NameVersion <= best {
			continue
		}
		if disp, _, err := identity.NormalizeName(n.Name); err == nil && disp == n.Name {
			name, best = n.Name, n.NameVersion
		}
	}
	return name
}
