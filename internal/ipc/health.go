package ipc

import (
	"fmt"
	"time"

	"github.com/mumusds/qiao/internal/control"
)

// 健康项的文字（NET-01，故障表 L385～391）。qiaoctl 的 peers 与 doctor 共用；托盘（desktop/qiao_tray/model.py）写同样的句子。

const (
	// NoDataPathText 是 Status.NoDataPath 的诊断：不宣称仅凭 HTTPS 即可组网。
	NoDataPathText = "没有可用数据路径：到网关隧道（UDP）不通，也没有直连；控制通路（HTTPS）正常。首版不能只靠 HTTPS 组网"
	NoDataPathFix  = "放行本机到网关隧道端口的 UDP 出站（只放行 HTTPS 的网络不受支持）；本机的拒绝与阻断照常可用"
)

// SafeDeadline 给出“已建连接可用到安全截止 15:04:05（剩余 8 分钟）”：控制面离线时，已建连接靠本机已验证的证明
// 运行到它的截止。没有有效证明时为空。
func SafeDeadline(st *Status, now time.Time) string {
	end := time.Unix(st.ProofValidUntil, 0)
	if st.ProofValidUntil == 0 || st.ProofProblem != "" || !now.Before(end) {
		return ""
	}
	return fmt.Sprintf("已建连接可用到安全截止 %s（剩余 %s）", end.Local().Format("15:04:05"), control.DurationText(end.Sub(now)))
}

// SignerLateText 给出 Status.Signer 为 late 时的一句：证明多久没续签、还剩多久业务全部暂停。
func SignerLateText(st *Status, now time.Time) string {
	text := "签名器可能停机：证明已 " + control.DurationText(now.Sub(time.Unix(st.ProofIssuedAt, 0))) + "没有续签"
	if left := time.Unix(st.ProofValidUntil, 0).Sub(now); st.ProofValidUntil > 0 && left > 0 {
		text += "，" + control.DurationText(left) + "后业务访问全部暂停"
	}
	return text
}

// 存储故障（T12）。
const (
	StorageGatewayText = "网关存储故障：网关的库写不进，取不到新的状态证明"
	StorageGatewayFix  = "由网关管理员腾出网关状态目录所在磁盘的空间或修复磁盘；恢复后自动补取"
	StorageLocalText   = "本机库写不进（磁盘已满或读写出错）：新的申请与批准暂停"
	StorageLocalFix    = "腾出本机状态目录所在磁盘的空间；恢复可写后自动继续。本机的拒绝与阻断照常生效"
)

// 运行中的组网网段冲突（规格 L220）。
const (
	ConflictText = "冲突范围内的对端暂停组网通信，发往它们的明文由出站保护挡住"
	ConflictFix  = "调整冲突的本机网络，或让管理员为组网换一个网段；冲突消失后自动恢复"
)

// AuditText 给出审计队列最要紧的一种情况与处置（AUD-04、规格 L322 的三种：本地已无法记账、中央积压、队列即将满），
// 都正常时为空。
func AuditText(st *Status) (text, fix string) {
	a := st.Audit
	switch {
	case a.Full:
		return "本地已无法记账：审计队列已满，新的申请与批准暂停；已生效的授权、拒绝与撤回照常",
			"恢复与网关的同步后自动上传并腾出队列；也可调大 qiaod 的 --audit-max-bytes"
	case a.Rejected != "":
		return "网关拒收本机的审计日志（" + a.Rejected + "），被拒的批次留在本机每轮重试，业务不受影响",
			"请网关管理员在网站“审计”页查看拒收诊断；原因是签发时间在将来时，先校准本机时钟"
	case a.Backlog:
		text = fmt.Sprintf("中央积压：%d 批审计日志没有传到网关", a.Unsent)
		if a.Oldest > 0 {
			text += "（最早 " + time.Unix(a.Oldest, 0).Local().Format("01-02 15:04") + "）"
		}
		return text, "网关恢复接收后自动补传；请网关管理员检查网关存储"
	case a.Warn && a.MaxBytes > 0:
		return fmt.Sprintf("审计队列即将满：已用 %d%%，%d 批没有传到网关", a.Bytes*100/a.MaxBytes, a.Unsent),
			"恢复与网关的同步后自动上传；满了以后新的申请与批准会暂停"
	}
	return "", ""
}

// RetryText 给出对端不可达时的重试状态，例如“每 8 秒自动重试”。
func RetryText(p Peer) string {
	if p.Retry <= 0 {
		return ""
	}
	return fmt.Sprintf("每 %d 秒自动重试", p.Retry)
}
