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

// RetryText 给出对端不可达时的重试状态，例如“每 8 秒自动重试”。
func RetryText(p Peer) string {
	if p.Retry <= 0 {
		return ""
	}
	return fmt.Sprintf("每 %d 秒自动重试", p.Retry)
}
