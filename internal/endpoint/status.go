package endpoint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

const fileStatus = "status.json"

// StatusFreshFor 是状态文件被视为“仍在更新”的最长间隔。
const StatusFreshFor = 30 * time.Second

// PeerStatus 是到一台对端的数据路径状态。不含对端的真实地址。
type PeerStatus struct {
	DeviceID string `json:"device_id"`
	IP       string `json:"ip"`
	// Path：direct 直连；relay 经自有网关中继；none 没有可用数据路径。
	Path  string `json:"path"`
	Since int64  `json:"since"` // 进入当前状态的时间
}

// Status 是 qiaod 周期性写出的运行状态，供 qiaoctl 读取。不含秘密，不含真实地址。
// 本机 IPC 在 M1-D 到位后由它取代。
type Status struct {
	UpdatedAt     int64        `json:"updated_at"`
	Gateway       string       `json:"gateway"` // connected / unreachable：到网关隧道（发现与中继）的会话
	PolicyVersion uint64       `json:"policy_version"`
	LastSyncOK    int64        `json:"last_sync_ok"`
	LastSyncError string       `json:"last_sync_error,omitempty"`
	Peers         []PeerStatus `json:"peers"`
	In            []Rule       `json:"in"`
	Out           []Rule       `json:"out"`
	Pending       []Rule       `json:"pending"`
	// 闸门丢弃计数：发往未获准地址的出站包、源地址不是本机的出站包、来自未获准来源的入站包。
	DropOutDst uint64 `json:"drop_out_dst"`
	DropOutSrc uint64 `json:"drop_out_src"`
	DropInSrc  uint64 `json:"drop_in_src"`
}

// SaveStatus 原子地写出状态文件（所有本机用户可读）。
func SaveStatus(dir string, s *Status) error {
	data, _ := json.Marshal(s)
	return writeAtomic(filepath.Join(dir, fileStatus), data, 0o644)
}

// LoadStatus 读取状态文件。
func LoadStatus(dir string) (*Status, error) {
	data, err := os.ReadFile(filepath.Join(dir, fileStatus))
	if err != nil {
		return nil, err
	}
	var s Status
	return &s, json.Unmarshal(data, &s)
}
