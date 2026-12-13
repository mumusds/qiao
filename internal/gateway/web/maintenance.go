package web

import (
	"net/http"

	"github.com/mumusds/qiao/internal/gateway/auth"
	gwsync "github.com/mumusds/qiao/internal/gateway/sync"
	"github.com/mumusds/qiao/internal/recovery"
	"github.com/mumusds/qiao/internal/version"
)

// 维护页（L152）：程序版本、发布根指纹与本机高水位、最近一次备份与读回核验、最近一次从备份恢复，
// 以及离线升级的步骤。网站不执行升级、不下载任何东西，也不做备份；这里只显示与说明。

// releaseInfo 是维护页上的发行信任（安装器记录）。
type releaseInfo struct {
	Fingerprint string
	RootVersion uint64
	RootExpires string
	Sequence    uint64
	MinSecure   string
}

func (s *Server) maintenancePage(w http.ResponseWriter, r *http.Request) {
	se, _, ok := s.authed(w, r)
	if !ok {
		return
	}
	bk, err := s.cfg.Net.LastBackup(r.Context())
	if err != nil {
		s.fail(w, r, "读取备份记录失败", err)
		return
	}
	var (
		rel    *releaseInfo
		relErr string
	)
	if s.cfg.ReleaseTrust != nil {
		if t, err := s.cfg.ReleaseTrust(); err != nil {
			relErr = err.Error()
		} else if t != nil {
			rel = &releaseInfo{Fingerprint: t.Fingerprint, RootVersion: t.State.RootVersion, RootExpires: t.Root.Expires.Local().Format("2006-01-02"),
				Sequence: t.State.Sequence, MinSecure: t.State.MinSecure}
		}
	}
	commit := version.Commit
	if len(commit) > 12 {
		commit = commit[:12]
	}
	s.render(w, http.StatusOK, "maintenance", struct {
		page
		Version, Commit, Spec string
		Release               *releaseInfo
		ReleaseErr            string
		Backup                *gwsync.BackupRecord
		Rec                   recovery.State
		Admin                 bool
	}{s.base(r, "维护", se, ""), version.Version, commit, version.SpecBaseline, rel, relErr, bk, s.cfg.Net.Recovery(), se.Role == auth.RoleAdmin})
}
