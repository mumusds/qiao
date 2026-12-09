package grants

import (
	"context"
	"database/sql"

	"github.com/mumusds/qiao/internal/store"
)

// 本文件是本机连接日志（ADR 0017“连接日志只留本机”；勘误 D1、D2）。
//
// 只记与每个对端的隧道何时建立、何时断开、经直连还是中继；不记端口与逐条连接。
// 记录只在本机：不上传网关，不进审计批次。写满时覆盖最旧的记录，不影响业务。
// 时间来自 qiaod 的路径探测，精度是探测周期。

// DefaultLinksMax 是本机连接日志保留的条数上限。
const DefaultLinksMax = 10000

// 一条记录的结束方式。
const (
	LinkOpen    = ""        // 仍连着
	LinkDown    = "down"    // 路径断开
	LinkChange  = "change"  // 路径在直连与中继之间切换（随后有一条新记录）
	LinkUnknown = "unknown" // 本机服务在此期间停止或重启：结束时间未知
)

var migrationLinks = store.Migration{Version: 4, SQL: `
-- M1-E2：本机连接日志。down = 0 表示没有记到结束时间（仍连着，或 ended = 'unknown'）。
CREATE TABLE links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  peer TEXT NOT NULL,
  path TEXT NOT NULL,
  up INTEGER NOT NULL,
  down INTEGER NOT NULL DEFAULT 0,
  ended TEXT NOT NULL DEFAULT ''
);
CREATE INDEX links_peer ON links (peer);
`}

// Link 是一条连接记录。
type Link struct {
	ID    int64  `json:"id"`
	Peer  string `json:"peer"`           // 对端设备编号
	Path  string `json:"path"`           // direct 或 relay
	Up    int64  `json:"up"`             // 本机发现隧道建立的时刻
	Down  int64  `json:"down,omitempty"` // 本机发现隧道断开的时刻；0 = 没有记到
	Ended string `json:"ended"`          // ""、down、change 或 unknown
}

// LinkUp 记下与 peer 的隧道已建立（或路径换了）。该对端此前未结束的记录按“切换”结束。
// max 是保留的条数上限（不大于 0 取默认值）：超出时删除最旧的。
func (b *Book) LinkUp(ctx context.Context, peer, path string, max int) error {
	if max <= 0 {
		max = DefaultLinksMax
	}
	now := b.now().Unix()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE links SET down = ?, ended = ? WHERE peer = ? AND ended = ''`, now, LinkChange, peer); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO links (peer, path, up) VALUES (?,?,?)`, peer, path, now); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM links WHERE id <= (SELECT MAX(id) FROM links) - ?`, max)
		return err
	})
}

// LinkDown 记下与 peer 的隧道已断开。
func (b *Book) LinkDown(ctx context.Context, peer string) error {
	now := b.now().Unix()
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE links SET down = ?, ended = ? WHERE peer = ? AND ended = ''`, now, LinkDown, peer)
		return err
	})
}

// LinksCloseUnknown 在服务启动时调用：上次运行留下的未结束记录，结束时间无从得知，照实标为未知。
func (b *Book) LinksCloseUnknown(ctx context.Context) error {
	return b.db.Update(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE links SET ended = ? WHERE ended = ''`, LinkUnknown)
		return err
	})
}

// Links 列出连接记录，新的在前。peer 为空则全部。
func (b *Book) Links(ctx context.Context, peer string, limit int) (out []Link, err error) {
	if limit <= 0 || limit > DefaultLinksMax {
		limit = DefaultLinksMax
	}
	out = []Link{}
	err = b.db.View(ctx, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, peer, path, up, down, ended FROM links WHERE (? = '' OR peer = ?) ORDER BY id DESC LIMIT ?`, peer, peer, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var l Link
			if err := rows.Scan(&l.ID, &l.Peer, &l.Path, &l.Up, &l.Down, &l.Ended); err != nil {
				return err
			}
			out = append(out, l)
		}
		return rows.Err()
	})
	return
}
