package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// 状态目录的格式标记（ADR 0028“限度”：数据库有模式版本，状态目录里的其他文件没有版本号）。
//
// 数据库之外的状态文件（各种 .cbor、.json）改了格式时，旧程序可能读错而不报错。标记文件 format.json 记两个数：
//   - format：写过这个目录的最新程序的文件格式版本；
//   - min_reader：至少要这个格式版本的程序才能正确读这些文件。只加字段、旧程序照样读得对的改动不抬高它。
// 程序启动时先核对：min_reader 高于自己的格式版本就拒绝启动（ErrNewerFormat）。升级后回退时，
// 上一版程序因此要么能正确使用当前状态，要么明确起不来、由 qiao-install upgrade 换回快照，不会“起来但读错”。
// 没有标记文件的目录是这个机制之前的版本写的，按格式 1 对待。

// FormatFile 是标记文件名。
const FormatFile = "format.json"

// ErrNewerFormat 表示状态目录被更新的版本写过，本程序读不对。
var ErrNewerFormat = errors.New("store: 状态目录的文件格式高于本程序，拒绝启动")

// Format 是标记文件的内容。
type Format struct {
	Format    int `json:"format"`
	MinReader int `json:"min_reader"`
}

// CheckFormat 核对并更新 dir 的格式标记。current 是本程序的文件格式版本，minReader 是本程序写出的文件
// 至少要哪个格式版本才能读（1 ≤ minReader ≤ current）。
//   - 标记的 min_reader 高于 current：返回 ErrNewerFormat，什么都不改；
//   - 没有标记，或标记的 format 低于 current：写成本程序的；
//   - 标记的 format 不低于 current 且读得了：不动（目录里可能有更新的版本加的内容）。
//
// 标记文件读不出、内容不合规时报错，不猜。
func CheckFormat(dir string, current, minReader int) (Format, error) {
	if minReader < 1 || minReader > current {
		return Format{}, fmt.Errorf("store: 格式版本不合规：current=%d min_reader=%d", current, minReader)
	}
	p := filepath.Join(dir, FormatFile)
	have := Format{Format: 1, MinReader: 1}
	data, err := os.ReadFile(p)
	switch {
	case errors.Is(err, os.ErrNotExist):
		have = Format{}
	case err != nil:
		return Format{}, err
	default:
		if err := json.Unmarshal(data, &have); err != nil {
			return Format{}, fmt.Errorf("store: %s 读不出：%w", p, err)
		}
		if have.MinReader < 1 || have.MinReader > have.Format {
			return Format{}, fmt.Errorf("store: %s 内容不合规：format=%d min_reader=%d", p, have.Format, have.MinReader)
		}
		if have.MinReader > current {
			return have, fmt.Errorf("%w：目录为格式 %d（至少要格式 %d 的程序），本程序为格式 %d", ErrNewerFormat, have.Format, have.MinReader, current)
		}
		if have.Format >= current {
			return have, nil
		}
	}
	want := Format{Format: current, MinReader: minReader}
	out, err := json.Marshal(want)
	if err != nil {
		return Format{}, err
	}
	return want, writeFileSync(p, append(out, '\n'))
}

// writeFileSync 原子地写一个 0600 的文件：临时文件落盘后改名，再落盘目录。
func writeFileSync(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".format-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
