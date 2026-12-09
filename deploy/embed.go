// Package deploy 让安装器取用本目录下的部署文件。
package deploy

import _ "embed"

// TrayUnit 是托盘的用户服务单元。
//
//go:embed systemd/user/qiao-tray.service
var TrayUnit []byte
