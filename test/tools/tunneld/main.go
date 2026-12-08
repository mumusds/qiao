// tunneld 用裁剪后的隧道代码（third_party/nebula）按配置文件直接起一个节点。
// 仅供实验与对照测量使用：它不带 qiao 的任何策略层，不进发行包。
package main

import (
	"flag"
	"fmt"
	"os"

	nebula "github.com/mumusds/qiao/third_party/nebula"
	"github.com/mumusds/qiao/third_party/nebula/config"
	"github.com/mumusds/qiao/third_party/nebula/logging"
	"github.com/mumusds/qiao/third_party/nebula/util"
)

func main() {
	configPath := flag.String("config", "", "配置文件或目录")
	configTest := flag.Bool("test", false, "只检查配置")
	flag.Parse()
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "用法: tunneld -config <路径>")
		os.Exit(2)
	}
	l := logging.NewLogger(os.Stdout)
	c := config.NewC(l)
	if err := c.Load(*configPath); err != nil {
		fmt.Fprintf(os.Stderr, "读取配置失败: %s\n", err)
		os.Exit(1)
	}
	if err := logging.ApplyConfig(l, c); err != nil {
		fmt.Fprintf(os.Stderr, "日志配置失败: %s\n", err)
		os.Exit(1)
	}
	ctrl, err := nebula.Main(c, *configTest, "qiao-trimmed", l, nil)
	if err != nil {
		util.LogWithContextIfNeeded("启动失败", err, l)
		os.Exit(1)
	}
	if *configTest {
		return
	}
	if err := ctrl.Start(); err != nil {
		util.LogWithContextIfNeeded("运行失败", err, l)
		os.Exit(1)
	}
	go ctrl.ShutdownBlock()
	if err := ctrl.Wait(); err != nil {
		l.Error("因致命错误停止", "error", err)
		os.Exit(2)
	}
}
