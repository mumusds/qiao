// guardctl 在实验中调用 internal/hostnet 装入、核验或移除出站保护。
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"

	"github.com/mumusds/qiao/internal/hostnet"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "用法: guardctl apply|verify <接口名> <网段> | guardctl remove")
		os.Exit(2)
	}
	ctx := context.Background()
	var err error
	switch os.Args[1] {
	case "remove":
		err = hostnet.RemoveGuard(ctx, hostnet.ExecNft)
	case "apply", "verify":
		if len(os.Args) != 4 {
			os.Exit(2)
		}
		c := hostnet.GuardConfig{TunName: os.Args[2], Overlay: netip.MustParsePrefix(os.Args[3])}
		if os.Args[1] == "apply" {
			err = hostnet.ApplyGuard(ctx, hostnet.ExecNft, c)
		} else {
			err = hostnet.VerifyGuard(ctx, hostnet.ExecNft, c)
		}
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
