// qiao-gateway：网关服务。本里程碑提供入网接口与邀请码管理（GW-01）。
//
// 网关不持有任何签名私钥，也不持有端点私钥；它只保存并转交经信任根验证过的对象。
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mumusds/qiao/internal/cli"
	"github.com/mumusds/qiao/internal/core"
	"github.com/mumusds/qiao/internal/gateway/enroll"
	"github.com/mumusds/qiao/internal/keystore"
	"github.com/mumusds/qiao/internal/store"
	"github.com/mumusds/qiao/internal/version"
)

const program = "qiao-gateway"

const usage = `用法：qiao-gateway <命令> [选项]

  serve    运行网关控制服务
  invite   生成一次性邀请码，写入 --out 指定的新文件（仅属主可读）
`

// Config 是 qiao-install gateway 写下的 gateway.json。不含秘密。
type Config struct {
	Listen    string `json:"listen"`
	PublicURL string `json:"public_url"`
}

func open(ctx context.Context, dir string) (*Config, *core.TrustBundle, *store.DB, error) {
	data, err := os.ReadFile(filepath.Join(dir, "gateway.json"))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("网关尚未安装（先运行 qiao-install gateway）：%w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, nil, nil, err
	}
	data, err = os.ReadFile(filepath.Join(dir, "trust.json"))
	if err != nil {
		return nil, nil, nil, err
	}
	trust, err := core.ParseTrustBundle(data)
	if err != nil {
		return nil, nil, nil, err
	}
	db, err := store.Open(ctx, filepath.Join(dir, "gateway.db"), enroll.Migrations)
	return &cfg, trust, db, err
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(program+" "+cmd, flag.ExitOnError)
	dir := fs.String("dir", cli.DefaultGatewayDir, "网关状态目录")
	var err error
	switch cmd {
	case "--version", "version":
		fmt.Println(version.String(program))
	case "serve":
		fs.Parse(os.Args[2:])
		err = serve(*dir)
	case "invite":
		ttl := fs.Duration("ttl", enroll.DefaultInviteTTL, "有效期，最长 7 天")
		out := fs.String("out", "", "写入邀请码的新文件")
		fs.Parse(os.Args[2:])
		err = invite(*dir, *ttl, *out)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitUsage)
	}
	if err != nil {
		cli.Die(program, cli.ExitFailed, err)
	}
}

func invite(dir string, ttl time.Duration, out string) error {
	if out == "" {
		return errors.New("需要 --out：邀请码只写进文件，不打印到终端或日志")
	}
	ctx := context.Background()
	_, trust, db, err := open(ctx, dir)
	if err != nil {
		return err
	}
	defer db.Close()
	svc, err := enroll.NewService(db, trust, time.Now)
	if err != nil {
		return err
	}
	tok, exp, err := svc.CreateInvite(ctx, ttl)
	if err != nil {
		return err
	}
	if err := cli.WriteSecretFile(out, []byte(tok+"\n")); err != nil {
		return err
	}
	fmt.Printf("邀请码已写入 %s，%s 前有效，只能用一次。请经安全途径交给安装设备的人。\n", out, exp.Format(time.RFC3339))
	return nil
}

func serve(dir string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cfg, trust, db, err := open(ctx, dir)
	if err != nil {
		return err
	}
	defer db.Close()
	svc, err := enroll.NewService(db, trust, time.Now)
	if err != nil {
		return err
	}
	cert, pin, err := keystore.EnsureServerTLS(dir, nil)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	srv := &http.Server{
		Handler:           svc.Handler(log),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	log.Info("网关控制服务已启动", "listen", cfg.Listen, "network", trust.NetworkID, "tls_pin", pin)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
