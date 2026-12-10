package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/mumusds/qiao/internal/grants"
)

// Client 是本机接口的客户端（qiaoctl、自检）。托盘用同一协议的 Python 实现。
type Client struct {
	Socket string
	hc     *http.Client
}

// NewClient 建立到套接字 path 的客户端。连接在每次调用时建立。
func NewClient(path string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		DisableKeepAlives: true,
	}
	return &Client{Socket: path, hc: &http.Client{Transport: tr}}
}

func (c *Client) call(ctx context.Context, method, path string, in, out any, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://qiaod"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return Errf(CodeUnavailable, "连不上本机服务 qiaod（%s）：服务没有运行时，本机不放行任何访问", c.Socket)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return Errf(CodeUnavailable, "读取本机服务的应答失败")
	}
	if resp.StatusCode != 200 {
		var e Error
		if json.Unmarshal(data, &e) != nil || e.Code == "" {
			return Errf(CodeFailed, "本机服务返回 %d", resp.StatusCode)
		}
		return &e
	}
	return json.Unmarshal(data, out)
}

// Status 读取运行状态与两栏。
func (c *Client) Status(ctx context.Context) (*Status, error) {
	var st Status
	if err := c.call(ctx, "GET", "/v1/status", nil, &st, 5*time.Second); err != nil {
		return nil, err
	}
	return &st, nil
}

// Do 执行一次本机操作。
func (c *Client) Do(ctx context.Context, op Op) (*OpResult, error) {
	var res OpResult
	if err := c.call(ctx, "POST", "/v1/ops", op, &res, 20*time.Second); err != nil {
		return nil, err
	}
	return &res, nil
}

// Links 读本机连接日志，新的在前。
func (c *Client) Links(ctx context.Context, peer string, limit int) ([]Link, error) {
	var res struct {
		Connections []Link `json:"connections"`
	}
	path := fmt.Sprintf("/v1/connections?peer=%s&limit=%d", url.QueryEscape(peer), limit)
	if err := c.call(ctx, "GET", path, nil, &res, 5*time.Second); err != nil {
		return nil, err
	}
	return res.Connections, nil
}

// Events 读取序号大于 after 的事件；没有时最多等 wait。
func (c *Client) Events(ctx context.Context, after int64, wait time.Duration) ([]grants.Event, error) {
	var res struct {
		Events []grants.Event `json:"events"`
	}
	path := fmt.Sprintf("/v1/events?after=%d&wait=%d", after, int(wait/time.Second))
	if err := c.call(ctx, "GET", path, nil, &res, wait+5*time.Second); err != nil {
		return nil, err
	}
	return res.Events, nil
}

// Check 对一条已授权的出口行做连接检查。
func (c *Client) Check(ctx context.Context, id string) (*Service, error) {
	var res Service
	if err := c.call(ctx, "POST", "/v1/check", map[string]string{"id": id}, &res, 10*time.Second); err != nil {
		return nil, err
	}
	return &res, nil
}

// Audit 列出本机授权日志。
func (c *Client) Audit(ctx context.Context, f grants.AuditFilter) (*grants.AuditLog, error) {
	q := url.Values{}
	for k, v := range map[string]int64{"since": f.Since, "until": f.Until, "limit": int64(f.Limit)} {
		if v != 0 {
			q.Set(k, strconv.FormatInt(v, 10))
		}
	}
	if f.Peer != "" {
		q.Set("peer", f.Peer)
	}
	if f.Kind != "" {
		q.Set("kind", f.Kind)
	}
	var res grants.AuditLog
	if err := c.call(ctx, "GET", "/v1/audit?"+q.Encode(), nil, &res, 30*time.Second); err != nil {
		return nil, err
	}
	return &res, nil
}

// MaxAuditExport 是客户端接收导出文件的上限：本机审计队列默认上限的四倍（批次在 JSON 里按 base64 写）。
const MaxAuditExport = 4 * grants.DefaultAuditMaxBytes

// AuditExport 让本机服务封批并导出，把导出文件原样写到 w。
func (c *Client) AuditExport(ctx context.Context, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", "http://qiaod/v1/audit/export", nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return Errf(CodeUnavailable, "连不上本机服务 qiaod（%s）：服务没有运行时，本机不放行任何访问", c.Socket)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var e Error
		if json.Unmarshal(data, &e) != nil || e.Code == "" {
			return Errf(CodeFailed, "本机服务返回 %d", resp.StatusCode)
		}
		return &e
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, MaxAuditExport+1))
	if err != nil {
		return Errf(CodeFailed, "导出中途断开：%v", err)
	}
	if n > MaxAuditExport {
		return Errf(CodeFailed, "导出文件超过 %d 字节，已停止接收", int64(MaxAuditExport))
	}
	return nil
}
