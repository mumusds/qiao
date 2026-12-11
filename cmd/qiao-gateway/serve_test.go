package main

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// 关停时还在答的请求要先答完，serveUntil 才返回：否则网关随即关库，在途请求读到已关闭的库（GW-03 状态提示）。
func TestServeUntilWaitsForInFlight(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var finished atomic.Bool
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		finished.Store(true)
		w.WriteHeader(http.StatusNoContent)
	})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ret := make(chan error, 1)
	go func() {
		ret <- serveUntil(ctx, func() error { return srv.Serve(ln) }, func(c context.Context) { _ = srv.Shutdown(c) })
	}()
	got := make(chan int, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			got <- -1
			return
		}
		resp.Body.Close()
		got <- resp.StatusCode
	}()
	<-entered
	cancel()
	select {
	case err := <-ret:
		t.Fatalf("在途请求还没答完 serveUntil 就返回了：%v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-ret; err != nil {
		t.Fatal(err)
	}
	if !finished.Load() {
		t.Fatal("serveUntil 返回时在途请求还没做完")
	}
	if code := <-got; code != http.StatusNoContent {
		t.Fatalf("在途请求的应答：%d", code)
	}
}
