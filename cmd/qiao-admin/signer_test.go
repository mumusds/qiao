package main

import (
	"testing"
	"time"
)

// TestSignerSchedule：状态一变，下一次查看就签；到了续签间隔也签；一轮没成功之后重试间隔之内不签，
// 到时刻即使状态没变也再签（NFR-03、POL-05）。
func TestSignerSchedule(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	s := signerSchedule{every: 5 * time.Minute, retry: signerRetry}
	if s.waiting(t0) || !s.due(t0, "k1") {
		t.Fatal("启动后第一次查看应当签发")
	}
	s.done(t0, "k1")
	poll := t0.Add(defaultSignerPoll)
	if s.due(poll, "k1") {
		t.Fatal("状态没变、没到续签间隔，不应签发")
	}
	if !s.due(poll, "k2") {
		t.Fatal("状态变了，下一次查看就应签发")
	}
	if !s.due(t0.Add(5*time.Minute), "k1") {
		t.Fatal("到了续签间隔应当签发")
	}

	// 这一轮没成功：重试间隔之内不签，状态又变了也一样；到时刻再签。
	s.failed(poll)
	for _, d := range []time.Duration{0, defaultSignerPoll, signerRetry - time.Millisecond} {
		if !s.waiting(poll.Add(d)) {
			t.Fatalf("失败后 %s 就重试", d)
		}
	}
	at := poll.Add(signerRetry)
	if s.waiting(at) || !s.due(at, "k2") {
		t.Fatal("到了重试时刻应当再签")
	}

	// 续签失败：lastOK 不变，到重试时刻状态没变也再签。
	r := signerSchedule{every: 5 * time.Minute, retry: signerRetry}
	r.done(t0, "k1")
	late := t0.Add(5 * time.Minute)
	r.failed(late)
	if r.waiting(late.Add(signerRetry)) || !r.due(late.Add(signerRetry), "k1") {
		t.Fatal("续签失败之后，到了重试时刻应当再签")
	}
}

// TestSignerPollDefault：默认查看间隔远小于 NFR-03 的 5 秒，重试间隔不随它变短。
func TestSignerPollDefault(t *testing.T) {
	if defaultSignerPoll <= 0 || defaultSignerPoll > time.Second {
		t.Fatalf("默认查看间隔 %s", defaultSignerPoll)
	}
	if signerRetry < time.Second {
		t.Fatalf("重试间隔 %s 太短：每一轮都提交新序号、重写最新提交记录", signerRetry)
	}
}
