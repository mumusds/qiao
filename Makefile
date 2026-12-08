# qiao 开发入口。详见 docs/dev/04-开发环境搭建.md
SHELL := /bin/bash
export GOTOOLCHAIN ?= auto

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
COMMIT  ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
PKG     := github.com/mumusds/qiao/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT)
CMDS    := qiao-gateway qiaod qiaoctl qiao-admin qiao-install

# 本项目自己的包。third_party/ 下是提取的上游代码，单独测试、不重新排版。
OWN      := ./cmd/... ./internal/... ./test/...
UPSTREAM := ./third_party/nebula/...

.PHONY: all build test race lint fmt check-env lab-up lab-down lab-status docs-check clean upstream-check upstream-test

all: lint test build

build: ## 构建全部二进制到 bin/
	@mkdir -p bin
	@for c in $(CMDS); do \
		echo "build $$c"; \
		go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$$c ./cmd/$$c || exit 1; \
	done

test: ## 单元测试（本项目的包）
	go test $(OWN)

upstream-test: ## 提取的上游代码自带的测试，含端到端测试。udp 包有两项测试需要本机支持 IPv6
	go test $(UPSTREAM)
	go test -tags e2e_testing ./third_party/nebula/e2e/...

upstream-check: ## 校验 third_party/nebula 可由上游固定版本机械重建，且协议相关文件未被改动
	scripts/upstream/check.sh

race: ## 带竞争检测的测试（需要 cgo 与 C 编译器）
	CGO_ENABLED=1 go test -race $(OWN)

lint: ## gofmt 与 go vet
	@out=$$(gofmt -l cmd internal test); if [ -n "$$out" ]; then echo "需要 gofmt:"; echo "$$out"; exit 1; fi
	go vet ./...

fmt:
	gofmt -w cmd internal test

check-env: ## 检查本机开发依赖
	@scripts/check-env.sh

lab-up: ## 建立 G/S/A/B/C 五节点 netns 实验网（需 root）
	scripts/lab/up.sh

lab-down:
	scripts/lab/down.sh

lab-status:
	scripts/lab/status.sh

docs-check: ## 校验规格基线摘要与 docs 内相对链接
	@scripts/docs-check.sh

clean: ## 删除已构建的二进制
	@for c in $(CMDS); do unlink bin/$$c 2>/dev/null || true; done
