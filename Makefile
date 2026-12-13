# qiao 开发入口。详见 docs/dev/04-开发环境搭建.md
SHELL := /bin/bash
export GOTOOLCHAIN ?= auto

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
COMMIT  ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
PKG     := github.com/mumusds/qiao/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT)
CMDS    := qiao-gateway qiaod qiaoctl qiao-admin qiao-install

# 本项目自己的包。third_party/ 下是提取的上游代码，单独测试、不重新排版。
OWN      := ./cmd/... ./internal/... ./test/... ./desktop/... ./scripts/...
UPSTREAM := ./third_party/nebula/...

.PHONY: all build test race lint fmt check-env lab-up lab-down lab-status docs-check clean upstream-check upstream-test tray-test tray-gui-test release rebuild-check

all: lint test tray-test build

build: ## 构建全部二进制到 bin/
	@mkdir -p bin
	@for c in $(CMDS); do \
		echo "build $$c"; \
		go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$$c ./cmd/$$c || exit 1; \
	done
	@# 中断注入（-tags qiaofault）只用于实验网，正式构建不得带上
	@if go version -m bin/qiaod | grep -q 'tags=.*qiaofault'; then echo "bin/qiaod 带了故障注入标签 qiaofault"; exit 1; fi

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
	@out=$$(gofmt -l cmd internal test desktop deploy scripts); if [ -n "$$out" ]; then echo "需要 gofmt:"; echo "$$out"; exit 1; fi
	go vet ./...
	go vet -tags qiaofault ./cmd/qiaod

fmt:
	gofmt -w cmd internal test desktop deploy scripts

# 托盘（Python，ADR 0006）。单元测试只用标准库，任何 python3 都行；界面冒烟需要带 GTK 4 绑定的系统解释器（TRAY_PY）、xvfb 与 dbus。
TRAY_PY ?= /usr/bin/python3
# 截图目录不给时每次新建并打印出来：/tmp 下的固定名字可以被本机别的账户抢先建成链接。
TRAY_SHOTS ?=

tray-test: ## 托盘的单元测试（接口客户端与显示逻辑，不需要图形环境）
	cd desktop && python3 -m unittest discover -s qiao_tray/tests -t .

tray-gui-test: ## 在虚拟显示里建出管理窗与卡片并截图（apt-get install -y python3-gi gir1.2-gtk-4.0 xvfb dbus-x11）
	@shots="$(TRAY_SHOTS)"; [ -n "$$shots" ] || shots="$$(mktemp -d -t qiao-tray-shots.XXXXXX)"; echo "截图目录：$$shots"; \
	cd desktop && GSK_RENDERER=cairo GTK_A11Y=none dbus-run-session -- xvfb-run -a -s "-screen 0 1600x1200x24" \
		$(TRAY_PY) -m qiao_tray.tests.gui_smoke "$$shots"

# 发行构建（M3-A；SC-01、SC-02）：静态、去路径、时间取提交时间，产物只由提交决定。工作区须干净。
release: ## 发行构建到 dist/：三个组件包、SBOM、第三方许可证、离线构建材料（RELEASE_VERSION=v1.0.0-rc.1）
	RELEASE_VERSION=$(RELEASE_VERSION) scripts/release/build.sh

rebuild-check: ## 在两份全新克隆里各做一次发行构建并逐个比较 SHA-256（第二次离线、换用户与路径；需 root）
	RELEASE_VERSION=$(RELEASE_VERSION) scripts/release/rebuild.sh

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
