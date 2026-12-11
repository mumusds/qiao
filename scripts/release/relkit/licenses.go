package main

// 第三方模块的许可证对照表（SC-02）。发行构建链接到的每个模块都必须在表里；不在表里的拒绝打包（默认拒绝）。
// 标识按模块自带的许可证文件逐个认定。`TestLicenseTable` 核对表与 go.mod 一致；
// 打包时 checkMarkers 再核对每个链接到的模块的许可证原文里有对应标识的特征句。
var moduleLicenses = map[string]string{
	"dario.cat/mergo":                  "BSD-3-Clause",
	"filippo.io/bigmod":                "BSD-3-Clause",
	"github.com/DefinedNet/netlink":    "Apache-2.0",
	"github.com/dustin/go-humanize":    "MIT",
	"github.com/flynn/noise":           "BSD-3-Clause",
	"github.com/fxamacker/cbor/v2":     "MIT",
	"github.com/gaissmai/bart":         "MIT",
	"github.com/gogo/protobuf":         "BSD-3-Clause",
	"github.com/google/gopacket":       "BSD-3-Clause",
	"github.com/google/uuid":           "BSD-3-Clause",
	"github.com/mattn/go-isatty":       "MIT",
	"github.com/ncruces/go-strftime":   "MIT",
	"github.com/remyoudompheng/bigfft": "BSD-3-Clause",
	"github.com/stretchr/testify":      "MIT",
	"github.com/veraison/go-cose":      "MPL-2.0",
	"github.com/vishvananda/netns":     "Apache-2.0",
	"github.com/x448/float16":          "MIT",
	"go.uber.org/goleak":               "MIT",
	"go.yaml.in/yaml/v3":               "MIT AND Apache-2.0",
	"golang.org/x/crypto":              "BSD-3-Clause",
	"golang.org/x/net":                 "BSD-3-Clause",
	"golang.org/x/sys":                 "BSD-3-Clause",
	"golang.org/x/text":                "BSD-3-Clause",
	"google.golang.org/protobuf":       "BSD-3-Clause",
	"gopkg.in/yaml.v3":                 "MIT AND Apache-2.0",
	"gvisor.dev/gvisor":                "Apache-2.0 AND MIT AND BSD-3-Clause",
	"modernc.org/libc":                 "BSD-3-Clause AND MIT",
	"modernc.org/mathutil":             "BSD-3-Clause",
	"modernc.org/memory":               "BSD-3-Clause",
	"modernc.org/sqlite":               "BSD-3-Clause AND LicenseRef-SQLite-public-domain",
	"rsc.io/qr":                        "BSD-3-Clause",
}

// sqliteVersion 是 modernc.org/sqlite 内含的 SQLite 引擎版本。`TestSQLiteVersion` 用本项目的存储层
// 实际执行 `select sqlite_version()` 核对，依赖升级后对不上就失败。
const sqliteVersion = "3.54.1"

// licenseMarkers 是各标识在原文里必须出现的特征句（不分大小写、空白折叠后比较）。
var licenseMarkers = map[string][]string{
	"MIT":                             {"permission is hereby granted, free of charge"},
	"BSD-3-Clause":                    {"redistribution and use in source and binary forms", "neither the name"},
	"Apache-2.0":                      {"apache license", "version 2.0"},
	"MPL-2.0":                         {"mozilla public license", "version 2.0"},
	"LicenseRef-SQLite-public-domain": {"sqlite is public domain"},
}

// licenseFilePrefixes：模块根目录里按这些前缀（不分大小写）取的文件都随包附上全文。
var licenseFilePrefixes = []string{"licen", "copying", "notice", "patents", "unlicense"}
