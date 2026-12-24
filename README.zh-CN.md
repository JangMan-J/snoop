<div align="center">

<img src="assets/night-shift.png" width="100%" alt="snoop — 大语言模型数据包检查器">

**在 macOS、Windows 和 Linux 上用命令行记录并查看 AI 客户端的流量。**

[English](README.md) · **简体中文**

[主要功能](#主要功能) · [快速上手](#快速上手) · [命令](#命令) · [工作原理](#工作原理) · [从源码构建](#从源码构建)

</div>

`snoop` 记录客户端与模型服务之间的 HTTP 请求、服务器发送事件（SSE）和 WebSocket 消息，也可以启动本地 JSON-RPC 进程（如 MCP 服务器），记录双方收发的消息。记录保存为本地 JSONL 文件，每次交互占一行，原始内容另存为文件并在该行中引用。

默认的 `full` 模式会将未经脱敏的数据写入磁盘，其中可能包括提示词、工具返回结果和凭据。请限制他人访问采集目录，并且只采集你有权查看的流量。被记录的请求仍会发往模型服务。

## 主要功能

- **记录单条命令。** `snoop capture -- <cmd>` 为这条命令启动本地代理，不改动当前 Shell 的环境变量。加上 `--transport stdio` 改为记录子进程的输入输出，`--transport both` 则两者都记录。
- **配对 JSON-RPC 消息。** 标准输入输出采集会将任一方向的请求与响应配对，并记录通知。消息可以按换行符分隔，也可以用 `Content-Length` 指定长度。
- **查看工具使用情况。** `snoop tool-contract` 列出客户端提供了哪些工具、模型调用了哪些，以及返回结果。
- **离线比较记录。** `snoop diff` 输出 JSON 格式的差异报告，不重发任何请求。`--semantic` 会将两份记录中对应的交互配对，汇总结构上的变化。

## 快速上手

从 [GitHub 发行版](https://github.com/JangMan-J/snoop/releases) 下载适合你电脑的压缩包：

| 系统 | 处理器 | 文件名后缀 |
| --- | --- | --- |
| `macOS` | Apple silicon / Intel | `aarch64-apple-darwin.tar.gz` / `x86_64-apple-darwin.tar.gz` |
| `Windows` | x86-64 | `x86_64-pc-windows-msvc.zip` |
| `Linux` (GNU) | ARM64 / x86-64 | `aarch64-unknown-linux-gnu.tar.gz` / `x86_64-unknown-linux-gnu.tar.gz` |

解压后，将 `snoop`（Windows 上为 `snoop.exe`）所在的目录加入 `PATH`。

<details>
<summary>用 Cargo 从 crates.io 安装</summary>

需要较新的 Rust 工具链和 C 编译器。

```sh
cargo install --locked llm-snoop
```

包名是 `llm-snoop`，安装后的命令是 `snoop`。从 `0.11.2` 版开始支持 macOS 和 Windows。
</details>

在任一系统上都可以先试一次本地采集。下面的命令会启动另一个 `snoop` 进程，记录它输出的版本号，无需代理、网络连接或 API 密钥：

```sh
snoop capture --transport stdio -- snoop --version
```

终端会显示已安装的版本号，例如 `snoop 0.11.2`。运行以下命令查看刚才的记录：

```sh
snoop live
```

查看界面顶部是否显示 `Stdio`。按 `Tab` 切换文件，按 `←` 和 `→` 切换交互记录，按 `j` 和 `k` 滚动，按 `q` 退出。要记录客户端的网络流量，改用 `snoop capture -- <cmd>`，把 `<cmd>` 换成客户端命令及其参数。

## 命令

| 命令 | 作用 |
| --- | --- |
| `snoop capture -- <cmd>` | 通过本地代理记录网络流量。在 `--` 前加上 `--transport both` 可同时记录标准输入输出。 |
| `snoop capture --transport stdio -- <cmd>` | 不经代理，记录标准输入、标准输出和标准错误。 |
| `snoop live` | 在终端查看记录下的交互。 |
| `snoop status` | 查看代理状态。在 Linux 上还会显示后台采集和 Envoy 路由的状态。 |
| `snoop help` | 显示采集目录、路由方式和文件布局。 |
| `snoop tool-contract <capture.jsonl>` | 列出路由、工具、调用和响应。 |
| `snoop diff <left.jsonl> <right.jsonl>` | 比较两份记录。 |
| `snoop parity <client.jsonl> <first-party.jsonl>` | 将客户端的请求与官方客户端的记录对照，指出哪些地方数据不足。 |
| `snoop db import <capture.jsonl>` | 将记录导入 SQLite，供 `snoop db query` 查询。原始内容仍在原文件中，请一并保留。 |
| `snoop db export-contract --capture <capture.jsonl> --out <export.ndjson>` | 导出 `snoop.contract.v3` 格式的记录和 `bytes/` 目录。来自本地模拟服务的数据应加上 `--evidence-class mock-serialization`。 |
| `snoop stub --cassette <capture.jsonl>` | 在 `127.0.0.1:18400` 上返回记录过的响应。 |
| `snoop replay wire --capture <capture.jsonl> --target-url <url>` | 重新发送记录过的 HTTP 请求。原操作可能因此再次执行，目标地址请使用自己控制的测试服务。 |
| `snoop watch` | 仅限 Linux。选择要在后台记录的模型服务，默认采集 24 小时。用 `snoop watch off` 停止。 |
| `snoop setup` | 仅限 Linux。交互式配置 Envoy 路由、后台记录和智能体技能（agent skill）。 |

## 工作原理

采集网络流量时，如果还没有代理在运行，`snoop capture` 会在 9999 端口启动一个，再为子进程分配专用端口，设置代理环境变量和证书，逐条写入经过的交互。子进程退出时，它会关闭自己启动的代理。客户端需要读取 `HTTPS_PROXY` 或 `WSS_PROXY`；Node.js 程序也可以通过 `NODE_OPTIONS` 加载的钩子接入。

已有的代理只有在记录模式与本次要求一致时才会复用，否则命令不会启动。如需另开一个代理，将 `SNOOP_PORT` 设为未使用的端口。

### 记录保存在哪里

用 `snoop help` 查看采集根目录，或设置环境变量 `LOG_DIR` 指定其他目录。Linux 默认为 `~/.cache/snoop`，设置了 `XDG_CACHE_HOME` 时为 `$XDG_CACHE_HOME/snoop`。macOS 默认为 `~/Library/Caches/snoop`，Windows 默认为 `%LOCALAPPDATA%\snoop`。在该目录下查找 `capture_*.jsonl`。

| 采集方式 | 记录目录（相对于根目录） | 原始内容 |
| --- | --- | --- |
| `snoop capture`，网络 | `<port>/<run-id>/` | `sidecars/` |
| `snoop capture`，标准输入输出 | `stdio/<channel>/` | `sidecars/` |
| `snoop watch`，代理 | `watch/9990/<channel>/` | `watch/sidecars/` |
| `snoop watch`，Envoy | `watch/443/<channel>/` | `watch/sidecars/` |

按 `request.target_host` 筛选模型服务，按 `channel` 区分客户端。代理先检查请求头 `X-Snoop-Channel`，再查看端口分配记录。在 Linux 上还会查找本机对端进程。都无法确定时，通道名为 `default`。`request.harness` 是客户端自己声明的标识，不能用来确认是哪个进程。

### 保留哪些数据

命令行选项 `--targets` 优先于环境变量 `SNOOP_TARGETS`，两者都未设置时为 `full`。

| 模式 | 保留内容 |
| --- | --- |
| `full` | 请求体、响应体和原始传输数据，不脱敏。 |
| `redacted` | 脱敏后的请求体和响应体，不保存原始日志。 |
| `shape` | 结构摘要、过滤后的 HTTP 头和流式响应统计，不保存正文文件。 |
| `minimal` | 仅传输信息和部分请求参数。 |

分享记录前请先检查内容：无论哪种模式，URL、模型名和工具名都可能是敏感信息。更换模式不会清理旧记录，采集时丢弃的数据也无法在导出时找回。

### Linux 后台采集

`snoop watch` 在一个界面中显示计时器、所选服务、路由方式和记录文件。空格键预览变更，`Enter` 应用，`r` 重置计时器。`--hours 0` 取消时长限制，`--json` 输出只读的状态快照。

出现 `Now listening on …` 说明守护进程已有响应。此后再启动客户端；已经在运行的客户端需要重启。代理在监听并不代表客户端的流量经过了它，请确认确实有新记录。

### Linux 上的 Envoy 路由

`snoop envoy on` 用于不读取代理设置的客户端。它需要管理员权限，会修改整台机器的 DNS 和证书信任配置，把配置中的 API 域名指向本机 `127.0.0.55` 上的 Envoy。路由和记录是两回事：要记录哪些服务，仍需用 `snoop watch` 选择。

**即使没有开启记录，它也可能导致推理请求失败。** 如果出现超时、连接错误或证书错误，运行 `snoop envoy off` 后重试。`snoop watch off` 不会撤销路由。开启路由时做的检查由 Envoy 自己应答，检查通过并不说明 Envoy 能连上模型服务。

`snoop envoy off` 取消 DNS 分流，保留回环地址上的配置。`snoop envoy off --clean` 还会停用 `snoop-dnsmasq` 和 `dnsmasq.service`，删除重定向规则和回环地址，清除 CA 相关的环境变量设置，但不会从证书信任库中移除该 CA。

## 从源码构建

`rust-toolchain.toml` 指定的 Rust 版本为 `1.100.0`。下面两项标准输入输出测试需要 Python 3（Windows 上用 `python`，macOS 和 Linux 上用 `python3`）。在仓库根目录运行：

```sh
cargo build --release --locked --bin snoop
cargo test --release --locked --test stdio_capture_test -- --exact mcp_ndjson_roundtrip_is_byte_transparent_and_pairs_exchanges child_exit_with_open_parent_stdin_does_not_hang_and_unanswered_rpc_is_flagged
```

将 `target/release` 加入 `PATH`，运行 `snoop --version` 检查程序能否启动。在 Linux 上可运行 `./scripts/gate.sh` 检查代码格式、运行 Clippy 和测试，最后编译发布版。测试还会调用 `node` 和 `python3`。

---

<div align="center">

[文档](docs/README.md) · [导出格式](docs/contract-export-v3.md) · [测试指南](tests/README.md) · [MIT 许可证](LICENSE)

</div>
