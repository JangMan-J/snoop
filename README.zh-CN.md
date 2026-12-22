<div align="center">

<img src=".github/assets/snoop-wire-tap.png" width="85%" alt="snoop — LLM packet inspector">

# snoop

**在命令行中记录并查看 AI 客户端收发的请求与响应。**

[English](README.md) · **简体中文**

[主要功能](#主要功能) · [快速上手](#快速上手) · [命令](#命令) · [工作原理](#工作原理)

</div>

`snoop` 可以采集客户端与模型服务之间的 HTTP 请求、服务器发送事件（SSE）和 WebSocket 消息，也可以启动本地 JSON-RPC 进程（如 MCP 服务器），记录双方收发的消息。每次交互在本地 JSONL 文件中占一行。根据这一行里的文件引用，可以找到对应的原始数据。

默认的 `full` 模式会将未经脱敏的原始数据写入磁盘。请只采集有权查看的流量。采集目录中可能包含提示词、工具返回结果和凭据，请限制他人访问。使用代理时，请求仍会发往模型服务。下面的入门示例可以离线运行。

## 主要功能

- **记录一条命令的通信过程。** `snoop capture -- <cmd>` 记录网络流量。用 `--transport stdio` 只记录子进程的输入输出，或用 `--transport both` 同时记录两者。
- **追踪 JSON-RPC 调用。** 无论哪一方发起请求，标准输入输出采集都会将请求和响应配对，并记录通知。消息可以按换行符分隔，也可以用 `Content-Length` 指定长度。
- **比较两份记录。** `snoop diff` 输出 JSON 格式的差异报告，不会重新发送请求。加上 `--semantic` 可将两次运行中对应的交互配对，汇总结构上的变化。
- **核对工具定义。** 用 `snoop tool-contract` 查看原始 HTTP 或 WebSocket 数据中有哪些工具定义、实际调用了哪些工具，以及各次调用的返回结果。

## 快速上手

在 Linux 上进入仓库根目录，用 Cargo 编译。`rust-toolchain.toml` 指定的 Rust 版本为 `1.100.0`。第二条命令把本地构建目录放在 `PATH` 最前面，让当前终端优先使用刚编译的程序。

```sh
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
```

这个例子需要 `jq`，不需要启动守护进程，也不需要 API 密钥或模型服务账号。第一条 `jq` 命令模拟一个只处理一次请求的服务器：收到 JSON-RPC 的 ping 请求后，返回带有相同 ID 的响应。第二条 `jq` 命令读取采集结果。

```sh
logs=$(mktemp -d)
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"ping"}' |
  snoop capture --transport stdio --targets full --log-dir "$logs" --channel demo -- jq -c '{jsonrpc, id, result: {}}'
jq -c '[.channel, .request.path, .stdio.rpc_id]' "$logs"/stdio/demo/capture_*.jsonl
```

```text
{"jsonrpc":"2.0","id":1,"result":{}}
["demo","/ping",1]
```

第一行是子进程返回的响应。第二行依次是采集记录中的通道名、请求路径和 RPC ID。交互记录和原始数据都保存在 `$logs` 指向的临时目录中。

## 命令

| 命令 | 用途 |
| --- | --- |
| `snoop capture -- <cmd>` | 记录客户端的网络流量。用 `snoop capture -- "$SHELL" -i` 记录子 Shell 的网络流量，退出子 Shell 即停止采集。 |
| `snoop capture --transport stdio -- <cmd>` | 不通过代理，记录子进程的输入输出。用 `--transport both` 同时记录网络流量。 |
| `snoop live` | 在终端查看采集到的交互。 |
| `snoop diff <left.jsonl> <right.jsonl>` | 对比两份采集记录，不重发请求。 |
| `snoop watch` | 选择要在后台记录的模型服务。用 `snoop watch off` 停止后台采集。 |
| `snoop status` | 采集前查看代理、后台采集和 Envoy 的运行状态。 |
| `snoop help` | 查看实际使用的采集目录、路由方式和文件布局。 |
| `snoop parity <client.jsonl> <first-party.jsonl>` | 对比当前客户端与服务商官方客户端的请求，查看哪些项目因数据不足而无法判断。 |
| `snoop db import <capture.jsonl>` | 将采集记录导入 SQLite，供 `snoop db query` 查询。请保留原文件，以便查阅原始数据。 |
| `snoop db export-contract --capture <capture.jsonl> --out <export.ndjson>` | 将网络或标准输入输出的交互记录导出为 `snoop.contract.v3` 格式，关联文件另存到 `bytes/` 目录。导出本地模拟数据时加上 `--evidence-class mock-serialization`，以免按默认值 `live-observation` 标为真实观测数据。 |
| `snoop stub --cassette <capture.jsonl>` | 启动本地模拟服务，返回已记录的响应。默认监听 `127.0.0.1:18400`。采集文件和关联文件需一并保留。 |
| `snoop replay wire --capture <capture.jsonl> --target-url <url>` | 重新发送已记录的 HTTP 请求，可能导致同一操作再次执行。请将目标地址设为自己控制的本地测试服务。 |

要查看刚才的 ping 请求和响应各占多少字节，不必重发请求。在同一个终端里读取原始日志即可：

```sh
jq -c 'select(.stream) | [.sequence, .stream, .wire.digest.len]' \
  "$logs"/sidecars/*.stdio.jsonl
```

每行依次列出序号、数据流名称和字节数。算上换行符，示例中 `stdin` 共 41 字节，`stdout` 共 37 字节。一条消息可能分多次读入。

## 工作原理

### 到哪里找采集文件

用 `snoop help` 查看采集根目录。在 Linux 上，`snoop` 优先使用 `$LOG_DIR`，未设置时使用 `$XDG_CACHE_HOME/snoop`（通常为 `~/.cache/snoop`）。入门示例用 `--log-dir` 单独指定了目录。在下表对应的通道目录中查找 `capture_*.jsonl`：

| 采集方式 | 通道目录（相对于采集根目录） | 关联文件目录 |
| --- | --- | --- |
| `snoop capture` 的网络采集 | `<allocated-port>/<run-id>/`；只采集网络时命令会打印此目录 | `sidecars/` |
| `snoop capture` 的标准输入输出采集 | `stdio/<channel>/`；`both` 模式使用网络采集的运行 ID 作为通道名 | `sidecars/` |
| 通过代理运行 `snoop watch` | 默认为 `watch/9990/<channel>/` | `watch/sidecars/` |
| 通过 Envoy 运行 `snoop watch` | `watch/443/<channel>/` | `watch/sidecars/` |

按 `request.target_host` 筛选模型服务，按 `channel` 区分客户端。代理先检查请求头 `X-Snoop-Channel`，再查看端口分配记录。在 Linux 上，还可以根据本地连接查找对端进程。都无法确定时，通道名为 `default`。`request.harness` 来自客户端发出的数据，客户端可以自行设置这个标识，不能单凭它识别进程。

`src/stdio.rs` 负责转发子进程的标准输入、标准输出和标准错误流。在 `full` 模式下，原始数据按块记录，与解析出的消息分开保存。ping 记录中的 `stdio.request_sequence` 和 `stdio.response_sequences` 是日志文件 `<session_id>.stdio.jsonl` 中的序号。根据对应的日志条目，可以找到保存原始字节的 `.stdio-payload` 文件。

### 选择要保留的数据

新建采集任务时，命令行选项 `--targets` 优先于环境变量 `SNOOP_TARGETS`。两者都未设置时，默认使用 `full`，保留请求体、响应预览和原始传输数据。`redacted` 保留脱敏后的请求体和响应预览，不保存原始日志。

`shape` 保留请求体的结构摘要、过滤后的 HTTP 头和流式响应统计信息。`minimal` 不保留这些信息，但会记录传输信息和部分请求参数。两种预设都不保存请求体或响应预览的文件及解析副本。对于思考类配置，两者都保留数值形式的思考长度上限，其他设置只保留摘要。对于未识别的参数，`shape` 保留顶层参数名和各参数值的摘要。

分享采集记录前，请先检查内容。URL、模型名、工具名等元数据仍可能包含敏感信息。切换预设不会清理已有记录，采集时舍弃的数据也无法在导出时恢复。

网络采集会附加运行清单，记录可执行文件、参数、工作目录和部分环境变量。只采集标准输入输出时，需加上 `--provenance` 才会附加清单。

子进程退出时，采集命令会关闭自己启动的代理。如果已有代理在运行，只有其采集配置与请求一致时才会复用；不一致则不会启动子进程。可将 `SNOOP_PORT` 设为未使用的端口来启动独立代理。这不会停止后台采集，也不会更改 Envoy 路由。

### 确认后台采集是否生效

`snoop watch` 在同一界面实时显示计时器、所选服务、采集路由和文件位置。按空格预览变更；按 `Enter` 应用选择并返回命令行；按 `r` 还会重置计时器。脚本可用 `snoop watch --json` 获取只读状态。默认时长为 24 小时；使用 `snoop watch --hours 0` 可让新的采集窗口不受时长限制。

在代理模式下，`Now listening on …` 表示 Watch 守护进程已在该地址响应。看到提示后再启动客户端；若客户端已经运行，请重新打开。应用选择时也会检查新的 Fish 进程是否导出了采集设置。之后可重新打开 `snoop watch` 查看已保存的记录时间；代理在监听并不代表客户端流量已经经过它。Snoop 只检查当前窗口内已保存的目标主机请求，不会发送探测请求。即使上游返回错误，记录仍能证明采集生效，但不能证明推理成功。

### 找不到网络请求时

通过代理采集时，先确认客户端会读取 `HTTPS_PROXY` 或 `WSS_PROXY`，或者已通过 `NODE_OPTIONS` 加载 Node.js 钩子。重试前用 `snoop status` 查看路由。如果已启用 Envoy，记录可能在 `watch/443/` 下。流量经过 Envoy 并不代表已经开始记录，还需用 `snoop watch` 选择要采集的模型服务。

**即使没有开启采集，DNS 分流也可能导致推理请求失败。** 配置中的 API 域名在整台机器上都会经过本地 Envoy。如果启用后出现超时、连接错误或证书错误，先运行 `snoop envoy off` 取消 DNS 分流，再重试同一个请求。`snoop watch off` 只停止采集，不会还原 DNS 路由。

Snoop 会在切换前探测本地 DNS 服务，切换后检查系统解析器。HTTPS 探测请求由 Envoy 直接响应。探测通过并不能证明 Envoy 能连接模型提供商，也不能证明客户端能完成推理。

`snoop envoy on` 需要管理员权限，会修改主机的 DNS 路由和证书信任配置。默认情况下，指定的 API 域名会解析到 `127.0.0.55`，不使用代理设置的进程也会受影响。正在运行的后台采集任务会自动改用新路由。

要切回代理模式，用 `snoop envoy off` 取消这些域名的 DNS 分流，保留回环接口上的配置。慎用 `snoop envoy off --clean`：它还会停用 `snoop-dnsmasq` 和 `dnsmasq.service`，移除重定向规则和回环地址，并清除 CA 相关的环境变量设置。它不会从证书信任库中移除该 CA。

<details>
<summary>采集方式和文件格式：<code>snoop help</code> 英文原文</summary>

```text
MODES
  Capture a command:
    snoop capture -- <cmd>              Record network traffic through a local proxy.
    snoop capture --transport stdio -- <cmd>
                                        Record child stdin, stdout, and stderr;
                                        no proxy.
    snoop capture --transport both -- <cmd>
                                        Record both under one run ID.
    snoop capture -- "$SHELL" -i        Record network traffic until the shell exits.

  Network capture starts a proxy on :9999 if needed and stops only the proxy
  it started. It works with clients that honor HTTPS_PROXY, WSS_PROXY, or
  NODE_OPTIONS. Stdio capture preserves child output and parses JSON-RPC with
  newline or Content-Length framing.

  Record in the background:
    snoop watch                         Select providers and monitor recordings live.
    snoop watch off                     Stop background recording.
    snoop watch --json                  Print a read-only status snapshot.
  Watch uses the :9990 local proxy when Envoy is off.

  Optional machine-wide routing:
    snoop envoy on|off|status
  Split DNS routes configured API domains to local Envoy :443, even when
  recording is off. It can interrupt inference. If requests fail, run `snoop
  envoy off` to detach split DNS and retry.

FILES
  Log root is $LOG_DIR if set, otherwise ~/.cache/snoop
  ($XDG_CACHE_HOME/snoop). Network capture uses an allocated port and run ID
  under the log root. Network-only capture prints the directory. For
  stdio-only capture, use --log-dir to override the root. Files are named
  capture_<YYYYmmdd_HHMMSS>.jsonl.

  capture (network): <root>/<allocated-port>/<run-id>/capture_*.jsonl
  capture (stdio):   <root>/stdio/<channel>/capture_*.jsonl
  watch (envoy):     <root>/watch/443/<channel>/capture_*.jsonl
  watch (proxy):     <root>/watch/9990/<channel>/capture_*.jsonl

  Each JSONL line is one exchange: timestamp, channel, request.harness,
  request.target_host, request.path, request.model, request.headers,
  request.known_params, request.body_ref, response.status,
  response.body_preview, response.body_ref.

  Sidecars live in <root>/sidecars (or <root>/watch/sidecars for watch):
    body      <sha256>.json (request.body_ref),
              <sha256>.body (response.body_ref)
    http-raw  <sha256>.http.body
    ws-raw    <exchange_id>.ws.jsonl, <sha256>.ws-payload,
              <sha256>.ws-frame-tail
    stdio-raw <session_id>.stdio.jsonl, <sha256>.stdio-payload
  --targets full (default) writes all four; redacted keeps body only; shape
  and minimal write none. (/tmp/snoop-bodies is legacy lookup only.)

  Open recordings with `snoop live`. Read or compare saved captures with:
    snoop tool-contract <capture.jsonl>
    snoop diff <left.jsonl> <right.jsonl>
    snoop db import <capture.jsonl>...
    snoop stub --cassette <capture.jsonl>
```

</details>

---

<div align="center">

[文档](docs/README.md) · [导出格式](docs/contract-export-v3.md) · [测试指南](tests/README.md)

</div>
