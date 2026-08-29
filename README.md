# Mihomo 累计代理流量监控

这是一个适用于 Windows、Clash Verge Rev 和 Mihomo 的终端监控程序。它定时读取 Mihomo `external-controller` 的 `/connections` API，只累计实际经过代理节点的流量，并按目标域名/IP、进程和代理节点显示排行榜。

程序没有第三方 Python 依赖。历史数据保存在本地 SQLite 数据库，关闭再启动后会继续累计。

## 功能

- 只统计代理流量，排除 `DIRECT`、`REJECT` 和 `REJECT-DROP`
- 按目标域名/IP统计下载、上传、总流量，以及实时下载/上传速度
- 按进程、实际代理节点汇总
- 支持历史累计、今日累计和本次运行三种视图
- SQLite 持久化连接基线和累计结果
- 根据连接计数器差值累计，避免每次轮询重复计算
- 处理连接关闭、连接 ID 复用、计数器归零和 API 短暂不可用
- API 恢复后自动继续，无需重启程序

## 运行要求

- Windows 10 或 Windows 11
- Clash Verge Rev，或可以提供 HTTP External Controller 的 Mihomo
- Python 3.10 或更高版本

## 第一步：开启 Clash Verge Rev External Controller

新版 Clash Verge Rev 默认可能只开放内部 IPC，不一定开放本机 HTTP API。需要在 Clash Verge Rev 中主动开启：

1. 打开“设置”。
2. 进入“Clash 设置”。
3. 找到“外部控制”并进入其设置页面。
4. 开启 External Controller。
5. 记录页面显示的监听地址和 Core Secret。

界面名称可能随版本略有变化。Clash Verge Rev 官方项目当前使用的路径是“设置 > Clash 设置 > 外部控制”。如果页面显示的端口不是 `9090`，必须使用页面实际显示的端口。

推荐监听地址：

```text
127.0.0.1:9090
```

只供本机使用时不要改成 `0.0.0.0`，否则 API 可能暴露给局域网。建议设置一个不为空的 secret。

Mihomo 独立配置文件中的对应配置是：

```yaml
external-controller: 127.0.0.1:9090
secret: "请换成自己的密钥"
```

相关官方说明：

- [Mihomo 全局配置：外部控制和进程匹配](https://wiki.metacubex.one/config/general/)
- [Clash Verge Rev 配置说明](https://github.com/clash-verge-rev/clash-verge-rev.github.io/blob/main/docs/guide/config.md)

## 第二步：填写程序配置

把`config.example.json`重命名为`config.json`，用记事本打开并修改内容：

```json
{
  "controller": "http://127.0.0.1:9090",
  "secret": "",
  "database": "data/traffic.db",
  "sample_interval": 1.0,
  "screen_refresh": 2.0,
  "request_timeout": 3.0,
  "retry_max": 15.0,
  "top": 15,
  "view": "all",
  "missing_grace_samples": 3,
  "disable_quick_edit": true,
  "excluded_outbounds": ["DIRECT", "REJECT", "REJECT-DROP"]
}
```

需要修改的通常只有：

- `controller`：Clash Verge Rev 页面显示的 External Controller 地址
- `secret`：同一页面显示或设置的 Core Secret；没有 secret 才留空
- `view`：`all` 为全部历史，`today` 为今天，`session` 为本次运行，`clear`表示清除历史数据重新运行
- `top`：排行榜显示条数

`sample_interval` 控制 API 采样间隔，默认 1 秒；`screen_refresh` 控制终端重绘间隔，默认 2 秒。因此运行时长默认每 2 秒更新一次，但流量仍然每秒采样。`disable_quick_edit` 默认关闭 Windows 经典控制台的快速编辑模式，防止鼠标选择状态暂停监控程序。

排行中的“下载速度”和“上传速度”按最近两次成功采样之间的流量增量计算，单位为 `/s`；首次采样没有可比较的上一轮数据，速度显示为 `0 B/s`。

`database` 是相对于 `config.json` 的路径。默认数据库会自动创建在 `data\traffic.db`。

## 第三步：测试 API

先保持 Clash Verge Rev 正在运行，然后在程序目录打开 PowerShell。

没有 secret：

```powershell
Invoke-RestMethod http://127.0.0.1:9090/connections
```

配置了 secret：

```powershell
$headers = @{ Authorization = "Bearer 你的密钥" }
Invoke-RestMethod http://127.0.0.1:9090/connections -Headers $headers
```

如果成功，会看到包含 `connections` 的结果。然后让监控程序只采样一次进行检查：

```powershell
python .\mihomo_traffic_monitor.py --once
```

也可以临时通过命令行指定地址和 secret，不修改配置文件：

```powershell
python .\mihomo_traffic_monitor.py --controller 127.0.0.1:9090 --secret "你的密钥" --once
```

注意：命令行中的 secret 可能被终端历史记录保存。长期使用建议填写 `config.json`，并不要把该文件发给别人。

## 第四步：正常运行

在 PowerShell 中运行：

```powershell
python .\mihomo_traffic_monitor.py
```

按 `Ctrl+C` 安全退出。SQLite 每次采样都会提交事务，不需要额外点击保存。

### 常用命令行选项

```powershell
# 今日排行
python .\mihomo_traffic_monitor.py --view today

# 本次终端开启后的运行排行
python .\mihomo_traffic_monitor.py --view session 

# 清空旧流量记录，并从本次运行开始重新累计历史排行（不可恢复）
python .\mihomo_traffic_monitor.py --view clear

# 显示前 25 项
python .\mihomo_traffic_monitor.py --top 25

# 每 2 秒采样，每 5 秒刷新屏幕
python .\mihomo_traffic_monitor.py --interval 2 --refresh 5

# 使用另一份配置
python .\mihomo_traffic_monitor.py --config D:\config\mihomo-monitor.json
```

完整选项：

```powershell
python .\mihomo_traffic_monitor.py --help
```

## 启用进程识别

目标域名/IP和代理节点统计不依赖进程识别。若“进程排行”一直显示“未知进程”，需要让 Mihomo 查找进程。

可以在 Clash Verge Rev 的 Clash 设置中开启进程匹配；如果当前版本没有单独开关，可以在全局扩展配置或当前订阅的扩展配置中加入：

```yaml
config["find-process-mode"] = "always";
```

部分 Clash Verge Rev 配置还会显示：

```yaml
enable-process: true
```

`always` 会强制尝试匹配全部进程；`strict` 是 Mihomo 默认模式，由内核判断何时查询；`off` 会关闭进程匹配。修改后保存并重新加载配置。某些 Windows 系统中，受权限或 TUN 工作方式影响，仍可能有少量连接无法识别进程。

## 程序如何避免重复累计

`/connections` 返回的是每条活动连接从建立以来的累计上传和下载字节数。程序保存每条连接上一次看到的计数，本轮只增加差值：

```text
本轮流量 = 当前连接计数 - 上次连接计数
```

处理规则：

- 第一次看到一条连接：计入该连接当前已经产生的字节数
- 正常再次看到：只计入与上次之间的增量
- 程序重启：从 SQLite 中保存的连接基线继续
- 连接计数器变小：视为计数器归零，从零重新累计
- 同一 ID 的连接特征变化：视为新的连接
- 连接短暂消失后再次出现：默认保留三个成功采样周期的基线，避免重复累计
- API 请求失败：不修改连接基线，恢复后继续计算

判断代理出口时使用 `chains[0]`，它通常是实际代理节点。实际出口为 `DIRECT`、`REJECT`、`REJECT-DROP` 或配置中其他排除项时，不写入排行榜；但仍保存连接基线，以免路由信息短暂变化造成重复。

## 数据和隐私

数据库包含访问过的目标域名/IP、进程名、代理节点名和字节数，只保存在本机：

```text
data\traffic.db
```

备份时，先退出监控程序，再复制整个 `data` 文件夹。要清空全部历史，退出程序后删除 `data\traffic.db`；下次运行会自动创建新数据库。删除数据库不可恢复，请先按需备份。

## 已知限制

- `/connections` 只包含当前仍活动的连接。如果监控程序停止期间，某条连接产生流量并在程序恢复前关闭，这部分流量无法补记，但也不会重复计算。
- 1 秒采样可以把正常常驻运行时的遗漏降到较低水平，但不能替代操作系统级抓包或计费系统。
- 域名字段由 Mihomo 的连接元数据提供。无法取得域名时会退回显示目标 IP。
- “主要节点”是该目标在当前视图中累计流量最多的节点，不表示它只经过这个节点。
- 程序统计 Mihomo 报告的字节数，可能与机场账单的计费口径、协议开销或倍率略有不同。

## 常见问题

### 无法连接 Mihomo API

确认 Clash Verge Rev 正在运行，并且已经主动开启 External Controller。不要只看配置文件里是否存在端口；新版 Clash Verge Rev 在未开启开关时可能只使用内部 IPC，不监听 HTTP 端口。

### HTTP 401

`config.json` 中的 `secret` 与 Clash Verge Rev 的 Core Secret 不一致。复制时注意不要带多余空格。

### 目标有流量，但排行榜为空

当前连接可能全部是 `DIRECT`，或 `chains` 没有提供可确认的实际代理节点。终端顶部会显示代理和排除连接数量。

### 双击 run.bat 后提示找不到 Python

安装 Python 3.10 或更高版本，并在安装界面勾选“Add Python to PATH”。安装后重新打开终端或重启 Windows。

### 终端恢复后画面不再刷新

先按一次 `Esc`。Windows 经典控制台进入文字选择/标记状态后，会暂停正在运行的前台程序；标题栏出现“选择”字样或窗口中有高亮文字时通常就是这个原因。按 `Esc` 退出选择状态后会继续运行。

Conda 启动命令已使用 `--no-capture-output`，让排行榜输出直接传递到终端。如果自行运行，可使用：

```powershell
conda run --no-capture-output -n mihomo-monitor python .\mihomo_traffic_monitor.py
```

## 运行测试

项目自带标准库单元测试：

```powershell
python -m unittest discover -s tests -v
```

测试覆盖首次累计、增量累计、DIRECT 排除、程序重启、连接 ID 复用、计数器归零、短暂漏采样，以及域名/IP、进程和节点汇总。
