# Vair Collector

[English](README.md) | [Русский](README_RU.md) | [فارسی](README_FA.md) | **中文**

> ⚠️ 本翻译由 AI 生成，可能不够准确，请以[英文版本](README.md)为准。

Vair Collector 从公开来源收集免费的代理配置——**VLESS、VMess、Trojan、Shadowsocks、Hysteria2、Hysteria、TUIC 和 AnyTLS**——测试其可用性与速度，并将最优的配置发布到 GitHub 仓库和/或本地文件。它是为 [**Vair**](https://github.com/lm705/vair) 客户端生成配置列表的配套工具。

它以本地 Web 应用的形式运行在 `http://localhost:8080`，通过 [Xray-core](https://github.com/XTLS/Xray-core)（以及在需要时通过 [sing-box](https://github.com/SagerNet/sing-box) 处理 Hysteria2 / Hysteria / TUIC / AnyTLS）测试配置。

仅支持 **Windows**。

[![Download](https://img.shields.io/github/downloads/lm705/vair-collector/total?label=Download&logo=github)](https://github.com/lm705/vair-collector/releases)

> 💡 如有建议、错误或任何反馈，请在 [**Issues**](https://github.com/lm705/vair-collector/issues) 中提交。

## 工作原理

整个流程按阶段执行，并可自动重复（**Auto Run**）：

1. **Fetch** — 从每个来源（一个 URL 或一个本地文件）下载已启用协议的配置，然后去除重复项（见下文）。
2. **Stage 1 · Ping** — 通过其引擎（Xray-core 或 sing-box）测量每个配置的真实延迟；失效的配置会被剔除。
3. **Stage 2 · Speed** — 对存活的配置重新 ping 并测量真实下载速度。
4. **Publish** — 将最优配置重命名（根据 geo-IP 添加国家旗帜），并按你的需要按协议拆分，写入你的 GitHub 仓库和/或本地文件。

随后 Vair 客户端会加载该已发布的列表。

**去重**基于*身份*而非文本：两个连接到同一服务器、凭据与传输均相同的 URL 会合并为一个——无论查询参数顺序、外观性参数（`encryption=none`、header-type 大小写）或 `#名称` 如何。

## 功能

- **协议** — VLESS、VMess、Trojan、Shadowsocks（xray）以及 Hysteria2、Hysteria（v1）、TUIC、AnyTLS、基于 ShadowTLS 的 Shadowsocks（sing-box）。Auto Run 中的多选控制加载和测试哪些协议。
- **Config Sources** — 直接在界面中添加 / 删除 / 禁用 **URL 和本地文件**来源，并按分组标签整理；每一项在抓取后显示其贡献的配置数量。本地文件在每次运行时从磁盘重新读取。除分享链接列表（明文或 base64）外，来源也可以是 **Clash / mihomo 订阅**（带 `proxies:` 列表的 YAML）：每个代理会被转换为同一连接的分享链接；采集器不测试的类型（wireguard、socks5、http、ssr、snell 等）会被跳过，控制台会显示各跳过多少。
- **引擎（Engines）** — 按 `xray` 和 `sing-box` 二进制文件在你电脑上的位置进行选择（Auto Run → Engines），并在此显示其版本。测试配置针对 **Xray-core 26.12.22** 和 **sing-box 1.14.11** 编写。xray 26 会拒绝一些在公开列表中仍很常见的链接——`allowInsecure`、指向公网地址且无 TLS 的 VLESS / Trojan、HTTP/2 与 QUIC 传输、旧的 Shadowsocks 加密方式——这些链接改由 sing-box 测试；两个引擎都无法运行的链接（例如指向公网地址、无 TLS 的 mKCP 上的 VLESS）会标注原因。支持新的链接参数：`pcs` / `vcn`（证书固定）、`ech`、`pqv`、VLESS `encryption`、xhttp `mode` / `extra`、gRPC `mode` / `authority`、`fm`（finalmask）、mKCP `headerType` / `seed`、Hysteria2 端口跳跃（`mport`、`host:443,5000-6000`）与速率。
- **按协议发布** — 写入你的 GitHub `owner/repo` 和/或本地文件，每个文件可有各自的协议子集（例如 VLESS → `vless_alive.txt`，Trojan + SS → `trojan_ss.txt`），并可有各自的订阅标题。
- **Auto Run** — 定时执行 Fetch → Ping → Speed 循环，支持顺序或并行计时器。
- **运行历史与快照** — 每次运行都会被保存；点击 **View** 可在新的只读标签页中打开其完整结果（Stage 1 / Stage 2 / Rename）。
- **地理重命名** *（可选）* — 使用 GeoLite2 为配置加上国家旗帜（例如 `🇩🇪 Germany`）；在 **Auto Run → Rename configs** 中开启并选择数据库。
- **测试设置**、**导出 / 导入**、**浅色 / 深色主题**切换，以及可流畅处理 10 万+ 配置的虚拟滚动界面。

## 快速开始

1. 从[最新发行版](https://github.com/lm705/vair-collector/releases/latest)下载 `vair-collector_<版本>_windows.zip` 并解压。
2. 获取引擎：在该文件夹中运行 `powershell -ExecutionPolicy Bypass -File download-engines.ps1`——它会下载经过测试的 `xray.exe` 和 `sing-box.exe` 并校验其 SHA-256。也可以自行从 [Xray-core 发行版](https://github.com/XTLS/Xray-core/releases) 和 [sing-box 发行版](https://github.com/SagerNet/sing-box/releases) 下载放入。
3. `sing-box.exe` 是可选的，但没有它就无法测试 Hysteria2 / Hysteria / TUIC / AnyTLS 以及 xray 拒绝的配置。
4. *（可选，用于国家旗帜）* 从 [MaxMind](https://www.maxmind.com/) 获取 `GeoLite2-Country.mmdb` 和 `GeoLite2-ASN.mmdb` — 将它们放在可执行文件旁边，或稍后在 **Auto Run → Rename configs** 中选择。
5. 运行：
   ```
   vair-collector.exe xray.exe sing-box.exe
   ```
   两个二进制文件也会在可执行文件旁自动检测，其位置还可在 **Auto Run → Engines** 中设置，因此参数是可选的。
6. 控制台会询问 Web 界面的端口——按 Enter 保留建议的端口（上次使用的端口，首次为 `8080`）；20 秒内无回答则自动采用。如需跳过询问，可在命令行中指定端口：`vair-collector.exe --port 8090`。
7. 在浏览器中打开 `http://localhost:<端口>`。

**更新：** 用新版本替换 `vair-collector.exe` 和 `download-engines.ps1`，然后重新运行该脚本：它会下载此版本测试时所用的引擎版本。设置会保留。

### 从源码构建

需要 [Go](https://go.dev/) 1.22 及以上版本：

```
go build -o vair-collector.exe .
go test ./...
```

当 `xray.exe` 和 `sing-box.exe` 位于源码旁时，`go test` 还会用真实引擎检查每一类生成的测试配置，并通过本地 xray / sing-box 服务器进行 ping。

## 配置

源代码中**没有预置的来源或凭据**。请在界面中添加：

- **Auto Run → Config Sources** — 来源 URL 和/或本地配置文件（**📄 Add file(s)**）。抓取后每行显示其配置数量；本地文件在 **Apply & Reload** 时从磁盘重新读取。
- **Auto Run → Protocols to load & test** — 选择要收集和测试的协议（多选）。
- **Auto Run → Engines** — `xray.exe` 和 `sing-box.exe` 在你电脑上的位置。
- **Auto Run → GitHub Publish** — 目标 `owner` / `repo`、你的个人访问令牌（PAT），以及一个或多个**各自带有协议子集的文件**（例如 VLESS → `vless_alive.txt`）。文件始终写入 `main` 分支；如果仓库没有该分支，则写入其默认分支。
- **Auto Run → Save configs to a file** — 相同的按协议拆分文件，写入本地。
- **订阅标题** — 每个发布文件的可选字段。填写后文件以 `# profile-title: <标题>` 开头，Vair、Hiddify 等客户端会以此名称显示该订阅。留空则没有这一行。

所有设置都本地保存在：

```
%LOCALAPPDATA%\vair-collector\vair-collector-settings.json
```

Auto Run 标签页中的 **📁 Open folder** 按钮可打开该文件夹。该文件包含你的 GitHub 令牌——它永远不会被提交到 git，也不会显示在页面上。使用 **Export / Import** 在不同机器之间迁移你的配置：导出的文件同样包含令牌，请妥善保管。导入时，引擎路径和端口保持本机的设置不变。

Web 界面只在运行采集器的电脑上响应。要从另一台电脑打开，请使用 SSH 隧道：`ssh -L 8080:localhost:8080 user@server`，然后访问 `http://localhost:8080`。

如果在运行过程中停止 Auto Run，本次运行不会发布或保存任何内容，之前的列表保持不变。

### 配置重命名（GeoIP）

默认情况下，采集器会根据 IP 为每个发布的配置加上其国家旗帜与名称（例如 `🇩🇪 Germany`）。你可以在 **Auto Run → Rename configs** 中控制此功能：

- **关闭** — 配置以其原始名称发布，无需 GeoIP 数据库。
- **开启** — 点击 **Choose file…** 在你的电脑上选择 MaxMind **GeoLite2** 数据库：
  - **GeoLite2-Country.mmdb** — 设置国家旗帜与名称。
  - **GeoLite2-ASN.mmdb** — 增加 Cloudflare / anycast（`☁️ Anycast`）识别。

若不选择，程序会自动在可执行文件旁查找这两个文件。数据库可从 [MaxMind](https://www.maxmind.com/) 免费获取（需注册），格式为 **MMDB**；所选文件会被复制到上述设置文件夹中。

### 重命名的工作原理

开启重命名后，每个发布配置的名称会根据地理数据重新生成——连接本身绝不改动。名称即链接末尾的 `#名称`；VMess 则是链接内部的 `ps` 字段，因为 v2rayN 和 v2rayNG 无法读取后面带 `#名称` 的 VMess 链接。对于每个配置，采集器按优先级组合多个信号：**出口 IP**（Ping 测试中测得的真实出口 IP，最可信），然后是**原始名称**（其中已有的旗帜表情或国家名），再然后是经 DNS 解析为 IP 的 **host**。

步骤：

1. **CIDR 标记** — 若原始名称或来源 URL 含 `CIDR`，或主机 IP 位于 [RU-mobile 白名单](https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/cidrwhitelist.txt) 中，则名称加上 `[CIDR]` 后缀。
2. **Anycast 检测** — 若服务器位于 CDN（见下文），名称变为 `☁️ Anycast`，因为 CDN 的出口 IP 无法归属到某一个国家。
3. **国家** — 否则国家依次取自出口 IP（通过 GeoLite2-Country）、原始名称、主机 IP。对于明确标注俄罗斯的名称则原样信任，因为许多俄罗斯配置使用会被地理定位判错的外国提供商 IP。
4. **组装** — `旗帜 + 国家 [+ CIDR]`，例如 `🇩🇪 Germany` 或 `🇷🇺 Russia [CIDR]`。国家名会规范化为统一的英文拼写（`Türkiye → Turkey`）。
5. **排序** — 按名称，俄罗斯排在最后；同名配置中最快的在前。

Rename 标签页和两种导出都走相同的步骤，因此其中的名称和顺序与发布时一致。IPv6 服务器和出口 IP 也能识别。

**Anycast 检测**在满足以下任一条件时将服务器标记为 `☁️ Anycast`：

- 其 ASN 是已知的 anycast 自治系统（Cloudflare `13335` / `209242`）——需要 **GeoLite2-ASN**；
- （无 ASN 数据库时）其 IP 落在内置的 Cloudflare 地址段内；
- 其 host、Host 头或 SNI 以 `.workers.dev` 或 `.pages.dev` 结尾（REALITY 的 SNI 除外：那是服务器借以伪装的他人网站）。

因此 GeoLite2-**Country** 决定旗帜与名称，GeoLite2-**ASN** 决定 anycast 检测——这也是两个数据库分别选择的原因。

## 免责声明

本软件按"现状"（*as is*）提供，不附带任何明示或暗示的保证。

Vair Collector 是一款用于**收集、测试和发布**网络协议配置的技术工具。**这不是 VPN 服务的广告、推广或提供。** 本程序不是 VPN 服务商，不包含自有服务器，也不提供访问被封锁资源的服务。

由你自行选择从哪些来源收集，以及是否发布、发布什么、发布到何处（你自己的 GitHub 仓库和/或本地文件）。你须自行承担如何使用所收集数据的全部责任，须遵守来源仓库的条款与许可，并须遵守所在司法管辖区的法律法规。

>## 支持
>
>相关"支付"地址信息仅供参考。所列地址均来源于公开渠道，不属于本项目作者所有。
>
>ERC20:
>
>*0x37072eb42019a258a801df002e5c8d5542709165*
>
>TRC20:
>
>*TGz3wkGFL7PNjSoxpDnM5WgXEvod3qfz3k*
>
>SOL:
>
>*F7pVS8N74ARDJYmiTqFeViRVHZhXJ8toJsxyrmWstfmi*
>
>TON:
>
>*UQBxGaG0hBVKarg6TJVaqvCN0hOFAodQjnCZ9rdnUaWxcbDV*

## 仓库统计

![](https://komarev.com/ghpvc/?username=lm705&label=Visitors&color=0e75b6&style=flat)
<a href="https://www.star-history.com/?repos=lm705%2Fvair-collector&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=lm705/vair-collector&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=lm705/vair-collector&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=lm705/vair-collector&type=date&legend=top-left" />
 </picture>
</a>
