# claude-waf-blocklist

自动收集 **Claude / Anthropic 爬虫与自动化程序**的 IP 段和 User-Agent 列表，定时刷新，可直接填进 **1Panel WAF** 屏蔽。

数据全部来自 Anthropic 官方或 RIR 公开数据，由 GitHub Actions 每 6 小时自动抓取、去重、聚合后提交。

## 远程订阅地址（1Panel WAF 直接填）

| 用途 | URL |
| --- | --- |
| IP 黑名单 / IP 组（IPv4 + IPv6） | `https://raw.githubusercontent.com/Seameee/claude-waf-blocklist/main/dist/claude-ip.txt` |
| IP 黑名单（仅 IPv4） | `https://raw.githubusercontent.com/Seameee/claude-waf-blocklist/main/dist/claude-ipv4.txt` |
| IP 黑名单（仅 IPv6） | `https://raw.githubusercontent.com/Seameee/claude-waf-blocklist/main/dist/claude-ipv6.txt` |
| User-Agent 黑名单（一行一个关键字） | `https://raw.githubusercontent.com/Seameee/claude-waf-blocklist/main/dist/claude-ua.txt` |
| User-Agent 黑名单（单行正则） | `https://raw.githubusercontent.com/Seameee/claude-waf-blocklist/main/dist/claude-ua-regex.txt` |
| 完整数据 + 元数据（JSON） | `https://raw.githubusercontent.com/Seameee/claude-waf-blocklist/main/dist/claude-block.json` |

`raw.githubusercontent.com` 访问不畅时可换 jsDelivr 镜像：

```
https://cdn.jsdelivr.net/gh/Seameee/claude-waf-blocklist@main/dist/claude-ip.txt
https://cdn.jsdelivr.net/gh/Seameee/claude-waf-blocklist@main/dist/claude-ua.txt
https://cdn.jsdelivr.net/gh/Seameee/claude-waf-blocklist@main/dist/claude-ua-regex.txt
```

## 在 1Panel WAF 里使用

1. 进入 **WAF → 全局设置**，确认 WAF 总开关、`ipBlack`（IP 黑名单）和 `uaBlack`（User-Agent 黑名单）模块均为启用。
2. **WAF → 黑白名单 → IP**：新建 / 编辑 IP 黑名单（或先建 IP 组再引用），把上面的 `claude-ip.txt` 链接作为远程列表下载，或直接粘贴文件内容（一行一个 IP / CIDR）。
3. **WAF → 黑白名单 → User-Agent**：把 `claude-ua.txt` 链接填入远程下载，或粘贴内容（一行一个关键字）；如果该处只支持填一条正则，用 `claude-ua-regex.txt` 的单行内容。
4. 若规则只对单个网站生效，按需在 **WAF → 网站设置** 里确认目标网站已启用 WAF。

> 1Panel 各版本界面略有差异：有的版本把远程列表放在「导入 / 远程下载 / 订阅」入口，有的在新增规则时可选 URL。总之目标是「给一个远程链接自动下载列表」，本仓库提供的文件就是纯文本、一行一条，没有注释和空行，方便任何导入方式解析。

## 列表内容

### IP 段

合并三个来源后按地址族聚合去重：

- **Anthropic ASN 公告前缀**（RIPE stat）：
  - `AS399358`（ANTHROPIC）
  - `AS400243`（ANTHROPIC-2，暂无公告前缀时为空，出现后自动收录）
  - `AS401551`（ANTHROPIC-3，同上）
- **官方爬虫出口**：<https://claude.com/crawling/bots.json>
- **官方机器人服务出口**：<https://claude.com/.well-known/sail>
  - `ClaudeBot`、`Claude-User`、`Claude-SearchBot`、`Claude-Agent`（Agentic 浏览器）

### User-Agent

`sail` 里的服务名（ClaudeBot / Claude-User / Claude-SearchBot / Claude-Agent）加上 `sources/ua-extra.txt` 里人工维护的补充关键字（Claude-Web、anthropic-ai、Claude-Code、claude-cli），一行一个，既是关键字也是合法正则。

### User-Agent 正则（单行）

某些 WAF 的 UA 规则一次只接受一条正则，这时用 `dist/claude-ua-regex.txt`，内容（随列表自动更新）：

```
ClaudeBot|Claude-User|Claude-SearchBot|Claude-Agent|Claude-Web|anthropic-ai|Claude-Code|claude-cli
```

远程链接：`https://raw.githubusercontent.com/Seameee/claude-waf-blocklist/main/dist/claude-ua-regex.txt`，也可以整行复制粘贴到 UA 黑名单规则里（不区分大小写的匹配模式更稳妥）。

## 自动更新

- 工作流：`.github/workflows/update.yml`
- 触发：每 6 小时（cron `23 */6 * * *`）、手动 `workflow_dispatch`、修改脚本或数据源后的 push
- 有新内容才提交；40 天无变化时写 `.github/last-checked` 保持公开仓库定时任务不被禁用
- 任一数据源失败会保留其他来源的结果；全部失败或数量异常（IPv4 < 5 / UA < 4）则退出失败，不覆盖已有列表

### 本地运行

```bash
python3 scripts/build.py
# 生成 dist/ 下所有文件
```

## 说明与局限

- User-Agent 可以被任意客户端伪造，UA 黑名单只能挡掉老实自报身份的程序；IP 段才是硬拦截。
- Anthropic 官方文档说明这些 IP 会变，所以用 Actions 自动更新，不要只手抄一次。
- 只拦截「自动化程序」和 Anthropic 自家网段，不影响普通浏览器访客；`160.79.104.0/23` 等是 Anthropic 正常业务段，如你有访问 api.anthropic.com 的出站需求不受影响（这里是入站屏蔽）。
- 白名单命中优先于黑名单：若 1Panel WAF 里配置了 IP 白名单，注意别把要拦的段放进去。

## 数据源

- <https://claude.com/crawling/bots.json>
- <https://claude.com/.well-known/sail>
- <https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS399358>（及 AS400243、AS401551）
- 官方说明：<https://support.claude.com/en/articles/8896518>、<https://support.claude.com/en/articles/18234133>

## License

[MIT + No Capture License (MITNC-1.1)](LICENSE) — 基于 MIT，但对「在公开数据上训练模型、却对公众限制科研/软件用途，或把前沿模型只提供给 VIP 小圈子」的 AI 实验室（含 Anthropic/Claude）及其关联方、爬虫和模型不予授权；非排除方的商用、fork、转售完全自由，停止相关行为满 30 天授权恢复。
