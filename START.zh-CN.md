[English](START.md) | [Русский](START.ru.md) | **中文**

# WinMaster · 快速开始与智能体操作指南

在您的 AI 助手（Antigravity、Codex、Claude Code、Cursor、Gemini CLI）中打开**此目录**，或运行 **`WinMaster.cmd`**。默认情况下，WinMaster 严格遵循 [`AGENTS.md`](AGENTS.md) / [`GEMINI.md`](GEMINI.md) 以只读优先的 Windows 10/11 系统管理员模式运行——直接用自然语言提问即可，无需输入脚本名。

无 AI 账号独立使用：
- 在新电脑上运行一次 **`Setup-WinMaster.cmd`**，生成本地（已加入 `.gitignore`）硬件画像 `.agents/rules/01_workstation_profile.md` 并从 `templates/baseline.template.json` 初始化 `config/baseline.json`。
- 运行 **`Check-PC.cmd`** 执行全面只读体检（脱敏报告保存在本地 `logs\`，绝不改动系统）。
- 运行 **`Open-Dashboard.cmd`** 在 100% 离线 15 面板双语仪表盘中查看历史快照。

---

## 常用自然语言示例

- **全面体检：** `"Check my PC"`、`"Run diagnostics"`、「全面检查这台电脑」
- **带排除项的体检：** `"Check my PC, but skip telemetry"`、「全面检查电脑，但跳过遥测」
- **轻量快速检查：** `"Quickly check the PC"`、「快速检查电脑状态」
- **定向排查：**
  - 「是什么占用了我的内存？」 / `"What is consuming my RAM?"`
  - 「哪些程序在空闲时浪费 CPU？」
  - 「为什么有这么多 Node.js 进程？」
  - 「开机自启动里哪些可以安全禁用？」
  - 「哪些应用启用了可选遥测？」
  - 「查找多余的安装包与残留文件」
  - 「C 盘还有多少空间，哪些缓存可以安全清理？」
  - 「如何在不降低安全性的前提下优化游戏 / 本地 AI 体验？」
- **纯概念解释（零扫描）：** 「HAGS 是什么？」、「解释一下你是如何检查电脑的」

---

## 自动执行范围与人工审批边界

- **诊断请求即授权：** 标准用户只读检查（`scripts/diagnostics/Invoke-WinMasterRoute.ps1` 的 19 条独立路由与 `Invoke-WinMasterCheckup.ps1`）。全面体检时的安装包扫描仅限于真实（含重定向）下载目录及已知更新器缓存，绝不递归遍历个人「文档」或任意磁盘。
- **必须单独明确确认：** 任何清理、注册表/服务/任务/自启/应用配置修改、结束进程、管理员提权、软件安装、重启或关机操作。完整命令与回滚说明见 [`docs/COMMAND_REFERENCE.md`](docs/COMMAND_REFERENCE.md)。
