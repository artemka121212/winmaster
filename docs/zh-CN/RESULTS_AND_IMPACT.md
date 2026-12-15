[English](../RESULTS_AND_IMPACT.md) | [Русский](../ru/RESULTS_AND_IMPACT.md) | **中文**

# WinMaster：实测清理效果与操作影响指南

> 在 Windows 10/11 工作站上使用 WinMaster 执行清理与安全加固后的通用实测效果总结（不包含任何个人设备信息、主机名或私密日志）。

---

## 各项清理与优化操作的实际效果

| 类别 | 执行的操作 | 典型可衡量效果 | 风险 / 权衡 |
|---|---|---|---|
| **显卡与应用安装包残留** | 清理显卡更新器归档安装包（`ota-artifacts`、`Downloader`）及 `%LOCALAPPDATA%` 中遗留的 `*-updater` 暂存目录 | 立即释放系统盘 **5–15+ GB** 空间 | 零数据丢失；驱动和应用正常运行 |
| **浏览器纯缓存清理** | 仅清理 Chromium/Edge 的 `Cache_Data`、`Code Cache` 与 `GPUCache`，完全不碰配置文件、Cookie、密码、书签和扩展 | 释放 **1–4 GB** 空间且不丢失登录状态 | 首次重访大型网站时重新缓存静态资源 |
| **可重建开发包缓存** | 按需清理包管理器缓存（`npm`、`pip`、`uv`、conda/rattler、NuGet、Go 构建缓存等） | 在开发机上可释放 **5–30+ GB** 空间 | 下次全新安装依赖时重新下载 |
| **系统垃圾、DriverStore 与 WinSxS** | 清理 `%TEMP%`、`Windows\Temp`、WER 报告、Windows 更新下载缓存（保留 `wuauserv`）、传递优化缓存、回收站、过时未使用的 OEM 驱动副本（不带 `/force` 的 `pnputil /delete-driver`）以及 `DISM /StartComponentCleanup` | 释放 **2–8 GB** 空间；安全缩减 DriverStore 与 CBS 日志膨胀 | 零破坏性；不默认使用 `/ResetBase`，保留系统更新可卸载性 |
| **SSD / NVMe 定期 TRIM** | 重新启用被禁用的 `\Microsoft\Windows\Defrag\ScheduledDefrag` 任务，并对 SSD/NVMe 执行 `Optimize-Volume -ReTrim` | 恢复定期闪存垃圾回收，维持 NVMe（尤其是无缓存盘）的持续写入速度与低磨损 | Windows 仅对 SSD 执行 TRIM，不会进行磁盘碎片整理 |
| **Win11 预装冗余与搜索 WebView2** | 移除未使用的资讯/小组件/旧版 3D 预装 Appx 应用，禁用搜索网络建议、Edge 启动增强、锁屏/开始菜单广告与非必要反馈任务 | 重启后后台空闲内存减少 **400–600 MB**；消除多个后台 WebView2 与资讯进程；开始菜单与搜索响应更快 | 100% 可通过 `.reg`/XML 备份和微软商店恢复 |
| **启动项、孤立服务与冗余驱动** | 去除重复自启项，清理可执行文件已丢失的孤立服务，将低频厂商服务设为 `Manual`，将闲置第三方/模拟器内核驱动从 `System` 改为 `Demand` | 开机更快、后台唤醒更少、内核攻击面更小 | 相关软件按需打开时仍正常工作 |
| **有线网卡节能微抖动优化** | 通过跨语言安全的注册表键禁用多余的以太网 PHY 节能项（`EEE`、`Green Ethernet`、`PowerSavingMode`、`GigaLite`） | 消除有线网卡/VPN 链路从空闲节能唤醒时的微延迟抖动 | 台式机交流供电功耗差异可忽略 |
| **主动威胁排查与安全核验** | 检查高风险路径未签名进程、GPU 计算进程、Stratum 矿池端口、WMI 永久订阅、IFEO 劫持、`hosts`/代理/强制扩展以及管理员级 Defender 排除项；将可疑文件移入 `backups\` 隔离区 | 确认零隐藏挖矿木马与危险排除项；安全清理未经授权的侧载扩展注册表项 | 隔离区 100% 可逆；始终保持 Defender、防火墙与 HVCI 开启 |

---

## 理性工程评估：真实收益 vs 伪优化神话

### 真正能改善的方面
- **SSD 可用空间与持续写入性能：** 释放 **15–45+ GB** 隐藏缓存与安装包并恢复每周 TRIM，可直接扩大 NVMe 动态 SLC 缓存余量并降低写入放大。
- **开机速度与后台安静度：** 清理后台资讯/小组件/WebView2、重复启动项与闲置启动驱动，可加快登录速度并减少前台使用或游戏时的 1% Low 帧率卡顿。
- **可验证的系统安全性：** 核查 Defender 排除项、侧载扩展及 WMI/计划任务持久化，防止后台静默窃取 CPU/GPU 算力。

### WinMaster 刻意不碰的项目（拒绝伪优化）
- **GPU 着色器缓存（`DXCache` / `GLCache`）：** 默认不自动清理，避免游戏重新编译着色器引起卡顿。
- **系统页面文件（`pagefile.sys`）：** 即使拥有 64 GB 内存也绝不禁用，确保大型任务有足够的提交内存余量。
- **核心安全防护：** 严禁禁用 Windows Defender、Windows 防火墙、核心隔离（VBS/HVCI）、Windows Update（`wuauserv`）、`BITS` 与 `CryptSvc`。
- **不虚标峰值 FPS：** 在散热和驱动正常的现代硬件上，清理垃圾不会凭空拉高峰值帧率，但能带来更快的开机、更稳定的帧时间、更健康的 SSD 和可验证的安全状态。
