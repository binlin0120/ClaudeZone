# Claude Zone · 在同一台 Windows 电脑上，把日常和 Claude 工作分开

> **Claude + Zone，给 Claude 一个专用的 Windows 账户。**
>
> 在主账户里照常办公、聊天、浏览网页。需要用 Claude 时，切换到专用账户，打开自己的浏览器、Claude 桌面端或 Claude Code。两个账户通过共享文件夹交接项目，无需启动虚拟机，也不用每次切换都重启电脑。

**Windows x64 · [下载 v0.1.2 安装器](https://github.com/binlin0120/ClaudeZone/releases/download/v0.1.2/ClaudeZone-Setup-0.1.2-win-x64.exe)**　|　[发布说明](https://github.com/binlin0120/ClaudeZone/releases/tag/v0.1.2)　|　[SHA-256](https://github.com/binlin0120/ClaudeZone/releases/download/v0.1.2/ClaudeZone-Setup-0.1.2-win-x64.exe.sha256)　|　[完整使用说明](docs/ClaudeZone-使用说明.md)　|　[反馈问题](https://github.com/binlin0120/ClaudeZone/issues/new)

**开始前**：准备一个有管理员权限的 Windows 主账户和自己的网络线路。安装器自带运行环境，会创建桌面与开始菜单快捷方式。Claude 应用、账号、订阅和网络服务需要自行准备。

**系统支持**：主要实测环境为 Windows 11 专业版 x64。家庭中文版、家庭单语言版暂不支持部署双账户。普通多语言家庭版、教育版、企业版和 Windows 10 尚未完成逐版实机验证。

## 第一次使用

1. **在主账户安装一次。** 双击安装器，确认 Windows 授权，从桌面打开 Claude Zone。
2. **创建专用账户。** 进入「账户与共享」，点击「开始部署」。`WindowsUser` 是工作区名称，`ClaudeUser` 是新账户名。自己设定登录密码，选择空文件夹作为共享目录。
3. **连接并验证线路。** 在「网络与验证」导入订阅、节点配置或手动填写代理。连接成功后，核对当前出口和网络放行状态。
4. **按需调整环境。** 想保留中文，就不要勾选显示语言。系统时区由整台电脑共用。若 Windows 提示重新登录，请先保存文件，再注销并登录需要更改语言的账户。
5. **切换到专用账户。** 保持主账户登录，点左下角切换账户，或按 `Win + L` 选择 `ClaudeUser`。首次登录用刚设置的密码。打开 Zone，等待检查通过，再按需安装和使用 Claude。

## 日常能做什么

| 场景 | 在 Zone 里怎么做 |
| --- | --- |
| 把工作和日常浏览分开 | 在专用账户使用独立的浏览器配置、登录状态和区域设置。 |
| 确认当前线路 | 查看连通性、延迟、出口和放行状态。支持订阅、手动代理以及可选的前置代理。 |
| 让其他应用联网 | 在主账户为已确认的程序设置跟随 Zone、允许直连或禁止联网。程序身份改变后需要重新确认。 |
| 交接项目 | 把准备交给 Claude 的文件放进共享文件夹，结果也可从主账户取回。 |
| 提交图片或视频 | 先用「隐私清理」检查文件附带的信息。画面、声音和字幕里的内容仍需自行检查。 |

## Zone 和 Claudome 怎么选

| | Claude Zone | [Claudome](https://github.com/binlin0120/Claude-Claudome) |
| --- | --- | --- |
| 工作位置 | 当前 Windows 的专用标准账户 | Hyper-V 虚拟机里的独立 Windows |
| 切换方式 | Windows 切换用户 | 打开内嵌来宾桌面 |
| 文件交接 | 本机共享文件夹 | 来宾共享盘 |
| 适合谁 | 想沿用现有系统、减少额外资源占用 | 需要独立操作系统和虚拟机边界 |

**隔离范围**：Zone 的两个账户共用操作系统。专用账户仍能读取 Windows 权限允许访问的公共文件和部分程序目录。共享文件夹方便交接，不代表它是唯一可访问的目录。以系统身份运行的服务（例如 Cowork 的部分组件）也不能仅凭账户放行状态判断联网范围。

## 更新与常见问题

**怎样升级？** 从 v0.1.2 起，启动时和每 6 小时自动检查正式版。点击顶栏「有更新」，或打开「设置 → 常规 → 检查更新」。安装包下载后会核对大小和 SHA-256。由你在主账户停止线路、退出两边的 Zone 窗口，再运行安装器。已有工作区可以重新连接。

**还在使用 0.1.1？** 在「设置 → 常规 → 更新来源」填入 `binlin0120/ClaudeZone`，点「保存并检查」，或直接下载上面的安装包。早期 0.5.x 测试版请手动安装。

**关掉窗口就断网了吗？** 不一定，网关可继续在后台运行。需要停止时，在主账户的「网络与验证」点击「停止」，确认放行已撤销。

**出现问题怎么反馈？** 查看[使用说明](docs/ClaudeZone-使用说明.md)中的排查步骤和 AI 协作模板，在 [Issues](https://github.com/binlin0120/ClaudeZone/issues) 提交版本、系统版本、复现步骤和脱敏后的提示。请勿公开密码、订阅链接、令牌或完整诊断文件。

## 开发与构建

当前发布快照对应 v0.1.2。Windows x64 构建使用 .NET 10 SDK、Go、PowerShell 7、Python 和 Git。准备好 `.cache` 中的离线 NuGet 包、Go 模块及指定的 FFmpeg 压缩包后，在干净的工作目录运行 `python -X utf8 scripts/release.py`。具体依赖和校验值见 [构建脚本](scripts/build-r7.5.ps1)。

Claude Zone 是独立项目，与 Anthropic 无隶属关系。网关使用 Mihomo TLS 和 sing-vmess 等组件，见 [Go 模块清单](src/ClaudeZone.Gateway/go.mod) 和安装目录的 `docs/Network-LICENSES.txt`。其他第三方组件和来源见 `DEPENDENCY-SOURCES.txt`。
