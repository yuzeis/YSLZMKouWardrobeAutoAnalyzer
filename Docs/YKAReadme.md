# YSLZMKouWardrobeAutoAnalyzer

当前版本为 `Ver1.2 rc1`，代号为 `Glücksblätterteig`。

电脑版以 YKAPhone Ver1.8-beta2 的签名内容和 C2 导入协议为基准。默认在启动时检查配置与词典，窗口重新获得焦点且距上次检查满 10 分钟时再次检查。在“词典与设置”页可关闭自动检查、手动检查并查看生效版本。更新只下载公共数据文件，抓包、账号、报告和导入码留在本机。

内置配置 v13、词典 v10、目录 7 默认生成 C2 F1。原始 JSON 和 J1 保留 224 个普通池、144 个背景池，共 368 行。C2 按词典排除无法判断拥有状态的 `xmcl5`，共 367 行。后续更新按签名目录决定条目和编码格式。请优先用 C2，导入前先备份小程序原记录。

这是 Windows PC 版《以闪亮之名》的被动采集与微信导入码生成工具。程序只读取本机游戏流量，不抽卡、不注入或重放请求、不操作微信，也不上传数据。

界面中文统一使用宋体，英文、数字、路径和数据文本使用 Times New Roman，不使用 Emoji。

## 最小环境

- Windows 10/11
- Python 3.11 或更高版本，并包含 Tcl/Tk
- 实时采集需 Npcap 系统驱动
- `YKARequirements.txt` 中的 Python 包

采集和协议解析都使用 Scapy。TShark、mergecap 和 Wireshark不是必需组件。正常启动 GUI 时会先显示 Windows UAC 并请求管理员权限，取消提权即退出。环境检查会检测 Npcap、Scapy、可用网卡和抓包权限；缺少 Scapy 或 Npcap 时可从界面确认后自动处理。Npcap 使用官方下载地址、验证 Windows Authenticode 签名，并显示官方安装界面和 UAC 确认，不执行静默安装。

源码运行：

```powershell
python -m pip install -r YKARequirements.txt
python YKAApp.py
```

也可以双击 `YKAStart.bat`。

Windows x64 单文件版本可直接运行
`YSLZMKouWardrobeAutoAnalyzer-Ver1.2-rc1-windows-x64.exe`。Npcap 仍是系统级
抓包组件；如未安装，程序会在用户确认后打开官方安装流程。

管理员权限确认完成后，正常启动 GUI 会依次显示账号与法律风险、AGPL-3.0-only 开源许可、
官方永久免费与侵权处理三项声明。关闭任一窗口或点击“退出”都会在主界面和
环境检查创建前结束程序；三项全部点击“同意”后才进入主界面。发布验证使用的
`--smoke-test` 不显示这些交互窗口。

运行测试：

```powershell
python -m pytest -q -o python_files=YKATest*.py Test
```

## 使用流程

1. 在“采集与报告”页运行环境检查。
2. 点“开始采集”后再启动游戏；如果游戏已经联网运行，请保持采集并重启游戏，以便捕获完整连接和压缩边界。
3. 如需卡池、累计抽数或背景数据，请先浏览对应页面，最后打开衣柜页面；未观测项目在兼容模式中按 `0` 输出。
4. 程序约每两秒分析一次新增抓包。确认存在非空、direct/corroborated 的真实衣柜证据且当前配置能够生成导入码后，只触发一次自动停止。
5. 自动流程通过 `stop.request` 等待采集器安全收尾，再依次生成最终报告、导出码和 `wechat-export.json`；全部落盘后才清理 PCAP。
6. 自动识别失败、需要提前结束或关闭兼容模式时，可使用“停止并生成报告”与“生成导入码”手动完成。

504 国服客户端的服装表可位于服装资源包的首张表，也可位于一张前置表之后。程序读取表头获取服装和套装行数，并核对服装表 SHA-256 与条目总数是否符合本次采集锁定的签名配置。历史版本仍可按整包摘要校验，SEA 仍沿用既有目录校验。

每个会话位于 `%LOCALAPPDATA%\YKAAuto\sessions\<会话编号>`。抓包分段实时写入 `pcap` 子目录，`report.json` 随实时解析原子更新，停止后写入最终报告。生成微信导入码后，本次可用的导出内容会写入 `wechat-export.json`；程序仅在最终报告和对应微信导出数据都确认落盘后清理该会话的 `.pcap`/`.pcapng` 文件，并保留报告、导出数据、日志和清理记录。

TCP 尾部缺包不会抹除首个缺口前已经完整验证的页面数据；报告会保留 partial
告警和缺失字节数，但不会零填网络缺口，也不会把缺口后的字节拼接到前一条消息。

## 读取已有文件

选择“打开抓包文件”读取单个 PCAP 或 PCAPNG。完成后可在报告页另存报告，在“微信导入码”页生成结果。离线报告使用本次锁定的签名目录，报告会注明没有实测本机游戏目录。程序只清理自身实时会话内的抓包分段，保留打开的外部原件。

“打开导入码”和“粘贴导入码”支持原始 JSON、J1、C2 Base64、历史 C1 Base64 与 Base4096。“历史结果”从会话目录打开 `wechat-export.json`，会核对原始行与保存的紧凑码。仅有 C2 时只能恢复该码覆盖的行，排除项的状态仍然未知。粘贴操作仅在点击按钮时读取剪贴板。

## 词典与设置

配置和词典分别检查签名、版本和目录绑定，验证通过后整组启用。进行中的采集和离线分析继续使用启动时的版本。网络失败、下载中断、版本回退或新格式无法识别时，继续使用可验证的本地数据。若提示需要更新程序，请安装支持新格式的电脑版。工作原理见 [配置与词典更新](YKARemoteConfig.md)。

设置页可切换完成提示音和主界面语言，默认跟随系统。英文覆盖主要按钮、标签和版本状态，详细报告、部分提示与声明仍为中文。本地诊断最多保留 50 条阶段、结果、耗时、计数和版本摘要。复制诊断摘要前可以在本页预览。完整报告和抓包可能含账号数据，请妥善保管。

## 微信导入

默认开启兼容模式。程序只在能解出衣柜证据时生成结果，缺少的抽数和无法判定的状态可能填 0。协议不可读、命令映射歧义或未经验证、账号冲突、目录不匹配都会阻止导出。关闭兼容模式后，严格模式还要求完整的证据和状态映射。当前目录的 `xmcl5` 没有可核验映射，严格模式可能因此拒绝生成。

所有已核验的小程序卡池服装槽位都会依据衣柜存在状态填写。DIY 定制服装实例不属于
小程序卡池槽位，因此不会伪造成普通池服装。可匹配的累计抽数来自服务端卡池快照；
未观测或没有目录映射的池保留 `0`。备注为空，“想抽”不会自动填写。

原始 JSON 可以复制或另存，J1 保存相同的行。C2 按签名词典选择 F1 或 F2。若紧凑码无法生成，先看页面提示，再使用保留下来的 JSON 或 J1。只有确认匹配的旧版或 SEA 数据才能使用 C1。二维码下拉列表只显示本次可用格式，容量不足时可改用文本。

“查看压缩协议”默认打开 [C2 规范](C2-WIRE-SPEC.md)，查看旧 C1 码时打开 [C1 历史规范](YKAProtocolSpec.md)。程序只生成数据，实际导入由用户在小程序内操作。

## 目录

- `YKAApp.py` 提供 GUI 和采集子进程入口
- `YKAConfigManager.py` 校验、缓存并切换签名配置与词典
- `YKAExport.py` 统一处理导出、重新打开和历史格式校验
- `YKAC2.py` 与 `yka_c2/` 实现 C2 投影、编解码和签名词典校验
- `YKACompactCodec.py`、`YKAC1Codec4.py`、`YKAC1Dictionary.py` 负责 J1 及旧 C1 兼容
- `YKACompatibilityMode.py` 根据证据决定兼容模式能放宽的条件
- `YKASettings.py`、`YKALanguage.py`、`YKADiagnostics.py` 管理偏好、界面语言和本地诊断
- `YKAQR.py`：二维码校验和图像渲染
- `YKACore.py`：合并后的运行配置与 JSON/JSONL 基础读写
- `Test/YKATest*.py`：测试源码
- `DatAnDict/*.json`：当前内置资源和 SEA 目录，历史 C1 资源位于 `legacy/`
- `Docs/*.md`：说明、通知和压缩协议
- `YKARequirements.txt`：运行依赖
- `YKARequirementsLock.txt`：本发行版实际使用的依赖版本
- `YKARequirementsBuildLock.txt`：本发行版测试和构建依赖版本
- `YKARequirementsDev.txt`：测试依赖
- `YKAStart.bat`：源码启动入口
- `Packaging/*.spec`：PyInstaller onefile 构建配置
- `RELEASE_NOTES.md`：当前版本发行说明
- `THIRD_PARTY_NOTICES.md`：第三方组件声明

## 构建

如有同级 YKAPhone 源码目录，先运行 `python Packaging/YKASyncContent.py --check`。升级内置资源时，用 `--sync` 同步已签发的七个文件，再执行检查和回归。单独的 PC 源码包已有内置数据，可以直接构建。

在 Windows x64 的隔离 Python 环境中安装锁定依赖，然后运行：

```powershell
python -m pip install -r YKARequirementsBuildLock.txt
python -m PyInstaller --noconfirm --clean Packaging\YSLZMKouWardrobeAutoAnalyzer.spec
```

构建产物必须执行冻结烟测；`--smoke-output` 用于在无控制台的 GUI 版本中
写出机器可读结果：

```powershell
YSLZMKouWardrobeAutoAnalyzer-Ver1.2-rc1-windows-x64.exe `
  --smoke-test --smoke-output smoke.json
```

## 许可证与官方发布

本项目的自有源代码以 GNU Affero General Public License version 3 only
发布，SPDX 标识为 `AGPL-3.0-only`，完整条款见根目录 `LICENSE`。程序按
“原样”（AS IS）提供，不附带任何明示或默示担保。Scapy、qrcode、Pillow、
psutil、Npcap 等第三方组件仍适用各自许可证，不因本项目许可证而重新授权。

官方源码仓库：
`https://github.com/yuzeis/YSLZMKouWardrobeAutoAnalyzer`

本项目采用公开源代码的发布方式，官方发布版本绝对免费，不设置付费版、授权
码、会员、捐赠解锁或收费功能。正式向公众发布时，与程序版本对应的完整源代码
和 `LICENSE` 必须同步到上述官方仓库；仓库为空或缺少对应版本源码时不得发布。
AGPL-3.0-only 允许第三方依法收费传播副本或提供服务，此类行为不代表作者或
官方收费。如项目内容被确认侵犯第三方合法权利，维护者将在收到可核验的权利
通知后 12 小时内下架或删除相关内容或版本。

本版本的根级 Python 模块不是稳定的外部 API。功能链合并后不保留旧模块名的转发文件；外部脚本应按上表当前模块导入。

源码包不包含真实会话、抓包或报告。
