# Third-Party Notices

YSLZMKouWardrobeAutoAnalyzer 的 Windows 单文件发行版包含以下第三方软件。
本项目不改变这些组件各自的版权与许可证。实际构建版本见
`YKARequirementsLock.txt`。

## 参考来源与衍生文件

电脑版 Ver1.2 rc2 使用 YKAPhone Ver1.8-beta2 的 C2 Python 参考实现、规范、测试向量与签名内容。PC 实现增加了本地包导入、坐标宽度恢复和格式声明检查。保留各自原始版权和许可声明。

`yka_c2/` 中的编解码器源自 [YKAPhone 的 C2 参考实现](https://github.com/yuzeis/YSLZMKouWardrobeAutoAnalyzerPhone/tree/03e8f4cad8fde4f5e4e73756a19559a9fff26cf0/reference)。该项目的 [许可范围说明](https://github.com/yuzeis/YSLZMKouWardrobeAutoAnalyzerPhone/blob/03e8f4cad8fde4f5e4e73756a19559a9fff26cf0/LICENSE_SCOPE.md) 将未另行标注许可的新增 YKA 专用解析与兼容代码列为 AGPL-3.0-only。完整许可文本见本发行包的 [LICENSE](LICENSE)。

早期 PC 端的 ver1.3-rc4 兼容实现参考本机只读
`YKAPhone-ver1.2-Einmütigkeit` 中的 YKAPhone 实现、协议说明及静态字典。
该目录中的 Android app 未被本项目修改、重新打包或
随 PC 发行包发布。当时的 PC 发行包仅包含兼容实现所用的独立协议和字典文件。参考项目的
原始版权与许可证仍以其目录内声明为准，不能因本项目 AGPL-3.0-only 声明而重新授权。

| 组件 | 用途 | 许可证 | 项目地址 |
| --- | --- | --- | --- |
| Python | 程序运行时 | PSF License | https://www.python.org/ |
| cryptography | 词典签名验证 | Apache-2.0 OR BSD-3-Clause | https://cryptography.io/ |
| cffi | Python 与本机库接口 | MIT | https://cffi.readthedocs.io/ |
| pycparser | cffi 依赖 | BSD-3-Clause | https://github.com/eliben/pycparser |
| Scapy | 抓包与 PCAP 解析 | GPL-2.0-only | https://scapy.net/ |
| psutil | Windows 进程与服务检查 | BSD-3-Clause | https://github.com/giampaolo/psutil |
| qrcode | 二维码编码 | BSD License | https://github.com/lincolnloop/python-qrcode |
| Pillow | 图像处理 | HPND | https://python-pillow.org/ |
| PyInstaller bootloader | Windows 单文件封装 | GPL-2.0-or-later with Bootloader Exception | https://pyinstaller.org/ |

Npcap 是单独下载和安装的系统级组件，不包含在本项目发行文件中。Npcap 的
使用与许可信息见 https://npcap.com/ 。
