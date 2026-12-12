# Windows onefile 构建

与手机端共同维护内置内容时，运行 `python Packaging/YKASyncContent.py --check`。若存在已签发的新版本，使用 `--sync`，随后重新检查。单独构建电脑版可直接使用随源码提供的内置资源。历史 `YKABuildSignedConfig.py` 仅供旧 C1 配置工具链使用，当前资源由手机端统一签发。

在项目根目录的 Windows x64 隔离环境中执行：

```powershell
python -m pip install -r YKARequirementsBuildLock.txt
python -m pytest -q -o python_files=YKATest*.py Test
python -m PyInstaller --noconfirm --clean Packaging\YSLZMKouWardrobeAutoAnalyzer.spec
dist\YSLZMKouWardrobeAutoAnalyzer-Ver1.2-rc1-windows-x64.exe `
  --smoke-test --smoke-output dist\smoke.json
```

`smoke.json` 中应确认 `frozen=true`、目录资源为 true、二维码生成成功、
Scapy PCAP 往返成功且 Npcap 已就绪。

内置版本的自检预期为配置 13、词典 10、目录 7、F1，原始 368 行、C2 367 行。新目录发布时按签名数据核对。
