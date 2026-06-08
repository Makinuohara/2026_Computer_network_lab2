# 计算机网络实验二 LaTeX 报告

## 文件说明

- `report.tex`：报告 LaTeX 源码。
- `实验二-协议数据的捕获和解析-王浩然.pdf`：最终 PDF。
- `build.ps1`：Windows 一键编译脚本。
- `assets/`：实验截图。
- `data/packets.json`：从 PCAPNG 文件提取的协议字段。
- `scripts/parse_pcaps.py`：离线抓包解析脚本。
- `tools/tectonic.exe`：项目内置 LaTeX 编译器。

## 如何重新生成 PDF

在当前文件夹打开 PowerShell，运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

编译完成后，最终 PDF 会出现在本文件夹中。第一次在新电脑上编译时，Tectonic 会联网下载所需 LaTeX 宏包；之后会使用本地缓存。

## 在 Overleaf 中编译

1. 上传本报告文件夹中的 `report.tex`、`latexmkrc` 和 `assets/`。
2. 点击左上角“菜单”。
3. 将编译器设为 **XeLaTeX**，主文档设为 `report.tex`。
4. 点击“重新编译”。

不能使用 pdfLaTeX；否则会出现 `fandol is unavailable` 或中文字体缺失错误。

## 如何修改个人信息或正文

使用文本编辑器打开 `report.tex`，搜索姓名、学号、班级或对应章节并修改，然后重新运行 `build.ps1`。
