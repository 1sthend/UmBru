# Umbra

Umbra 保护工具包：驱动 Umbra 第一阶段保护流水线的发布版控制台前端，以及载荷投放器。

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

`umbra.exe` 解析保护选项，并以子进程方式驱动 `tools\pipeline.py`。流水线协调 PE 工具与 `stub\` 中的独立存根。`dropper.exe` 内嵌一个载荷可执行文件，将其映射到内存并作为子进程映像运行。

## 目录结构

```
src\        C++ 源码: umbra CLI (main, options, pipeline, process)
            + dropper.cpp
stub\       独立存根(第一阶段)源码、build_stub.py、
            third-party\lzma
tools\      Python 流水线与 PE 工具 (pipeline.py, umbra_post.py,
            make_payload.py, ...)
bench\      基准测试 (bench.py, charts.py)
build.py    Release 构建驱动
build\      输出 (umbra.exe, dropper.exe, stub\<arch>\stub.bin)
```

一个项目，一次构建：`build.py` 从同一源码树生成全部产物。

## 构建

需要 Windows、MSVC (`cl`, `lib`) 和 Python 3。

```
python build.py
```

`build.py` 导入 MSVC 环境 (`vcvars64.bat` / `vcvars32.bat`)，然后以
Release (`cl /O2 /DNDEBUG`) 构建全部内容：

- `build\umbra.exe` - CLI（`src\*.cpp`，不含 `dropper.cpp`）
- `build\stub\x64\stub.bin` + `stub_meta.txt`
- `build\stub\x86\stub.bin` + `stub_meta.txt`
- `build\dropper.exe` - 投放器，内嵌由 `tools\make_payload.py` 生成的
  ChaCha20 加密 C 数组载荷（载荷：`build\umbra.exe` 或 `--payload PATH`）

选项：`--clean`、`--payload PATH`、`--no-dropper`。

## 用法

```
umbra.exe input.exe output.exe [options]
```

<!-- options:begin -->
| 选项 | 含义 |
|---|---|
| `--import-protect` | 保护导入表 (NXIT) |
| `--resource-protect` | 保护资源 (NXRS) |
| `--resource-tree` | 保护整个资源树 (NXRS，隐含 --resource-protect) |
| `--private-iat` | 构建带逐槽密钥的私有 IAT |
| `--lzma` | 对诱饵区段载荷做 LZMA 压缩 |
| `--decoys N` | 诱饵区段数量（默认 8） |
| `--seed HEX` | 主密钥，1..64 位十六进制（默认随机） |
| `--stub PATH` | 存根数据块（默认 `build\stub\<arch>\stub.bin`） |
| `--stub-entry HEX` | 存根入口偏移 |
| `--stub-tls-entry HEX` | TLS 入口偏移（隐含 --allow-tls） |
| `--stub-config HEX` | 存根配置位（bit0 = 强制，bit1 = 区域门，bit2 = 需要 NXIC，bit3 = 需要守卫） |
| `--cfg-policy POLICY` | 守卫 CFG 策略：`remap`、`preserve`、`strict` |
| `--allow-tls` | 允许 TLS 回调链 |
| `--integrity` | 构建 NXIC 完整性表 |
| `--korean-gate` | 在韩国以外拒绝运行（区域门） |
| `--log-only` | 动态检查仅记录日志（默认：强制执行） |
| `--enterprise` | 企业安全配置：面向签名/VDI/EDR 部署的动态检查仅记录日志（隐含 `--log-only`） |
| `--fake-sections N` | 添加 N 个伪区段 |
| `--guard` | 在诱饵、OEP 与 IAT 页面上设置 `PAGE_GUARD` + VEH |
| `--keep-crt` | 保留 CRT 导入描述符 |
| `--scrub-delay` | 清理延迟加载描述符 |
| `--analyze` | 分析输入 |
| `--verbose` | 输出每步 |
| `--dry-run` | 打印命令与 JSON 摘要 |
| `--help` | 显示帮助 |
<!-- options:end -->

示例：

```
umbra.exe hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
umbra.exe hello.exe hello_p.exe --import-protect --resource-protect --seed 89ABCDEF
umbra.exe bare64.exe bare_p.exe --import-protect --resource-protect
```

`--stub-entry` 默认取存根数据块旁的 `stub_meta.txt`。`--stub-tls-entry` 隐含 `--allow-tls`；仅当目标含 TLS 目录时才使用 TLS 链。

## 流水线

`tools\pipeline.py` 接受与 `umbra.exe` 相同的选项，也可单独使用：

```
python tools\pipeline.py hello.exe out.exe --import-protect --decoys 8 --dry-run
```

阶段：

1. `analyze` - 安装有 `pefile`/`capstone` 时用 API 清单
   (`api_manifest.py`)，否则用机器区域画像 (`region_check.py`)。
2. `private-iat` - `private_iat.py`（需要 `private_iat_stub.cpp` 或预编译的
   `build\private_iat_stub.obj`）。
3. `inflate` - `inflate_sections.py`：存根注入、诱饵区段、NXIT 导入保护、
   NXRS 资源保护、CFG 重建、IAT 拆分。
4. `post` - `umbra_post.py`：LZMA 重编码、守卫槽设置、NXIC 完整性表、
   伪区段。

存根运行时配置写入存根槽区域：位 0 = 强制执行决策引擎（默认，可用 `--log-only` 关闭），位 1 = 在韩国以外拒绝 (`--korean-gate`)。

## 投放器

`build\dropper.exe` 以内嵌 C 数组保存载荷，该数组在每次构建时用新的 256 位 ChaCha20 密钥和随机数加密（`tools\make_payload.py` 生成 `payload.h`，`src\dropper.cpp` 负责解密）。它不再把载荷写到 `%TEMP%`，而是映射到内存，作为挂起子进程的映像运行，并返回载荷的退出码。

## 基准测试

参见 `docs\bench\BENCHMARKS.md`：原始数据在 `results.csv`，图表为
`runtime.svg` / `size.svg`（由 `bench\bench.py`、`bench\charts.py` 生成）。

## 图表

![runtime](docs/bench/runtime.svg)
![size](docs/bench/size.svg)

## 安全与法律声明

- 仅用于教育及经授权的研究与测试。只可用于你拥有或获准修改的二进制文件。不提供任何担保，使用后果由你自行承担。
- 独立的保护层，不包含任何第三方保护器引擎的源码、二进制、许可证或文档。
- 请勿用于恶意软件或任何非法用途。

## 许可证

MIT - 参见 [LICENSE](LICENSE)。
