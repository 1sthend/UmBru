# Umbra

Umbra 保护工具包：驱动 Umbra 第一阶段保护流水线的发布版控制台前端，以及载荷投放器。

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

`umbra.exe` 解析保护选项，并以子进程方式驱动 `tools\pipeline.py`。流水线协调 PE 工具与 `stub\` 中的独立存根。`dropper.exe` 内嵌一个载荷可执行文件，将其释放到 `%TEMP%` 并运行。

## 目录结构

```
src\        C++ 源码: umbra CLI (main, options, pipeline, process)
            + dropper.cpp
stub\       独立存根(第一阶段)源码、build_stub.py、
            third-party\lzma
tools\      Python 流水线与 PE 工具 (pipeline.py, umbra_post.py,
            make_payload.py, ...)
api\        保护 Web API (protect_api.py)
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
  XOR 编码 C 数组载荷（载荷：`build\umbra.exe` 或 `--payload PATH`）

选项：`--clean`、`--payload PATH`、`--no-dropper`。

## 用法

```
umbra.exe input.exe output.exe [options]
```

| 选项 | 含义 |
|---|---|
| `--import-protect` | 保护导入表 (NXIT) |
| `--resource-protect` / `--resource-tree` | 保护资源 / 整个资源树 (NXRS) |
| `--private-iat` | 构建带逐槽密钥的私有 IAT |
| `--lzma` | 对诱饵区段载荷做 LZMA 压缩 |
| `--decoys N` | 诱饵区段数量（默认 8） |
| `--seed HEX` | 32 位种子（默认随机） |
| `--stub PATH` | 存根数据块（默认 `build\stub\<arch>\stub.bin`） |
| `--stub-entry HEX` / `--stub-tls-entry HEX` | 存根 / TLS 入口偏移 |
| `--cfg-policy POLICY` | 守卫 CFG 策略：`remap`、`preserve`、`strict` |
| `--allow-tls` | 允许 TLS 回调链 |
| `--integrity` | 构建 NXIC 完整性表 |
| `--korean-gate` | 在韩国以外拒绝运行（区域门） |
| `--fake-sections N` | 添加 N 个伪区段 |
| `--guard` | 在诱饵区段设置 `PAGE_GUARD` + VEH |
| `--keep-crt` / `--scrub-delay` | 保留 CRT 导入描述符 / 清理延迟加载描述符 |
| `--analyze` / `--verbose` / `--dry-run` | 分析输入 / 输出每步 / 打印命令与 JSON 摘要 |
| `--help` | 显示帮助 |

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

存根运行时配置写入存根槽区域：位 0 = 强制决策引擎，位 1 = 在韩国以外拒绝 (`--korean-gate`)。

## 投放器

`build\dropper.exe` 以内嵌 C 数组保存载荷，该数组用种子为 `0x12345678` 的 xorshift32 密钥流做 XOR 加密（`tools\make_payload.py` 生成 `payload.h`，`src\dropper.cpp` 解码）。它把载荷写到 `%TEMP%`，运行并等待，然后返回载荷的退出码。

## API

`api\protect_api.py` 是仅使用标准库的保护 Web API。

```
python api\protect_api.py [port]    # 默认 8077
```

| 端点 | 说明 |
|---|---|
| `GET /health` | 状态、`umbra.exe` 路径/是否存在、配置档列表 |
| `GET /files?dir=...` | 供文件选择器使用的目录列表 |
| `POST /upload` | 保存上传文件（`X-File-Name` 头），返回 `{"path": ...}` |
| `POST /protect` | 启动保护任务：`{"input", "output", "profile"}` -> `{"job": ...}` |
| `GET /job/<id>` | `running/done/error`、returncode、options、stdout、stderr |

配置档与基准测试相同：`light`、`medium`、`max`；`custom` 通过 `options` 直接指定。也接受 `seed`、`args` 和 `korean_gate`。

```
curl -X POST http://127.0.0.1:8077/protect -H "Content-Type: application/json" ^
  -d "{\"input\":\"bench\\out\\strings64.light.exe\",\"output\":\"out\\protected.exe\",\"profile\":\"max\",\"seed\":\"1234ABCD\"}"
```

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
