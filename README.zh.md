# Umbra

面向 Windows x64/x86 PE 映像的第一阶段保护层。它运行在外层保护器外壳之内，加固从外壳到原始入口点之间的映像。

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

Umbra 是注入到已受保护 PE 映像中的第一阶段保护层。即使外层保护器已完成解包以及虚拟化、授权处理，在原始应用程序运行之前仍存在攻击面。Umbra 覆盖这一区间：隐藏导入与资源、布置诱饵区段与完整性检查，并把调试器、虚拟机、钩子的证据汇总为加权响应。它不做代码虚拟化或授权管理，也不替代外层保护器。采用 MIT 许可证。

## 范围

Umbra 负责:

- PE 导入表隐藏 (NXIT) 与资源叶保护 (NXRS)
- 带逐槽位密钥的私有 IAT
- 基于 HMAC-SHA256 的完整性表 (NXIC)
- 用户态反调试、反虚拟机/OEM、反钩子信号采集
- `PAGE_GUARD` + VEH 延迟解密与抗转储
- 带家族上限与迟滞的加权决策引擎
- 可选的韩国区域门

Umbra 不负责:

- 代码虚拟化、整映像加密、授权或激活管理
- 启动模式、操作系统正版状态等系统级检查
- 替代外层保护器的加壳、虚拟化或授权功能

这一分工是刻意的。Umbra 被设计为外层保护器的内层，并遵守顺序约定: 先由外层存根解包，再运行 Umbra，最后进入原始入口点。

## 架构

层级布局:

```
[外层保护器外壳]  加壳 · 虚拟化 · 授权            (外层)
    +-- [Umbra 第一阶段保护层]                      <- 本项目
    |     入口存根 -> 第一阶段 -> 扩展层 -> 决策引擎 -> OEP
    +-- [原始应用程序]
```

执行流程:

```
loader
  |
  +-- TLS callback: stub_tls_entry
  |     定位映像/存根 -> 解码槽位块 -> 校验 MAC
  |     -> 第一阶段 (每个映像一次)
  |          诱饵区段 -> NXIT 导入 -> NXRS 资源
  |     -> 恢复 TLS 索引 -> 链接原始回调
  |
  +-- entry point: stub_entry
        定位映像/存根 -> 第一阶段 (若尚未执行)
        -> 扩展层
             装载 NXIC 完整性
             anti-debug | anti-VM/OEM | anti-hook
             区域门 (可选)
        -> 加权决策引擎
             家族上限 -> 等级 -> 迟滞 -> 决策记录
        -> 检查点线程 (每 3 秒持续检查)
        -> 装载守卫 (可选) -> OEP 交接
                             -> 原始入口点
```

### 入口存根与槽位块

存根是 `stub\` 中的独立代码: 没有 CRT、没有静态初始化，并以位置无关方式运行。它同时从 TLS 回调 (`stub_tls_entry`) 和映像入口点 (`stub_entry`) 执行。

`stub_entry` 之后 `0x3F4..0x45F` 处是 26 个字的槽位块。OEP 不以明文保存，而是掩码差值 (`delta ^ mask`) 加独立的 HMAC 标签，因此原始入口点不会出现在文件中，也不会出现在解码后的栈副本里。整个块与 ChaCha20 密钥流异或，并用 HMAC-SHA256 认证。MAC 不匹配时，`fail_closed()` 以 `ExitProcess(0xC0000001)` 终止。

### 第一阶段: NXIT、NXRS、NXIC

第一阶段每个映像只执行一次。

- **NXIT (导入保护)** - 用哈希替换 DLL/函数名，以逐记录密钥 `HMAC-SHA256(table key, "NXIT-REC" || index)` 包装字段，并用表密钥加密 DLL 名称池。原始导入描述符与名称被清除，IAT 重定位也被剥离。存根按哈希查找模块，必要时从加密池加载，再按名称哈希或序号解析函数。
- **NXRS (资源保护)** - 保持资源树完整，只就地加密叶数据。运行时存根按 type/name/lang 找到实际资源项，派生叶密钥解密负载并恢复原始保护属性。
- **NXIC (完整性)** - 76 字节头部 (magic、version、count、key、头部自哈希) 加 40 字节记录 (rva、size、HMAC-SHA256 标签)。所有比较均为常数时间: 全零头部或被改动的版本、数量、密钥不会被当作空表静默接受，而是被拒绝。

区段加密使用 ChaCha20，压缩诱饵使用 LZMA。密钥由槽位密钥做域分离派生，种子本身从不保存在映像中。

### 扩展层

在入口点执行，组合以下检查:

- **anti-debug** - PEB/堆标志、硬件断点 (DRx)、调试对象、窗口/进程/线程/句柄扫描、计时，并排除 CLR/JIT 线程。启动时只做低成本检查，繁重扫描交给检查点线程。
- **anti-VM/OEM** - 11 个家族: CPUID 虚拟机监控器痕迹、固件/ACPI、注册表、服务、沙箱 DLL、MAC OUI、磁盘/GPU、硬件规模、运行时间、用户交互、屏幕配置。VDI 与企业虚拟机被加入白名单；已签名的 EDR 模块由 anti-hook 信任。
- **anti-hook** - IAT/EAT 范围与所属模块校验、ntdll SSN 与序言比较、与新 ntdll 映射比较、私有模块检测。启动时只跑快速掩码，检查点轮换执行深度掩码。
- **区域门 (可选)** - 对注册表区域设置与时区、安装语言、用户交互证据评分。满分 44，阈值 15；仅当记录有效且不在韩国时以 `0xC0000003` 拒绝。

### 守卫子系统

使用 `--guard` 时，最多 3 个区域 (诱饵范围、OEP 页、IAT 页) 被设为 `PAGE_GUARD | PAGE_READONLY`。VEH 接管首次异常，延迟解密页面，按访问意图发布为 RW 或 RX，并用陷阱标志跟踪状态。适用 W^X 规则、逐页锁和静止确认后的重新加密，同时校验 VEH 自身的链状态与处理程序字节哈希。存根之外的异常和硬件断点会作为反调试信号传入。

### 决策引擎与检查点线程

决策引擎接收 `de_signal {family, id, weight, flags}`，对每个 `(family, id)` 只保留最大权重，应用家族上限 (anti-debug 8、anti-VM 8、anti-hook 3、integrity 10) 后求和。`LOG` 从 4 分开始，`DEGRADE` 需要至少 2 个家族且 12 分，`TERMINATE` 需要至少 2 个家族且 20 分；没有硬信号、敌对标志或完整性贡献时，`TERMINATE` 降为 `DEGRADE`。升级需要 DEGRADE 2 个样本、TERMINATE 4 个样本，降级需要 3 个样本低于退出线。日志模式下应用等级被钳制为 `LOG`。

检查点线程在 200 ms 后执行第一次检查，并每 3 秒重新执行完整性、反调试和轮换的深度反钩子检查。强制模式下，应用等级为 `TERMINATE` 时以 `0xC0000002` 退出。

### OEP 交接

扩展层结束后，存根用带标签校验的槽位差值重建 OEP，按需装载守卫，擦除解码后的槽位副本并跳转到原始入口点。即使 OEP 返回，也不会回到加载器。

## 技法矩阵

| 模块 | 做什么 | 对抗什么 |
|---|---|---|
| NXIT (导入保护) | 用哈希替换 DLL/函数名、逐记录密钥、加密 DLL 名称池。清除导入描述符并剥离 IAT 重定位 | 静态导入重建、基于 IAT 的分析 |
| NXRS (资源保护) | 保留资源树，就地加密叶负载；存根按 type/name/lang 找到活动项并解密 | 资源提取工具 |
| 私有 IAT | 在 `.piat` 区段以逐槽位密钥重建 IAT | IAT 钩子与改写 |
| NXIC (完整性) | 逐区域 HMAC-SHA256 标签加头部自哈希，常数时间比较 | 补丁、篡改、被转储的区段 |
| anti-debug | PEB/堆标志、DRx、调试对象、窗口/进程/线程/句柄扫描、计时；排除 CLR/JIT 线程 | 用户态调试器、转储器、插桩工具 |
| anti-VM/OEM | 11 个家族: CPUID、固件、注册表、服务、沙箱 DLL、MAC、磁盘/GPU、硬件规模、运行时间、交互、屏幕。VDI 白名单 | 虚拟机与沙箱分析 |
| anti-hook | IAT/EAT 范围、SSN、序言、新 ntdll 映射、私有模块、轮换深度扫描。允许已签名 EDR | API 钩子、内联补丁 |
| 守卫 + VEH | 在诱饵/OEP/IAT 页设置 `PAGE_GUARD`、延迟解密、W^X、重新装载、VEH 完整性校验 | 内存转储、断点、页面检查 |
| TLS 链 | 改写首个 TLS 回调，恢复 TLS 索引后链接原始回调 | 基于 TLS 的绕过 |
| LZMA | 压缩诱饵区段负载 | 静态特征与熵扫描 |
| PCS 调度器 | 泊松间隔、洗牌、插入诱饵检查 | 检查顺序指纹识别 |
| 决策引擎 | 家族上限、等级、最小家族数、迟滞、硬下限 | 单信号误报与慢速绕过 |
| 区域门 | 注册表/区域设置/时区/交互加权评分。满分 44，阈值 15 | 区域外执行 (可选) |
| 伪区段 | 添加 N 个伪区段 | 静态区段分析 |

## 基准测试

测量环境与原始数据见 `docs\bench\BENCHMARKS.md` 和 `docs\bench\results.csv`。对 5 个 Windows 目标 (Sysinternals 的 strings64/handle64/procdump64、.NET hello-world、最小 Win32 GUI) 应用 light/medium/max 配置，全部使用 `--seed 1234ABCD`，运行时取 5 次中位数。

| 配置 | 选项 |
|---|---|
| light | `--decoys 2` |
| medium | `--import-protect --resource-protect --decoys 4` |
| max | `--import-protect --resource-protect --integrity --guard --lzma --fake-sections 2 --decoys 8` |

### 运行时

![runtime](docs/bench/runtime.svg)

| 目标 | 基线 ms | light | medium | max |
|---|---|---|---|---|
| strings64 | 45.7 | 429.2 (+840%) | 327.2 (+616%) | 295.3 (+546%) |
| handle64 | 24.4 | 326.6 (+1236%) | 258.3 (+957%) | 366.5 (+1399%) |
| procdump64 | 38.8 | 4544.0 (+11609%) | 4626.0 (+11820%) | 4456.6 (+11384%) |
| hello_net | 69.7 | 76.1 (+9%) | 94.3 (+35%) | 63.8 (-8%) |
| gui_probe | 24.5 | 260.2 (+962%) | 268.1 (+994%) | 292.4 (+1093%) |

### 体积

![size](docs/bench/size.svg)

| 目标 | 基线 B | light | medium | max |
|---|---|---|---|---|
| strings64 | 478088 | 581632 (+21.7%) | 579584 (+21.2%) | 581632 (+21.7%) |
| handle64 | 416144 | 519680 (+24.9%) | 532480 (+28.0%) | 552448 (+32.8%) |
| procdump64 | 743752 | 848896 (+14.1%) | 848384 (+14.1%) | 850432 (+14.3%) |
| hello_net | 3584 | 94720 (+2542.9%) | 103936 (+2800.0%) | 123904 (+3357.1%) |
| gui_probe | 98816 | 202240 (+104.7%) | 208384 (+110.9%) | 210432 (+113.0%) |

保护本身耗时 240.6–758.7 ms，取决于目标与配置。短时运行由固定的存根启动开销主导，因此相对开销在最快的目标上最大。受保护的 `procdump64` 返回的退出码为 3221226505，与基线的 -1 不同。

### 存根启动开销

`docs\bench\STARTUP.md` 的测量 (短 CLI 负载、`/DUMBRA_PROFILE` 构建、5 次中位数、TSC 周期):

| 测量 | 值 | 来源 |
|---|---|---|
| 基线 hello.exe | 8.66 ms | `docs\bench\STARTUP.md` |
| 受保护，启动优化前 | 83.67 ms (基线 9.36 ms) | `MERGE_NOTES3.md` |
| 受保护，当前 | 27.76 ms | `docs\bench\STARTUP.md` |

当前扩展层开销为 62,514,528 周期 (2.30 GHz 下约 27.2 ms)，优化前为 202,258,465 周期 (约 88.1 ms)。当前配置中 anti-VM 占扩展层的 95.7%，anti-hook 占 2.4%，`ah_iat` 占 0.8%，其余为模块/SSN 检查、anti-debug 与完整性。

## 研究参考

设计基于以下主题的分析文档。

- **分层保护器设计** - 外层外壳与内层的职责划分、PE 头/异常处理/虚拟内存的交互，以及两层同时生效时的顺序约定。
- **Windows anti-debug 参考** - PEB/TEB、`NtQueryInformationProcess`、调试对象、DRx、句柄表、计时、.NET 运行时检查及各自的已知绕过。
- **反分析研究汇编** - 反虚拟机/沙箱启发式、抗转储与自我防护、内核态限制 (PatchGuard、HVCI、CET)、抗绕过性。
- **PE/加壳器内部结构** - import/export/resource/TLS/CFG/load-config 重写、区段注入、重定位与 IAT 的相互作用。
- **运行时假设验证记录** - 关于加载器行为、IAT/重定位交互、SEH/unwind、x86/x64 差异的实验与结果。
- **加权响应引擎设计** - 家族上限、最小独立家族数、等级与迟滞。
- **加固清单与风险登记表** - 优先级排序与发布准备。

## 构建

需要 Windows、MSVC (`cl`、`lib`) 和 Python 3。

```
python build.py
```

`build.py` 导入 MSVC 环境 (`vcvars64.bat` / `vcvars32.bat`)，然后以 Release (`cl /O2 /DNDEBUG`) 构建:

- `build\umbra.exe` - CLI (`src\*.cpp`，不含 `dropper.cpp`)
- `build\stub\x64\stub.bin` + `stub_meta.txt`
- `build\stub\x86\stub.bin` + `stub_meta.txt`
- `build\dropper.exe` - 内嵌负载的投放器 (默认负载: `build\umbra.exe`)

选项: `--clean`、`--payload PATH`、`--no-dropper`。

验证:

```
python tests\stub_selftest.py
python tests\oep_dump_test.py
```

`stub_selftest.py` 以 light/medium/max 配置保护并运行测试夹具，同时编译反虚拟机、反调试/CLR、决策引擎测试程序。`oep_dump_test.py` 在有/无 `--guard` 时于 OEP 转储，检查诱饵明文是否残留、所有守卫页是否处于 `PAGE_GUARD` 状态。细节见 `docs\STUB_DESIGN.md`。

## GUI

`gui\umbra_gui.pro` 构建围绕 `build\umbra.exe` 的 Qt Widgets 前端:

```
cd gui
qmake umbra_gui.pro
nmake
build\umbra_gui.exe
```

所有 CLI 选项都作为控件提供(标志、诱饵/伪节区数量、种子、桩路径、CFG 策略、额外参数)。日志视图捕获 CLI 的 stdout/stderr,Run/Cancel 控制任务。CLI 透传保持不变:

```
build\umbra_gui.exe --cli hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
```

窗口和可执行文件图标为 `gui\umbra.ico`,由 `python gui\make_icon.py` 生成(需要 Pillow)。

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

示例:

```
umbra.exe hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
umbra.exe hello.exe hello_p.exe --import-protect --resource-protect --seed 89ABCDEF
umbra.exe bare64.exe bare_p.exe --import-protect --resource-protect
```

`--stub-entry` 默认取存根旁的 `stub_meta.txt`。`--stub-tls-entry` 隐含 `--allow-tls`，仅当目标包含 TLS 目录时才进行链式处理。`--stub-config` 位写入存根槽位区: bit0 = 强制决策引擎、bit1 = 区域门、bit2 = 必须包含 NXIC、bit3 = 必须包含守卫。`--enterprise` 隐含 `--log-only`，避免已签名/VDI/EDR 部署因误报而终止。

## 流水线

`tools\pipeline.py` 接受与 `umbra.exe` 相同的选项，也可单独使用:

```
python tools\pipeline.py hello.exe out.exe --import-protect --decoys 8 --dry-run
```

阶段:

1. `analyze` - 安装有 `pefile`/`capstone` 时使用 API 清单 (`api_manifest.py`)，否则使用机器区域画像 (`region_check.py`)。
2. `private-iat` - `private_iat.py` (需要 `private_iat_stub.cpp` 或预编译的 `build\private_iat_stub.obj`)。
3. `inflate` - `inflate_sections.py`: 存根注入、诱饵区段、NXIT 导入保护、NXRS 资源保护、CFG 重建、IAT 拆分、TLS 重写。
4. `post` - `umbra_post.py`: LZMA 重编码、守卫槽位装载、NXIC 完整性表、伪区段。

## 投放器

`build\dropper.exe` 以内嵌 C 数组保存负载，该数组在每次构建时用新的 256 位 ChaCha20 密钥与随机数加密 (`tools\make_payload.py` 生成 `payload.h`，`src\dropper.cpp` 负责解密)。它不写入 `%TEMP%`，而是映射到内存，作为挂起子进程的映像运行并返回负载的退出码。

## 目录结构

```
src\        C++ 源码: umbra CLI (main, options, pipeline, process) + dropper.cpp
stub\       独立存根 (第一阶段) 源码、build_stub.py、third-party\lzma
tools\      Python 流水线与 PE 工具 (pipeline.py、umbra_post.py、...)
bench\      基准测试 (bench.py、charts.py、profile_startup.py)
tests\      自测试与测试夹具
docs\       设计、工具与基准测试文档
build.py    Release 构建驱动
build\      输出 (umbra.exe、dropper.exe、stub\<arch>\stub.bin)
```

一个项目，一次构建: `build.py` 从同一源码树生成全部产物。

## API

本仓库提供的接口只有本地 CLI (`umbra.exe`) 和本地 Python 流水线 (`tools\pipeline.py`)。不包含网络 API、服务器或托管服务。两者接受相同的选项集合，`--dry-run` 可在执行前查看解析后的计划和 JSON 摘要。

## 安全与法律声明

- 仅用于教育及经授权的研究与测试。只可用于你拥有或获准修改的二进制文件。不提供任何担保，使用后果由你自行承担。
- 独立的保护层，不替代外层保护器。不包含任何第三方保护器引擎的源码、二进制、许可证或文档。
- 不宣称提供代码虚拟化或完整保护。决策引擎的判定属于启发式，可能存在误报与漏报。
- 请勿用于恶意软件或任何非法用途。

## 许可证

MIT - 参见 [LICENSE](LICENSE)。
