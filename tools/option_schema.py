"""Single source of truth for the umbra CLI options.

Every consumer derives from `OPTIONS`:

  * `src/options.cpp` and `src/pipeline.cpp` use the generated
    `src/option_schema.h` (`tools/gen_options.py`);
  * `tools/pipeline.py` builds its argparse parser from this module;
  * `docs/cli.md` and the option tables in the four READMEs are generated
    from the same entries.

Each entry has:

  name      long option without the leading "--"
  dest      argparse destination / C++ Options member
  kind      flag | string | hex | seed | count | choice
  default   Python-side default (the C++ defaults live in Options)
  meta      value placeholder shown in help/markdown, or None
  choices   allowed values for kind == "choice"
  aux       C++ Options member holding the "was given" flag, or None
  extra     side effect: "resource-protect" or "allow-tls", or None
  pipeline  how the CLI forwards it: flag | value | always | none
  group     help section: protection | general
  summary   include it in the pipeline JSON summary
  help      English help used by the C++ help text
  doc       per-language table text for the READMEs
"""


def _entry(name, dest, kind, **kw):
    entry = dict(name=name, dest=dest, kind=kind, default=None, meta=None,
                 choices=None, aux=None, extra=None, pipeline="none",
                 group="protection", summary=True,
                 help="", doc={})
    entry.update(kw)
    return entry


OPTIONS = [
    _entry("import-protect", "import_protect", "flag", pipeline="flag",
           help="protect the import table (NXIT)",
           doc={"en": "protect the import table (NXIT)",
                "ko": "import 테이블 보호 (NXIT)",
                "ja": "インポートテーブルを保護 (NXIT)",
                "zh": "保护导入表 (NXIT)"}),
    _entry("resource-protect", "resource_protect", "flag", pipeline="flag",
           help="protect resources (NXRS)",
           doc={"en": "protect resources (NXRS)",
                "ko": "리소스 보호 (NXRS)",
                "ja": "リソースを保護 (NXRS)",
                "zh": "保护资源 (NXRS)"}),
    _entry("resource-tree", "resource_tree", "flag", pipeline="flag",
           extra="resource-protect",
           help="protect the whole resource tree (implies --resource-protect)",
           doc={"en": "protect the whole resource tree (NXRS; implies --resource-protect)",
                "ko": "전체 리소스 트리 보호 (NXRS, --resource-protect 포함)",
                "ja": "リソースツリー全体を保護 (NXRS、--resource-protect を含む)",
                "zh": "保护整个资源树 (NXRS，隐含 --resource-protect)"}),
    _entry("private-iat", "private_iat", "flag", pipeline="flag",
           help="build a private IAT with per-slot keys",
           doc={"en": "build a private IAT with per-slot keys",
                "ko": "슬롯별 키를 쓰는 사설 IAT 생성",
                "ja": "スロットごとのキーを持つプライベート IAT を構築",
                "zh": "构建带逐槽密钥的私有 IAT"}),
    _entry("lzma", "lzma", "flag", pipeline="flag",
           help="LZMA-compress decoy section payloads",
           doc={"en": "LZMA-compress decoy section payloads",
                "ko": "디코이 섹션 페이로드 LZMA 압축",
                "ja": "デコイセクションのペイロードを LZMA 圧縮",
                "zh": "对诱饵区段载荷做 LZMA 压缩"}),
    _entry("decoys", "decoys", "count", default=8, meta="N",
           pipeline="always",
           help="number of decoy sections (default 8)",
           doc={"en": "number of decoy sections (default 8)",
                "ko": "디코이 섹션 수 (기본 8)",
                "ja": "デコイセクション数 (既定 8)",
                "zh": "诱饵区段数量（默认 8）"}),
    _entry("seed", "seed", "seed", aux="have_seed", meta="HEX",
           help="master key, 1..64 hex digits (default random)",
           doc={"en": "master key, 1..64 hex digits (default random)",
                "ko": "마스터 키, 16진수 1..64자리 (기본 랜덤)",
                "ja": "マスターキー、16 進 1..64 桁 (既定はランダム)",
                "zh": "主密钥，1..64 位十六进制（默认随机）"}),
    _entry("stub", "stub", "string", meta="PATH", pipeline="value",
           summary=False,
           help="stub blob (default build\\stub\\<arch>\\stub.bin)",
           doc={"en": "stub blob (default `build\\stub\\<arch>\\stub.bin`)",
                "ko": "스텁 블롭 (기본 `build\\stub\\<arch>\\stub.bin`)",
                "ja": "スタブブロブ (既定 `build\\stub\\<arch>\\stub.bin`)",
                "zh": "存根数据块（默认 `build\\stub\\<arch>\\stub.bin`）"}),
    _entry("stub-entry", "stub_entry", "hex", aux="have_stub_entry",
           meta="HEX", pipeline="value", summary=False,
           help="entry offset inside the stub blob",
           doc={"en": "stub entry offset",
                "ko": "스텁 엔트리 오프셋",
                "ja": "スタブエントリオフセット",
                "zh": "存根入口偏移"}),
    _entry("stub-tls-entry", "stub_tls_entry", "hex",
           aux="have_stub_tls_entry", extra="allow-tls", meta="HEX",
           pipeline="value",
           help="TLS entry offset inside the stub blob (implies --allow-tls)",
           doc={"en": "TLS entry offset (implies --allow-tls)",
                "ko": "TLS 엔트리 오프셋 (--allow-tls 포함)",
                "ja": "TLS エントリオフセット (--allow-tls を含む)",
                "zh": "TLS 入口偏移（隐含 --allow-tls）"}),
    _entry("stub-config", "stub_config", "hex", aux="have_stub_config",
           meta="HEX", pipeline="value", summary=True,
           help="stub config bits (bit0 = enforce, bit1 = region gate, "
                "bit2 = NXIC required, bit3 = guard required)",
           doc={"en": "stub config bits (bit0 = enforce, bit1 = region gate, bit2 = NXIC required, bit3 = guard required)",
                "ko": "스텁 설정 비트 (bit0 = 강제, bit1 = 지역 게이트, bit2 = NXIC 필수, bit3 = 가드 필수)",
                "ja": "スタブ設定ビット (bit0 = 強制、bit1 = リージョンゲート、bit2 = NXIC 必須、bit3 = ガード必須)",
                "zh": "存根配置位（bit0 = 强制，bit1 = 区域门，bit2 = 需要 NXIC，bit3 = 需要守卫）"}),
    _entry("cfg-policy", "cfg_policy", "choice", default="remap",
           meta="POLICY", choices=["remap", "preserve", "strict"],
           pipeline="always",
           help="guard CFG policy: remap, preserve, strict (default remap)",
           doc={"en": "guard CFG policy: `remap`, `preserve`, `strict`",
                "ko": "가드 CFG 정책: `remap`, `preserve`, `strict`",
                "ja": "ガード CFG ポリシー: `remap`、`preserve`、`strict`",
                "zh": "守卫 CFG 策略：`remap`、`preserve`、`strict`"}),
    _entry("allow-tls", "allow_tls", "flag", pipeline="flag",
           help="allow TLS callback chaining",
           doc={"en": "allow TLS callback chaining",
                "ko": "TLS 콜백 체이닝 허용",
                "ja": "TLS コールバックチェーンを許可",
                "zh": "允许 TLS 回调链"}),
    _entry("integrity", "integrity", "flag", pipeline="flag",
           help="build an NXIC integrity table",
           doc={"en": "build an NXIC integrity table",
                "ko": "NXIC 무결성 테이블 생성",
                "ja": "NXIC 整合性テーブルを構築",
                "zh": "构建 NXIC 完整性表"}),
    _entry("korean-gate", "korean_gate", "flag", pipeline="flag",
           help="refuse to run outside Korea (region gate)",
           doc={"en": "refuse to run outside Korea (region gate)",
                "ko": "한국 밖에서 실행 거부 (지역 게이트)",
                "ja": "韓国以外での実行を拒否 (リージョンゲート)",
                "zh": "在韩国以外拒绝运行（区域门）"}),
    _entry("log-only", "log_only", "flag", pipeline="flag",
           help="keep dynamic checks log-only (default: enforce)",
           doc={"en": "keep dynamic checks log-only (default: enforce)",
                "ko": "동적 검사를 로그 전용으로 유지 (기본값: 강제)",
                "ja": "動的チェックをログのみに維持 (既定: 強制)",
                "zh": "动态检查仅记录日志（默认：强制执行）"}),
    _entry("enterprise", "enterprise", "flag", pipeline="flag",
           extra="log-only",
           help="enterprise-safe profile: log-only dynamic checks for "
                "signed/VDI/EDR deployments (implies --log-only)",
           doc={"en": "enterprise-safe profile: log-only dynamic checks for signed/VDI/EDR deployments (implies `--log-only`)",
                "ko": "엔터프라이즈 안전 프로필: 서명/VDI/EDR 배포용 로그 전용 동적 검사 (`--log-only` 포함)",
                "ja": "エンタープライズ向けプロファイル: 署名/VDI/EDR 配備向けに動的チェックをログのみに (`--log-only` を含む)",
                "zh": "企业安全配置：面向签名/VDI/EDR 部署的动态检查仅记录日志（隐含 `--log-only`）"}),
    _entry("fake-sections", "fake_sections", "count", default=0, meta="N",
           pipeline="value",
           help="add N fake sections",
           doc={"en": "add N fake sections",
                "ko": "가짜 섹션 N개 추가",
                "ja": "偽セクションを N 個追加",
                "zh": "添加 N 个伪区段"}),
    _entry("guard", "guard", "flag", pipeline="flag",
           help="arm PAGE_GUARD + VEH on decoy, OEP and IAT pages",
           doc={"en": "arm `PAGE_GUARD` + VEH on decoy, OEP and IAT pages",
                "ko": "디코이·OEP·IAT 페이지에 `PAGE_GUARD` + VEH 설정",
                "ja": "デコイ・OEP・IAT ページに `PAGE_GUARD` + VEH を設定",
                "zh": "在诱饵、OEP 与 IAT 页面上设置 `PAGE_GUARD` + VEH"}),
    _entry("keep-crt", "keep_crt", "flag", pipeline="flag",
           help="keep CRT import descriptors",
           doc={"en": "keep CRT import descriptors",
                "ko": "CRT import 유지",
                "ja": "CRT インポート記述子を保持",
                "zh": "保留 CRT 导入描述符"}),
    _entry("scrub-delay", "scrub_delay", "flag", pipeline="flag",
           help="scrub delay-load descriptors",
           doc={"en": "scrub delay-load descriptors",
                "ko": "delay-load 서술자 정리",
                "ja": "delay-load 記述子を整理",
                "zh": "清理延迟加载描述符"}),
    _entry("analyze", "analyze", "flag", pipeline="flag", group="general",
           help="analyze the input before protecting",
           doc={"en": "analyze the input",
                "ko": "입력 분석",
                "ja": "入力を解析",
                "zh": "分析输入"}),
    _entry("verbose", "verbose", "flag", pipeline="flag", group="general",
           summary=False,
           help="echo every pipeline step",
           doc={"en": "echo every step",
                "ko": "단계별 출력",
                "ja": "各ステップを表示",
                "zh": "输出每步"}),
    _entry("dry-run", "dry_run", "flag", pipeline="flag", group="general",
           summary=False,
           help="print the resolved pipeline commands and JSON summary",
           doc={"en": "print commands and a JSON summary",
                "ko": "명령·JSON 요약 미리보기",
                "ja": "コマンドと JSON サマリを表示",
                "zh": "打印命令与 JSON 摘要"}),
]

HELP_ENTRY = dict(name="help", meta=None,
                  doc={"en": "show help", "ko": "도움말",
                       "ja": "ヘルプを表示", "zh": "显示帮助"})

LANGUAGES = ["en", "ko", "ja", "zh"]

README_TABLE_HEADERS = {
    "en": ("option", "meaning"),
    "ko": ("옵션", "의미"),
    "ja": ("オプション", "意味"),
    "zh": ("选项", "含义"),
}

README_FILES = {
    "en": "README.en.md",
    "ko": "README.md",
    "ja": "README.ja.md",
    "zh": "README.zh.md",
}


def option_label(spec):
    return "--" + spec["name"] + (" " + spec["meta"] if spec["meta"] else "")
