# Umbra

Windows x64/x86 PE イメージ向けの第一段階保護レイヤー。外側プロテクターのシェルの内側で動作し、元のエントリポイントに制御が渡るまでの区間を強化します。

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

Umbra は、すでに保護された PE イメージに注入される第一段階保護レイヤーです。外側プロテクターが展開と仮想化・ライセンス処理を終えた後でも、元のアプリケーションが実行されるまでは攻撃面が残ります。Umbra はその区間で import とリソースを隠し、デコイセクションと整合性チェックを配置し、デバッガー・VM・フッキングの痕跡を重み付きスコアとして集約して対応レベルを決定します。コード仮想化やライセンス管理は行わず、外側プロテクターを置き換えるものでもありません。MIT ライセンスです。

## スコープ

Umbra が担当すること:

- PE import テーブルの隠蔽 (NXIT) とリソースリーフの保護 (NXRS)
- スロットごとのキーを持つプライベート IAT
- HMAC-SHA256 ベースの整合性テーブル (NXIC)
- ユーザーモードの anti-debug、anti-VM/OEM、anti-hook シグナル収集
- `PAGE_GUARD` + VEH による遅延復号とダンプ耐性
- ファミリー上限とヒステリシスを持つ重み付き決定エンジン
- 任意の韓国リージョンゲート

Umbra が担当しないこと:

- コード仮想化、イメージ全体の暗号化、ライセンス・アクティベーション管理
- ブートモードや OS の正規性チェックといったシステムレベルの検査
- 外側プロテクターのパッキング・仮想化・ライセンス機能の代替

この分担は意図的です。Umbra は外側プロテクターの内側レイヤーとして設計されており、「外側スタブが先に展開され、次に Umbra が実行され、最後に元のエントリポイントへ」という順序契約を守ります。

## アーキテクチャ

レイヤー配置:

```
[外側プロテクターシェル]  パッキング · 仮想化 · ライセンス   (外側レイヤー)
    +-- [Umbra 第一段階レイヤー]                                <- 本プロジェクト
    |     エントリスタブ -> 第一段階 -> 拡張レイヤー -> 決定エンジン -> OEP
    +-- [元のアプリケーション]
```

実行フロー:

```
loader
  |
  +-- TLS callback: stub_tls_entry
  |     イメージ/スタブ探索 -> スロットブロック復号 -> MAC 検証
  |     -> 第一段階 (イメージにつき 1 回)
  |          デコイセクション -> NXIT import -> NXRS リソース
  |     -> TLS インデックス復元 -> 元のコールバックへチェーン
  |
  +-- entry point: stub_entry
        イメージ/スタブ探索 -> 第一段階 (未実行なら実行)
        -> 拡張レイヤー
             NXIC 整合性のアーム
             anti-debug | anti-VM/OEM | anti-hook
             リージョンゲート (任意)
        -> 重み付き決定エンジン
             ファミリー上限 -> バンド -> ヒステリシス -> 決定レコード
        -> チェックポイントスレッド (3 秒周期で検査を継続)
        -> ガードのアーム (任意) -> OEP ハンドオフ
                                  -> 元のエントリポイント
```

### エントリスタブとスロットブロック

スタブは `stub\` のフリースタンディングコードで、CRT も静的初期化も持たず、位置非依存で動作します。TLS コールバック (`stub_tls_entry`) とイメージエントリポイント (`stub_entry`) の両方から実行されます。

`stub_entry` の後方 `0x3F4..0x45F` に 26 ワードのスロットブロックがあります。OEP は平文ではなくマスクされた差分 (`delta ^ mask`) と別個の HMAC タグとして保存されるため、ファイル内にも復号後のスタックコピーにも元のエントリポイントは現れません。ブロック全体は ChaCha20 キーストリームと XOR され、HMAC-SHA256 で認証されます。MAC が一致しない場合、`fail_closed()` が `ExitProcess(0xC0000001)` で終了します。

### 第一段階: NXIT、NXRS、NXIC

第一段階はイメージにつき一度だけ実行されます。

- **NXIT (import 保護)** - DLL/関数名をハッシュに置き換え、レコードごとのキー `HMAC-SHA256(table key, "NXIT-REC" || index)` でフィールドをラップし、DLL 名プールをテーブルキーで暗号化します。元の import ディスクリプタと名前は除去され、IAT リロケーションも整理されます。スタブはモジュールをハッシュで探し、必要なら暗号化プールからロードして、名前ハッシュまたは ordinal で関数を解決します。
- **NXRS (リソース保護)** - リソースツリーはそのままに、リーフデータだけをその場で暗号化します。スタブは実行時に type/name/lang で実際のリソースエントリを探し、リーフごとのキーで復号して元の保護属性を復元します。
- **NXIC (整合性)** - 76 バイトのヘッダー (magic、version、count、key、ヘッダー自己ハッシュ) と 40 バイトのレコード (rva、size、HMAC-SHA256 タグ) で構成されます。すべての比較は定数時間で、ゼロ埋めされたヘッダーや改変されたバージョン・件数・キーは空テーブルとして黙認されず拒否されます。

セクション暗号化には ChaCha20、圧縮デコイには LZMA を使用します。キーはスロットキーからドメイン分離して導出され、シード自体はイメージに保存されません。

### 拡張レイヤー

エントリポイントで実行され、次を組み合わせます。

- **anti-debug** - PEB/ヒープフラグ、ハードウェアブレークポイント (DRx)、デバッグオブジェクト、ウィンドウ・プロセス・スレッド・ハンドルスキャン、タイミング。CLR/JIT スレッドは除外します。起動時は低コストの検査のみを行い、重いスキャンはチェックポイントスレッドに任せます。
- **anti-VM/OEM** - CPUID のハイパーバイザー痕跡、ファームウェア/ACPI、レジストリ、サービス、サンドボックス DLL、MAC OUI、ディスク/GPU、ハードウェアサイズ、稼働時間、ユーザー操作、画面構成の 11 ファミリー。VDI や企業 VM はホワイトリストで除外し、署名済み EDR モジュールは anti-hook で信頼します。
- **anti-hook** - IAT/EAT の範囲と所有モジュールの検証、ntdll の SSN・プロローグ比較、新しい ntdll マッピングとの比較、プライベートモジュール検出。起動時は高速マスクのみ、チェックポイントではローテーションする深層マスクを実行します。
- **リージョンゲート (任意)** - レジストリのロケール・タイムゾーン、インストール言語、ユーザー操作の証拠をスコア化します。44 点満点でしきい値 15、レコードが有効かつ韓国でない場合にのみ `0xC0000003` で拒否します。

### ガードサブシステム

`--guard` を指定すると、最大 3 領域 (デコイ範囲、OEP ページ、IAT ページ) を `PAGE_GUARD | PAGE_READONLY` でアームします。VEH が最初のフォールトを捕捉してページを遅延復号し、アクセス意図に応じて RW または RX として公開した後、トラップフラグで状態を追跡します。W^X 規則、ページ単位のロック、静止確認後の再暗号化が適用され、VEH 自身のチェーン接続状態とハンドラーバイトのハッシュも検証されます。スタブ外で発生したフォールトとハードウェアブレークポイントは anti-debug シグナルとして渡されます。

### 決定エンジンとチェックポイントスレッド

決定エンジンは `de_signal {family, id, weight, flags}` を入力とし、`(family, id)` ごとの最大重みのみを保持し、ファミリー上限 (anti-debug 8、anti-VM 8、anti-hook 3、integrity 10) を適用して合計します。`LOG` は 4 点、`DEGRADE` は 2 ファミリー以上で 12 点、`TERMINATE` は 2 ファミリー以上で 20 点から始まり、ハードシグナル・敵対フラグ・整合性の寄与がない場合は `TERMINATE` を `DEGRADE` に下げます。エスカレーションは DEGRADE が 2 サンプル、TERMINATE が 4 サンプル、デエスカレーションは 3 サンプルの離脱条件を必要とします。ログ専用モードでは適用レベルが `LOG` に固定されます。

チェックポイントスレッドは 200 ms 後に最初のパスを実行し、3 秒ごとに整合性・anti-debug・ローテーションする anti-hook 検査を再実行します。強制モードで適用レベルが `TERMINATE` になると `0xC0000002` で終了します。

### OEP ハンドオフ

拡張レイヤーが終わると、スタブはタグ検証済みのスロット差分から OEP を再構成し、必要ならガードをアームし、復号済みスロットコピーを消去して元のエントリポイントへジャンプします。OEP が戻ってもローダーには戻りません。

## 技法マトリックス

| モジュール | 内容 | 対応する対象 |
|---|---|---|
| NXIT (import 保護) | DLL/関数名をハッシュ化し、レコードごとのキーと暗号化 DLL 名プールを使用。import ディスクリプタを消去し IAT リロケーションを除去 | 静的な import 再構成、IAT ベースの分析 |
| NXRS (リソース保護) | リソースツリーを維持したままリーフペイロードをその場で暗号化。スタブが type/name/lang でライブエントリを探して復号 | リソース抽出ツール |
| プライベート IAT | `.piat` セクションにスロットごとのキーで IAT を再構成 | IAT フッキング・書き換え |
| NXIC (整合性) | 領域ごとの HMAC-SHA256 タグとヘッダー自己ハッシュ、定数時間比較 | パッチ、改変、ダンプされたセクション |
| anti-debug | PEB/ヒープフラグ、DRx、デバッグオブジェクト、ウィンドウ・プロセス・スレッド・ハンドルスキャン、タイミング。CLR/JIT スレッド除外 | ユーザーモードデバッガー、ダンパー、計測ツール |
| anti-VM/OEM | CPUID、ファームウェア、レジストリ、サービス、サンドボックス DLL、MAC、ディスク/GPU、ハードウェアサイズ、稼働時間、操作、画面の 11 ファミリー。VDI ホワイトリスト | VM・サンドボックス分析 |
| anti-hook | IAT/EAT 範囲、SSN、プロローグ、新しい ntdll マッピング、プライベートモジュール、ローテーション深層スキャン。署名済み EDR を許可 | API フッキング、インラインパッチ |
| ガード + VEH | デコイ・OEP・IAT ページに `PAGE_GUARD`、遅延復号、W^X、再アーム、VEH 整合性検証 | メモリダンプ、ブレークポイント、ページ検査 |
| TLS チェーン | 最初の TLS コールバックをスタブに置き換え、TLS インデックスを復元して元のコールバックへチェーン | TLS ベースの回避 |
| LZMA | デコイセクションペイロードを圧縮 | 静的シグネチャ・エントロピースキャン |
| PCS スケジューラ | ポアソン間隔、シャッフル、デコイ検査の挿入 | 検査順序のフィンガープリンティング |
| 決定エンジン | ファミリー上限、バンド、最小ファミリー数、ヒステリシス、ハードフロア | 単一シグナルによる誤検知と低速な回避 |
| リージョンゲート | レジストリ・ロケール・タイムゾーン・ユーザー操作の重み付きスコア。44 点満点でしきい値 15 | 域外実行 (任意) |
| 偽セクション | N 個の偽セクションを追加 | 静的なセクション分析 |

## ベンチマーク

測定環境と生の数値は `docs\bench\BENCHMARKS.md` と `docs\bench\results.csv` にあります。5 つの Windows ターゲット (Sysinternals の strings64/handle64/procdump64、.NET hello-world、最小 Win32 GUI) に light/medium/max プロファイルを適用し、すべて `--seed 1234ABCD`、ランタイムは 5 回の中央値です。

| プロファイル | オプション |
|---|---|
| light | `--decoys 2` |
| medium | `--import-protect --resource-protect --decoys 4` |
| max | `--import-protect --resource-protect --integrity --guard --lzma --fake-sections 2 --decoys 8` |

### ランタイム

![runtime](docs/bench/runtime.svg)

| ターゲット | 基準 ms | light | medium | max |
|---|---|---|---|---|
| strings64 | 45.7 | 429.2 (+840%) | 327.2 (+616%) | 295.3 (+546%) |
| handle64 | 24.4 | 326.6 (+1236%) | 258.3 (+957%) | 366.5 (+1399%) |
| procdump64 | 38.8 | 4544.0 (+11609%) | 4626.0 (+11820%) | 4456.6 (+11384%) |
| hello_net | 69.7 | 76.1 (+9%) | 94.3 (+35%) | 63.8 (-8%) |
| gui_probe | 24.5 | 260.2 (+962%) | 268.1 (+994%) | 292.4 (+1093%) |

### サイズ

![size](docs/bench/size.svg)

| ターゲット | 基準 B | light | medium | max |
|---|---|---|---|---|
| strings64 | 478088 | 581632 (+21.7%) | 579584 (+21.2%) | 581632 (+21.7%) |
| handle64 | 416144 | 519680 (+24.9%) | 532480 (+28.0%) | 552448 (+32.8%) |
| procdump64 | 743752 | 848896 (+14.1%) | 848384 (+14.1%) | 850432 (+14.3%) |
| hello_net | 3584 | 94720 (+2542.9%) | 103936 (+2800.0%) | 123904 (+3357.1%) |
| gui_probe | 98816 | 202240 (+104.7%) | 208384 (+110.9%) | 210432 (+113.0%) |

保護の適用自体はターゲットとプロファイルにより 240.6〜758.7 ms かかりました。短い実行では固定のスタブ起動コストが支配的なため、相対オーバーヘッドは最も速いターゲットで大きく現れます。保護された `procdump64` は基準 (-1) と異なる終了コード 3221226505 を返しました。

### スタブ起動コスト

`docs\bench\STARTUP.md` のプロファイル (短い CLI ペイロード、`/DUMBRA_PROFILE` ビルド、5 回の中央値、TSC サイクル):

| 測定 | 値 | 出典 |
|---|---|---|
| 基準 hello.exe | 8.66 ms | `docs\bench\STARTUP.md` |
| 保護版、起動コスト最適化前 | 83.67 ms (基準 9.36 ms) | `MERGE_NOTES3.md` |
| 保護版、現在 | 27.76 ms | `docs\bench\STARTUP.md` |

現在の拡張レイヤーコストは 62,514,528 サイクル (2.30 GHz で約 27.2 ms) で、最適化前は 202,258,465 サイクル (約 88.1 ms) でした。現在のプロファイルでは anti-VM が拡張レイヤーの 95.7%、anti-hook が 2.4%、`ah_iat` が 0.8% を占め、残りはモジュール/SSN 検査、anti-debug、整合性です。

## 研究参考

設計は以下の主題の分析文書に基づいています。

- **階層型プロテクター設計** - 外側シェルと内側レイヤーの責務分離、PE ヘッダー・例外処理・仮想メモリとの相互作用、両レイヤーが同時に有効なときの順序契約。
- **Windows anti-debug リファレンス** - PEB/TEB、`NtQueryInformationProcess`、デバッグオブジェクト、DRx、ハンドルテーブル、タイミング、.NET ランタイム検査と各回避手法。
- **anti-analysis 研究の整理** - anti-VM/サンドボックスのヒューリスティック、anti-dump・自己防御、カーネルモードの制約 (PatchGuard、HVCI、CET)、回避耐性。
- **PE/パッカー内部構造** - import/export/resource/TLS/CFG/load-config の書き換え、セクション注入、リベースと IAT の相互作用。
- **ランタイム仮説の検証記録** - ローダーの動作、IAT/リベース相互作用、SEH/unwind、x86/x64 の差異に関する実験と結果。
- **重み付き対応エンジンの設計** - ファミリー上限、最小独立ファミリー数、バンドとヒステリシス。
- **ハードニングチェックリストとリスク台帳** - 優先順位付けとリリース準備。

## ビルド

必要条件: Windows、MSVC (`cl`、`lib`)、Python 3。

```
python build.py
```

`build.py` は MSVC 環境 (`vcvars64.bat` / `vcvars32.bat`) を取り込んでから、Release (`cl /O2 /DNDEBUG`) で以下をビルドします。

- `build\umbra.exe` - CLI (`src\*.cpp` から `dropper.cpp` を除く)
- `build\stub\x64\stub.bin` + `stub_meta.txt`
- `build\stub\x86\stub.bin` + `stub_meta.txt`
- `build\dropper.exe` - ペイロードを埋め込んだドロッパー (既定: `build\umbra.exe`)

オプション: `--clean`、`--payload PATH`、`--no-dropper`。

検証:

```
python tests\stub_selftest.py
python tests\oep_dump_test.py
```

`stub_selftest.py` はフィクスチャを light/medium/max プロファイルで保護・実行し、anti-VM、anti-debug/CLR、決定エンジンのハーネスをコンパイルします。`oep_dump_test.py` は `--guard` の有無で OEP でダンプし、デコイ平文が残るか、ガードページがすべて `PAGE_GUARD` 状態かを確認します。詳細は `docs\STUB_DESIGN.md` にあります。

## GUI

`gui\umbra_gui.pro` は `build\umbra.exe` を包む Qt Widgets フロントエンドをビルドする:

```
cd gui
qmake umbra_gui.pro
nmake
build\umbra_gui.exe
```

すべての CLI オプションをコントロールとして使える(フラグ、デコイ/偽セクション数、シード、スタブパス、CFG ポリシー、追加引数)。ログビューは CLI の stdout/stderr を取り込み、Run/Cancel でジョブを制御する。CLI パススルーはそのまま使える:

```
build\umbra_gui.exe --cli hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
```

ウィンドウと実行ファイルのアイコンは `gui\umbra.ico` で、`python gui\make_icon.py` により生成する(Pillow が必要)。

## 使い方

```
umbra.exe input.exe output.exe [options]
```

<!-- options:begin -->
| オプション | 意味 |
|---|---|
| `--import-protect` | インポートテーブルを保護 (NXIT) |
| `--resource-protect` | リソースを保護 (NXRS) |
| `--resource-tree` | リソースツリー全体を保護 (NXRS、--resource-protect を含む) |
| `--private-iat` | スロットごとのキーを持つプライベート IAT を構築 |
| `--lzma` | デコイセクションのペイロードを LZMA 圧縮 |
| `--decoys N` | デコイセクション数 (既定 8) |
| `--seed HEX` | マスターキー、16 進 1..64 桁 (既定はランダム) |
| `--stub PATH` | スタブブロブ (既定 `build\stub\<arch>\stub.bin`) |
| `--stub-entry HEX` | スタブエントリオフセット |
| `--stub-tls-entry HEX` | TLS エントリオフセット (--allow-tls を含む) |
| `--stub-config HEX` | スタブ設定ビット (bit0 = 強制、bit1 = リージョンゲート、bit2 = NXIC 必須、bit3 = ガード必須) |
| `--cfg-policy POLICY` | ガード CFG ポリシー: `remap`、`preserve`、`strict` |
| `--allow-tls` | TLS コールバックチェーンを許可 |
| `--integrity` | NXIC 整合性テーブルを構築 |
| `--korean-gate` | 韓国以外での実行を拒否 (リージョンゲート) |
| `--log-only` | 動的チェックをログのみに維持 (既定: 強制) |
| `--enterprise` | エンタープライズ向けプロファイル: 署名/VDI/EDR 配備向けに動的チェックをログのみに (`--log-only` を含む) |
| `--fake-sections N` | 偽セクションを N 個追加 |
| `--guard` | デコイ・OEP・IAT ページに `PAGE_GUARD` + VEH を設定 |
| `--keep-crt` | CRT インポート記述子を保持 |
| `--scrub-delay` | delay-load 記述子を整理 |
| `--analyze` | 入力を解析 |
| `--verbose` | 各ステップを表示 |
| `--dry-run` | コマンドと JSON サマリを表示 |
| `--help` | ヘルプを表示 |
<!-- options:end -->

例:

```
umbra.exe hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
umbra.exe hello.exe hello_p.exe --import-protect --resource-protect --seed 89ABCDEF
umbra.exe bare64.exe bare_p.exe --import-protect --resource-protect
```

`--stub-entry` はスタブブロブ隣の `stub_meta.txt` の値を既定にします。`--stub-tls-entry` は `--allow-tls` を含み、ターゲットに TLS ディレクトリがある場合のみチェーンします。`--stub-config` ビットはスタブスロット領域に書き込まれます: bit0 = 決定エンジンの強制、bit1 = リージョンゲート、bit2 = NXIC 必須、bit3 = ガード必須。`--enterprise` は `--log-only` を含み、署名済み/VDI/EDR 配備での誤検知終了を防ぎます。

## パイプライン

`tools\pipeline.py` は `umbra.exe` と同じオプションを受け取り、単独でも使用できます。

```
python tools\pipeline.py hello.exe out.exe --import-protect --decoys 8 --dry-run
```

ステージ:

1. `analyze` - `pefile`/`capstone` があれば API マニフェスト (`api_manifest.py`)、なければマシンのリージョンプロファイル (`region_check.py`)。
2. `private-iat` - `private_iat.py` (`private_iat_stub.cpp` またはビルド済み `build\private_iat_stub.obj` が必要)。
3. `inflate` - `inflate_sections.py`: スタブ注入、デコイセクション、NXIT import 保護、NXRS リソース保護、CFG 再構築、IAT 分割、TLS 書き換え。
4. `post` - `umbra_post.py`: LZMA 再エンコード、ガードスロットのアーム、NXIC 整合性テーブル、偽セクション。

## ドロッパー

`build\dropper.exe` は、ビルドごとに新しく生成される 256 ビット ChaCha20 キーとナンスで暗号化した C 配列ペイロードを保持します (`tools\make_payload.py` が `payload.h` を生成し、`src\dropper.cpp` が復号)。`%TEMP%` に書き込まずメモリにマップし、サスペンドした子プロセスのイメージとして実行して、その終了コードを返します。

## 構成

```
src\        C++ ソース: umbra CLI (main, options, pipeline, process) + dropper.cpp
stub\       フリースタンディング第一段階スタブのソース、build_stub.py、third-party\lzma
tools\      Python パイプラインと PE ツール (pipeline.py、umbra_post.py、...)
bench\      ベンチマーク (bench.py、charts.py、profile_startup.py)
tests\      セルフテストとフィクスチャ
docs\       設計・ツール・ベンチマーク文書
build.py    Release ビルドドライバー
build\      出力 (umbra.exe、dropper.exe、stub\<arch>\stub.bin)
```

ひとつのプロジェクト、ひとつのビルド: `build.py` が同じツリーから全成果物を生成します。

## API

本リポジトリが提供するインターフェースは、ローカル CLI (`umbra.exe`) とローカル Python パイプライン (`tools\pipeline.py`) のみです。ネットワーク API、サーバー、ホスティングサービスは含まれません。両インターフェースは同じオプション集合を受け付け、`--dry-run` で実行計画と JSON サマリーを事前に確認できます。

## セキュリティと法的注意

- 教育および許可された研究・テスト専用です。所有しているか変更権限のあるバイナリにのみ使用してください。保証はなく、使用は自己責任です。
- 外側プロテクターを置き換えるものではない独立した保護レイヤーです。サードパーティ製プロテクターエンジンのソース・バイナリ・ライセンス・ドキュメントを含みません。
- コード仮想化や完全な保護を提供するとは主張しません。決定エンジンの判定はヒューリスティックであり、誤検知と見逃しがあり得ます。
- マルウェアや違法な目的には使用しないでください。

## ライセンス

MIT - [LICENSE](LICENSE) を参照。
