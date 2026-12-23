# Umbra

Umbra 保護ツールキット: Umbra 第一段階保護パイプラインを駆動するリリースコンソールフロントエンドと、ペイロードドロッパー。

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

`umbra.exe` は保護オプションを解析し、`tools\pipeline.py` をサブプロセスとして実行します。パイプラインは PE ツール群と `stub\` のフリースタンディングスタブを統括します。`dropper.exe` はペイロード実行ファイルを埋め込み、メモリにマップして子プロセスのイメージとして実行します。

## 構成

```
src\        C++ ソース: umbra CLI (main, options, pipeline, process)
            + dropper.cpp
stub\       フリースタンディング第一段階スタブのソース、build_stub.py、
            third-party\lzma
tools\      Python パイプラインと PE ツール (pipeline.py, umbra_post.py,
            make_payload.py, ...)
bench\      ベンチマーク (bench.py, charts.py)
build.py    Release ビルドドライバー
build\      出力 (umbra.exe, dropper.exe, stub\<arch>\stub.bin)
```

ひとつのプロジェクト、ひとつのビルド: `build.py` が同じツリーから全成果物を生成します。

## ビルド

Windows、MSVC (`cl`, `lib`)、Python 3 が必要です。

```
python build.py
```

`build.py` は MSVC 環境 (`vcvars64.bat` / `vcvars32.bat`) を取り込み、
Release (`cl /O2 /DNDEBUG`) ですべてをビルドします:

- `build\umbra.exe` - CLI (`src\*.cpp` から `dropper.cpp` を除く)
- `build\stub\x64\stub.bin` + `stub_meta.txt`
- `build\stub\x86\stub.bin` + `stub_meta.txt`
- `build\dropper.exe` - `tools\make_payload.py` が生成した ChaCha20 暗号化
  C 配列ペイロードを埋め込んだドロッパー (ペイロード: `build\umbra.exe`
  または `--payload PATH`)

オプション: `--clean`、`--payload PATH`、`--no-dropper`。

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

`--stub-entry` はスタブブロブ隣の `stub_meta.txt` の値を既定にします。`--stub-tls-entry` は `--allow-tls` を含み、対象に TLS ディレクトリがある場合のみチェーンします。

## パイプライン

`tools\pipeline.py` は `umbra.exe` と同じオプションを受け取り、単独でも使えます:

```
python tools\pipeline.py hello.exe out.exe --import-protect --decoys 8 --dry-run
```

ステージ:

1. `analyze` - `pefile`/`capstone` があれば API マニフェスト
   (`api_manifest.py`)、なければマシンのリージョンプロファイル
   (`region_check.py`)。
2. `private-iat` - `private_iat.py` (`private_iat_stub.cpp` または
   ビルド済み `build\private_iat_stub.obj` が必要)。
3. `inflate` - `inflate_sections.py`: スタブ注入、デコイセクション、NXIT
   インポート保護、NXRS リソース保護、CFG 再構築、IAT 分割。
4. `post` - `umbra_post.py`: LZMA 再エンコード、ガードスロット設定、NXIC
   整合性テーブル、偽セクション。

スタブの実行時設定はスタブスロット領域に書き込まれます: ビット 0 = 決定エンジンを強制 (既定、`--log-only` で解除)、ビット 1 = 韓国以外を拒否 (`--korean-gate`)。

## ドロッパー

`build\dropper.exe` はビルドごとに新しく生成される 256 ビット ChaCha20 キーとノンスで暗号化した C 配列ペイロードを保持します (`tools\make_payload.py` が `payload.h` を生成し、`src\dropper.cpp` が復号)。ペイロードを `%TEMP%` に書き込まずメモリにマップし、サスペンドした子プロセスのイメージとして実行して、その終了コードを返します。

## ベンチマーク

`docs\bench\BENCHMARKS.md` を参照: 生の数値は `results.csv`、グラフは
`runtime.svg` / `size.svg` (`bench\bench.py`、`bench\charts.py` で生成)。

## グラフ

![runtime](docs/bench/runtime.svg)
![size](docs/bench/size.svg)

## セキュリティと法的注意

- 教育および許可された研究・テスト専用です。所有しているか変更権限のあるバイナリにのみ使用してください。保証はなく、使用は自己責任です。
- 独立した保護レイヤーであり、サードパーティ製プロテクターエンジンのソース/バイナリ/ライセンス/ドキュメントを含みません。
- マルウェアや違法な目的には使用しないでください。

## ライセンス

MIT - [LICENSE](LICENSE) を参照。
