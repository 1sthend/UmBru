# Umbra

Umbra 保護ツールキット: Umbra 第一段階保護パイプラインを駆動するリリースコンソールフロントエンドと、ペイロードドロッパー。

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

`umbra.exe` は保護オプションを解析し、`tools\pipeline.py` をサブプロセスとして実行します。パイプラインは PE ツール群と `stub\` のフリースタンディングスタブを統括します。`dropper.exe` はペイロード実行ファイルを埋め込み、`%TEMP%` に展開して実行します。

## 構成

```
src\        C++ ソース: umbra CLI (main, options, pipeline, process)
            + dropper.cpp
stub\       フリースタンディング第一段階スタブのソース、build_stub.py、
            third-party\lzma
tools\      Python パイプラインと PE ツール (pipeline.py, umbra_post.py,
            make_payload.py, ...)
api\        保護 Web API (protect_api.py)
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
- `build\dropper.exe` - `tools\make_payload.py` が生成した XOR エンコード
  C 配列ペイロードを埋め込んだドロッパー (ペイロード: `build\umbra.exe`
  または `--payload PATH`)

オプション: `--clean`、`--payload PATH`、`--no-dropper`。

## 使い方

```
umbra.exe input.exe output.exe [options]
```

| オプション | 意味 |
|---|---|
| `--import-protect` | インポートテーブルを保護 (NXIT) |
| `--resource-protect` / `--resource-tree` | リソース / リソースツリー全体を保護 (NXRS) |
| `--private-iat` | スロットごとのキーを持つプライベート IAT を構築 |
| `--lzma` | デコイセクションのペイロードを LZMA 圧縮 |
| `--decoys N` | デコイセクション数 (既定 8) |
| `--seed HEX` | 32 ビットシード (既定はランダム) |
| `--stub PATH` | スタブブロブ (既定 `build\stub\<arch>\stub.bin`) |
| `--stub-entry HEX` / `--stub-tls-entry HEX` | スタブ / TLS エントリオフセット |
| `--cfg-policy POLICY` | ガード CFG ポリシー: `remap`、`preserve`、`strict` |
| `--allow-tls` | TLS コールバックチェーンを許可 |
| `--integrity` | NXIC 整合性テーブルを構築 |
| `--korean-gate` | 韓国以外での実行を拒否 (リージョンゲート) |
| `--fake-sections N` | 偽セクションを N 個追加 |
| `--guard` | デコイセクションに `PAGE_GUARD` + VEH を設定 |
| `--keep-crt` / `--scrub-delay` | CRT インポート記述子を保持 / delay-load 記述子を整理 |
| `--analyze` / `--verbose` / `--dry-run` | 入力を解析 / 各ステップを表示 / コマンドと JSON サマリを表示 |
| `--help` | ヘルプを表示 |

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

スタブの実行時設定はスタブスロット領域に書き込まれます: ビット 0 = 決定エンジンを強制、ビット 1 = 韓国以外を拒否 (`--korean-gate`)。

## ドロッパー

`build\dropper.exe` は xorshift32 (シード `0x12345678`) キーストリームで XOR 暗号化した C 配列ペイロードを保持します (`tools\make_payload.py` が `payload.h` を生成し、`src\dropper.cpp` がデコード)。ペイロードを `%TEMP%` に書き込み、実行して待機し、終了コードを返します。

## API

`api\protect_api.py` は標準ライブラリのみを使う保護 Web API です。

```
python api\protect_api.py [port]    # 既定 8077
```

| エンドポイント | 説明 |
|---|---|
| `GET /health` | 状態、`umbra.exe` のパス/有無、プロファイル一覧 |
| `GET /files?dir=...` | ファイル選択用のディレクトリ一覧 |
| `POST /upload` | アップロードを保存 (`X-File-Name` ヘッダー)、`{"path": ...}` を返す |
| `POST /protect` | 保護ジョブ開始: `{"input", "output", "profile"}` -> `{"job": ...}` |
| `GET /job/<id>` | `running/done/error`、returncode、options、stdout、stderr |

プロファイルはベンチマークと同じ `light`、`medium`、`max` で、`custom` は `options` で直接指定します。`seed`、`args`、`korean_gate` も受け付けます。

```
curl -X POST http://127.0.0.1:8077/protect -H "Content-Type: application/json" ^
  -d "{\"input\":\"bench\\out\\strings64.light.exe\",\"output\":\"out\\protected.exe\",\"profile\":\"max\",\"seed\":\"1234ABCD\"}"
```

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
