# Umbra

Umbra 보호 툴킷: Umbra 1단계 보호 파이프라인을 구동하는 릴리스 콘솔 프런트엔드와 페이로드 드로퍼.

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

`umbra.exe`는 보호 옵션을 해석하고 `tools\pipeline.py`를 서브프로세스로 실행합니다. 파이프라인은 PE 도구와 `stub\`의 프리스탠딩 스텁을 조율합니다. `dropper.exe`는 페이로드 실행 파일을 내장해 `%TEMP%`에 떨어뜨리고 실행합니다.

## 구성

```
src\        C++ 소스: umbra CLI (main, options, pipeline, process)
            + dropper.cpp
stub\       프리스탠딩 1단계 스텁 소스, build_stub.py,
            third-party\lzma
tools\      Python 파이프라인과 PE 도구 (pipeline.py, umbra_post.py,
            make_payload.py, ...)
api\        보호 웹 API (protect_api.py)
bench\      벤치마크 (bench.py, charts.py)
build.py    Release 빌드 드라이버
build\      출력 (umbra.exe, dropper.exe, stub\<arch>\stub.bin)
```

하나의 프로젝트, 하나의 빌드: `build.py`가 같은 트리에서 모든 산출물을 만듭니다.

## 빌드

Windows, MSVC(`cl`, `lib`), Python 3가 필요합니다.

```
python build.py
```

`build.py`는 MSVC 환경(`vcvars64.bat` / `vcvars32.bat`)을 불러온 뒤
Release(`cl /O2 /DNDEBUG`)로 모든 것을 빌드합니다:

- `build\umbra.exe` - CLI (`src\*.cpp` 중 `dropper.cpp` 제외)
- `build\stub\x64\stub.bin` + `stub_meta.txt`
- `build\stub\x86\stub.bin` + `stub_meta.txt`
- `build\dropper.exe` - `tools\make_payload.py`가 만든 XOR 인코딩 C 배열
  페이로드를 내장한 드로퍼 (페이로드: `build\umbra.exe` 또는 `--payload PATH`)

옵션: `--clean`, `--payload PATH`, `--no-dropper`.

## 사용법

```
umbra.exe input.exe output.exe [options]
```

| 옵션 | 의미 |
|---|---|
| `--import-protect` | import 테이블 보호 (NXIT) |
| `--resource-protect` / `--resource-tree` | 리소스 보호 / 전체 리소스 트리 보호 (NXRS) |
| `--private-iat` | 슬롯별 키를 쓰는 사설 IAT 생성 |
| `--lzma` | 디코이 섹션 페이로드 LZMA 압축 |
| `--decoys N` | 디코이 섹션 수 (기본 8) |
| `--seed HEX` | 32비트 시드 (기본 랜덤) |
| `--stub PATH` | 스텁 블롭 (기본 `build\stub\<arch>\stub.bin`) |
| `--stub-entry HEX` / `--stub-tls-entry HEX` | 스텁 / TLS 엔트리 오프셋 |
| `--cfg-policy POLICY` | 가드 CFG 정책: `remap`, `preserve`, `strict` |
| `--allow-tls` | TLS 콜백 체이닝 허용 |
| `--integrity` | NXIC 무결성 테이블 생성 |
| `--korean-gate` | 한국 밖에서 실행 거부 (지역 게이트) |
| `--fake-sections N` | 가짜 섹션 N개 추가 |
| `--guard` | 디코이 섹션에 `PAGE_GUARD` + VEH 설정 |
| `--keep-crt` / `--scrub-delay` | CRT import 유지 / delay-load 서술자 정리 |
| `--analyze` / `--verbose` / `--dry-run` | 입력 분석 / 단계별 출력 / 명령·JSON 요약 미리보기 |
| `--help` | 도움말 |

예:

```
umbra.exe hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
umbra.exe hello.exe hello_p.exe --import-protect --resource-protect --seed 89ABCDEF
umbra.exe bare64.exe bare_p.exe --import-protect --resource-protect
```

`--stub-entry`는 스텁 옆 `stub_meta.txt` 값을 기본으로 씁니다. `--stub-tls-entry`는 `--allow-tls`를 포함하며, 대상에 TLS 디렉터리가 있을 때만 체이닝합니다.

## 파이프라인

`tools\pipeline.py`는 `umbra.exe`와 같은 옵션을 받고 단독으로도 쓸 수 있습니다:

```
python tools\pipeline.py hello.exe out.exe --import-protect --decoys 8 --dry-run
```

단계:

1. `analyze` - `pefile`/`capstone`이 있으면 API 매니페스트
   (`api_manifest.py`), 없으면 머신 지역 프로파일(`region_check.py`).
2. `private-iat` - `private_iat.py` (`private_iat_stub.cpp` 또는 미리 빌드한
   `build\private_iat_stub.obj` 필요).
3. `inflate` - `inflate_sections.py`: 스텁 주입, 디코이 섹션, NXIT import
   보호, NXRS 리소스 보호, CFG 재구성, IAT 분리.
4. `post` - `umbra_post.py`: LZMA 재인코딩, 가드 슬롯 설정, NXIC 무결성
   테이블, 가짜 섹션.

스텁 런타임 설정은 스텁 슬롯 영역에 기록됩니다: 비트 0 = 결정 엔진 강제,
비트 1 = 한국 밖 거부(`--korean-gate`).

## 드로퍼

`build\dropper.exe`는 xorshift32(시드 `0x12345678`) 키스트림으로 XOR 암호화한
C 배열 페이로드를 담습니다(`tools\make_payload.py`가 `payload.h` 생성,
`src\dropper.cpp`가 디코드). `%TEMP%`에 쓰고 실행한 뒤 종료 코드를 반환합니다.

## API

`api\protect_api.py`는 표준 라이브러리만 쓰는 보호 웹 API입니다.

```
python api\protect_api.py [port]    # 기본 8077
```

| 엔드포인트 | 설명 |
|---|---|
| `GET /health` | 상태, `umbra.exe` 경로/존재 여부, 프로필 목록 |
| `GET /files?dir=...` | 파일 선택용 디렉터리 목록 |
| `POST /upload` | 파일 업로드 저장 (`X-File-Name` 헤더), `{"path": ...}` 반환 |
| `POST /protect` | 보호 작업 시작: `{"input", "output", "profile"}` -> `{"job": ...}` |
| `GET /job/<id>` | `running/done/error`, returncode, options, stdout, stderr |

프로필은 벤치마크와 같은 `light`, `medium`, `max`이고 `custom`은 `options`로
직접 지정합니다. `seed`, `args`, `korean_gate`도 받습니다.

```
curl -X POST http://127.0.0.1:8077/protect -H "Content-Type: application/json" ^
  -d "{\"input\":\"bench\\out\\strings64.light.exe\",\"output\":\"out\\protected.exe\",\"profile\":\"max\",\"seed\":\"1234ABCD\"}"
```

## 벤치마크

`docs\bench\BENCHMARKS.md` 참고: 원시 수치는 `results.csv`, 차트는
`runtime.svg` / `size.svg` (`bench\bench.py`, `bench\charts.py`로 생성).

## 차트

![runtime](docs/bench/runtime.svg)
![size](docs/bench/size.svg)

## 보안 및 법적 고지

- 교육 및 허가된 연구·테스트용입니다. 소유했거나 수정 권한이 있는 바이너리에만 사용하세요. 보증은 없으며 사용 책임은 사용자에게 있습니다.
- 독립적인 보호 계층으로, 제3자 프로텍터 엔진의 소스/바이너리/라이선스/문서를 포함하지 않습니다.
- 악성코드나 불법적인 목적으로 사용하지 마세요.

## 라이선스

MIT - [LICENSE](LICENSE) 참조.
