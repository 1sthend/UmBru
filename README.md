# Umbra

Umbra 보호 툴킷: Umbra 1단계 보호 파이프라인을 구동하는 릴리스 콘솔 프런트엔드와 페이로드 드로퍼.

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

`umbra.exe`는 보호 옵션을 해석하고 `tools\pipeline.py`를 서브프로세스로 실행합니다. 파이프라인은 PE 도구와 `stub\`의 프리스탠딩 스텁을 조율합니다. `dropper.exe`는 페이로드 실행 파일을 내장해 메모리에 매핑한 뒤 자식 프로세스 이미지로 실행합니다.

## 구성

```
src\        C++ 소스: umbra CLI (main, options, pipeline, process)
            + dropper.cpp
stub\       프리스탠딩 1단계 스텁 소스, build_stub.py,
            third-party\lzma
tools\      Python 파이프라인과 PE 도구 (pipeline.py, umbra_post.py,
            make_payload.py, ...)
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
- `build\dropper.exe` - `tools\make_payload.py`가 만든 ChaCha20 암호화 C 배열
  페이로드를 내장한 드로퍼 (페이로드: `build\umbra.exe` 또는 `--payload PATH`)

옵션: `--clean`, `--payload PATH`, `--no-dropper`.

## 사용법

```
umbra.exe input.exe output.exe [options]
```

<!-- options:begin -->
| 옵션 | 의미 |
|---|---|
| `--import-protect` | import 테이블 보호 (NXIT) |
| `--resource-protect` | 리소스 보호 (NXRS) |
| `--resource-tree` | 전체 리소스 트리 보호 (NXRS, --resource-protect 포함) |
| `--private-iat` | 슬롯별 키를 쓰는 사설 IAT 생성 |
| `--lzma` | 디코이 섹션 페이로드 LZMA 압축 |
| `--decoys N` | 디코이 섹션 수 (기본 8) |
| `--seed HEX` | 마스터 키, 16진수 1..64자리 (기본 랜덤) |
| `--stub PATH` | 스텁 블롭 (기본 `build\stub\<arch>\stub.bin`) |
| `--stub-entry HEX` | 스텁 엔트리 오프셋 |
| `--stub-tls-entry HEX` | TLS 엔트리 오프셋 (--allow-tls 포함) |
| `--stub-config HEX` | 스텁 설정 비트 (bit0 = 강제, bit1 = 지역 게이트, bit2 = NXIC 필수, bit3 = 가드 필수) |
| `--cfg-policy POLICY` | 가드 CFG 정책: `remap`, `preserve`, `strict` |
| `--allow-tls` | TLS 콜백 체이닝 허용 |
| `--integrity` | NXIC 무결성 테이블 생성 |
| `--korean-gate` | 한국 밖에서 실행 거부 (지역 게이트) |
| `--log-only` | 동적 검사를 로그 전용으로 유지 (기본값: 강제) |
| `--enterprise` | 엔터프라이즈 안전 프로필: 서명/VDI/EDR 배포용 로그 전용 동적 검사 (`--log-only` 포함) |
| `--fake-sections N` | 가짜 섹션 N개 추가 |
| `--guard` | 디코이·OEP·IAT 페이지에 `PAGE_GUARD` + VEH 설정 |
| `--keep-crt` | CRT import 유지 |
| `--scrub-delay` | delay-load 서술자 정리 |
| `--analyze` | 입력 분석 |
| `--verbose` | 단계별 출력 |
| `--dry-run` | 명령·JSON 요약 미리보기 |
| `--help` | 도움말 |
<!-- options:end -->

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

스텁 런타임 설정은 스텁 슬롯 영역에 기록됩니다: 비트 0 = 결정 엔진 강제 (기본값, `--log-only`로 해제), 비트 1 = 한국 밖 거부(`--korean-gate`).

## 드로퍼

`build\dropper.exe`는 빌드마다 새로 생성되는 256비트 ChaCha20 키와 논스로
암호화한 C 배열 페이로드를 담습니다(`tools\make_payload.py`가 `payload.h` 생성,
`src\dropper.cpp`가 복호화). `%TEMP%`에 쓰지 않고 메모리에 매핑한 뒤 서스펜드된
자식 프로세스의 이미지로 실행하고, 그 종료 코드를 반환합니다.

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
