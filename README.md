# Umbra

Windows x64/x86 PE 이미지를 위한 1단계 보호 레이어. 외부 프로텍터 셸 안쪽에서 동작하며, 원본 엔트리 포인트로 제어가 넘어가기 전 구간을 강화합니다.

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [中文](README.zh.md)

Umbra는 이미 보호된 PE 이미지에 주입되는 1단계 보호 레이어입니다. 외부 프로텍터가 압축 해제와 VM·라이선스 처리를 마친 뒤에도 원본 애플리케이션이 실행되기 전에는 공격 표면이 남습니다. Umbra는 그 구간에서 import와 리소스를 숨기고, 디코이 섹션과 무결성 검사를 배치하고, 디버거·VM·후킹 흔적을 가중 점수로 모아 대응 수준을 결정합니다. 코드 가상화나 라이선스 관리는 하지 않으며 외부 프로텍터를 대체하지 않습니다. MIT 라이선스입니다.

## 범위

Umbra가 담당하는 것:

- PE import 테이블 은닉(NXIT)과 리소스 리프 보호(NXRS)
- 슬롯별 키를 쓰는 사설 IAT
- HMAC-SHA256 기반 무결성 테이블(NXIC)
- 사용자 모드 anti-debug, anti-VM/OEM, anti-hook 신호 수집
- `PAGE_GUARD` + VEH 기반 지연 복호화와 덤프 저항
- 계열별 상한과 히스테리시스를 갖는 가중 결정 엔진
- 선택적 한국 지역 게이트

Umbra가 담당하지 않는 것:

- 코드 가상화, 전체 PE 암호화, 라이선스·정품 인증 관리
- 부팅 모드나 OS 정품 상태 같은 시스템 수준 검사
- 외부 프로텍터의 압축·VM·라이선스 기능 대체

이 구분은 의도적입니다. Umbra는 외부 프로텍터의 내부 레이어로 설계되었고, "외부 스텁이 먼저 풀린 뒤 Umbra가 실행되고, 그다음 원본 엔트리 포인트로 넘어간다"는 순서 계약을 지킵니다.

## 아키텍처

레이어 배치:

```
[외부 프로텍터 셸]   압축 · VM · 라이선스          (외부 계층)
    +-- [Umbra 1단계 레이어]                        <- 이 프로젝트
    |     엔트리 스텁 -> 1단계 -> 확장 레이어 -> 결정 엔진 -> OEP
    +-- [원본 애플리케이션]
```

실행 흐름:

```
loader
  |
  +-- TLS callback: stub_tls_entry
  |     이미지/스텁 탐색 -> 슬롯 블록 복호화 -> MAC 검증
  |     -> 1단계 (이미지당 1회)
  |          디코이 섹션 -> NXIT import -> NXRS 리소스
  |     -> TLS 인덱스 복원 -> 원래 콜백으로 연결
  |
  +-- entry point: stub_entry
        이미지/스텁 탐색 -> 1단계 (아직이면 실행)
        -> 확장 레이어
             NXIC 무결성 무장
             anti-debug | anti-VM/OEM | anti-hook
             지역 게이트 (옵션)
        -> 가중 결정 엔진
             계열 상한 -> 밴드 -> 히스테리시스 -> 결정 레코드
        -> 체크포인트 스레드 (3초 주기로 계속 검사)
        -> 가드 무장 (옵션) -> OEP 핸드오프
                                 -> 원본 엔트리 포인트
```

### 엔트리 스텁과 슬롯 블록

스텁은 `stub\`의 프리스탠딩 코드로, CRT도 정적 초기화도 없으며 위치 독립적으로 동작합니다. TLS 콜백(`stub_tls_entry`)과 이미지 엔트리 포인트(`stub_entry`) 양쪽에서 실행됩니다.

`stub_entry` 뒤 `0x3F4..0x45F`에는 26워드 슬롯 블록이 있습니다. OEP는 평문이 아니라 마스킹된 델타(`delta ^ mask`)와 별도의 HMAC 태그로 저장되므로, 파일에도, 디코딩된 스택 사본에도 원래 엔트리 포인트가 나타나지 않습니다. 블록 전체는 ChaCha20 키스트림과 XOR되고 HMAC-SHA256으로 인증됩니다. MAC이 맞지 않으면 `fail_closed()`가 `ExitProcess(0xC0000001)`로 종료합니다.

### 1단계: NXIT, NXRS, NXIC

1단계는 이미지당 한 번만 실행됩니다.

- **NXIT (import 보호)** - DLL/함수 이름을 해시로 대체하고, 레코드별 키 `HMAC-SHA256(table key, "NXIT-REC" || index)`로 필드를 감싸며, DLL 이름 풀은 테이블 키로 암호화합니다. 원본 import 디스크립터와 이름은 제거되고 IAT relocation도 정리됩니다. 스텁은 모듈을 해시로 찾고, 필요하면 암호화된 풀에서 로드한 뒤 이름 해시나 ordinal로 함수를 해석합니다.
- **NXRS (리소스 보호)** - 리소스 트리는 그대로 두고 리프 데이터만 제자리에서 암호화합니다. 스텁은 런타임에 type/name/lang로 실제 리소스 엔트리를 찾아 리프별 키로 복호화하고 원래 보호 속성을 복원합니다.
- **NXIC (무결성)** - 76바이트 헤더(magic, version, count, key, 헤더 자기 해시)와 40바이트 레코드(rva, size, HMAC-SHA256 태그)로 구성됩니다. 모든 비교는 상수 시간이며, 0으로 채워진 헤더나 조작된 버전·개수·키는 빈 테이블로 조용히 처리되지 않고 거부됩니다.

섹션 암호화에는 ChaCha20이, 압축 디코이에는 LZMA가 사용됩니다. 키는 슬롯 키에서 도메인 분리되어 파생되며 시드 자체는 이미지에 저장되지 않습니다.

### 확장 레이어

엔트리 포인트에서 실행되며 다음을 조합합니다.

- **anti-debug** - PEB/힙 플래그, 하드웨어 브레이크포인트(DRx), 디버그 오브젝트, 창·프로세스·스레드·핸들 스캔, 타이밍. CLR/JIT 스레드는 제외합니다. 시작 시에는 저비용 검사만 하고 무거운 스캔은 체크포인트 스레드로 넘깁니다.
- **anti-VM/OEM** - CPUID 하이퍼바이저 흔적, 펌웨어/ACPI, 레지스트리, 서비스, 샌드박스 DLL, MAC OUI, 디스크/GPU, 하드웨어 크기, 업타임, 사용자 상호작용, 화면 구성의 11개 계열. VDI·기업 VM은 화이트리스트로 제외하고, 서명된 EDR 모듈은 anti-hook에서 신뢰합니다.
- **anti-hook** - IAT/EAT 범위와 소유 모듈 검증, ntdll SSN·프롤로그 비교, 새 ntdll 매핑과의 비교, 사설 모듈 탐지. 시작 시에는 빠른 마스크만, 체크포인트에서는 회전형 심층 마스크를 수행합니다.
- **지역 게이트 (옵션)** - 레지스트리 로캘·시간대, 설치 언어, 사용자 상호작용 증거를 점수화합니다. 44점 만점에 임계값 15이며, 레코드가 유효하고 한국이 아닐 때만 `0xC0000003`으로 거부합니다.

### 가드 서브시스템

`--guard`를 사용하면 최대 3개 영역(디코이 범위, OEP 페이지, IAT 페이지)을 `PAGE_GUARD | PAGE_READONLY`로 무장합니다. VEH가 첫 폴트를 잡아 해당 페이지를 지연 복호화하고, 접근 의도에 따라 RW 또는 RX로 게시한 뒤 트랩 플래그로 상태를 추적합니다. W^X 규칙, 페이지별 락, 정지 상태 확인 후 재암호화가 적용되며 VEH 자체의 연결 상태와 핸들러 바이트 해시도 검증됩니다. 스텁 밖에서 발생한 폴트와 하드웨어 브레이크포인트는 anti-debug 신호로 전달됩니다.

### 결정 엔진과 체크포인트 스레드

결정 엔진은 `de_signal {family, id, weight, flags}`를 입력으로 받아 `(family, id)`별 최대 가중치만 유지하고, 계열별 상한(anti-debug 8, anti-VM 8, anti-hook 3, integrity 10)을 적용해 합산합니다. `LOG`는 4점, `DEGRADE`는 2개 계열 이상에서 12점, `TERMINATE`는 2개 계열 이상에서 20점부터 시작하며, 하드 신호·적대 플래그·무결성 기여가 없으면 `TERMINATE`를 `DEGRADE`로 낮춥니다. 상향은 DEGRADE 2샘플·TERMINATE 4샘플, 하향은 3샘플의 탈출 조건을 요구합니다. 로그 전용 모드에서는 적용 수준이 `LOG`로 고정됩니다.

체크포인트 스레드는 200ms 후 첫 패스를 실행하고 3초마다 무결성·anti-debug·회전형 anti-hook 검사를 다시 수행합니다. 강제 모드에서 적용 수준이 `TERMINATE`이면 `0xC0000002`로 종료합니다.

### OEP 핸드오프

확장 레이어가 끝나면 스텁은 태그가 검증된 슬롯 델타로 OEP를 재구성하고, 필요하면 가드를 무장하고, 디코딩된 슬롯 사본을 지운 뒤 원본 엔트리 포인트로 점프합니다. OEP가 반환해도 로더로 돌아가지 않습니다.

## 기법 매트릭스

| 모듈 | 수행 내용 | 대응 대상 |
|---|---|---|
| NXIT (import 보호) | DLL/함수 이름을 해시로 대체하고 레코드별 키와 암호화된 DLL 이름 풀을 사용. import 디스크립터를 지우고 IAT relocation 제거 | 정적 import 재구성, IAT 기반 분석 |
| NXRS (리소스 보호) | 리소스 트리는 유지한 채 리프 페이로드를 제자리에서 암호화. 스텁이 type/name/lang로 라이브 엔트리를 찾아 복호화 | 리소스 추출 도구 |
| 사설 IAT | `.piat` 섹션에 슬롯별 키로 IAT를 재구성 | IAT 후킹·재작성 |
| NXIC (무결성) | 영역별 HMAC-SHA256 태그와 헤더 자기 해시, 상수 시간 비교 | 패치, 변조, 덤프된 섹션 |
| anti-debug | PEB/힙 플래그, DRx, 디버그 오브젝트, 창·프로세스·스레드·핸들 스캔, 타이밍. CLR/JIT 스레드 제외 | 사용자 모드 디버거, 덤퍼, 계측 도구 |
| anti-VM/OEM | CPUID, 펌웨어, 레지스트리, 서비스, 샌드박스 DLL, MAC, 디스크/GPU, 하드웨어 크기, 업타임, 상호작용, 화면의 11개 계열. VDI 화이트리스트 | VM·샌드박스 분석 |
| anti-hook | IAT/EAT 범위, SSN, 프롤로그, 새 ntdll 매핑, 사설 모듈, 회전형 심층 스캔. 서명된 EDR 허용 | API 후킹, 인라인 패치 |
| 가드 + VEH | 디코이·OEP·IAT 페이지에 `PAGE_GUARD`, 지연 복호화, W^X, 재무장, VEH 무결성 검증 | 메모리 덤프, 브레이크포인트, 페이지 검사 |
| TLS 체이닝 | 첫 TLS 콜백을 스텁으로 바꾸고 TLS 인덱스를 복원한 뒤 원래 콜백으로 연결 | TLS 기반 우회 |
| LZMA | 디코이 섹션 페이로드 압축 | 정적 시그니처·엔트로피 스캔 |
| PCS 스케줄러 | 포아송 간격, 셔플, 디코이 검사 삽입 | 검사 순서 핑거프린팅 |
| 결정 엔진 | 계열별 상한, 밴드, 최소 계열 수, 히스테리시스, 하드 플로어 | 단일 신호 오탐과 저강도·장기 우회 |
| 지역 게이트 | 레지스트리·로캘·시간대·사용자 상호작용 가중 점수. 44점 만점에 임계값 15 | 역외 실행 (옵션) |
| 가짜 섹션 | N개의 가짜 섹션 추가 | 정적 섹션 분석 |

## 벤치마크

측정 환경과 원시 수치는 `docs\bench\BENCHMARKS.md`와 `docs\bench\results.csv`에 있습니다. 5개 Windows 대상(Sysinternals strings64/handle64/procdump64, .NET hello-world, 최소 Win32 GUI)에 light/medium/max 프로파일을 적용했고, 모든 실행은 `--seed 1234ABCD`, 런타임은 5회 중앙값입니다.

| 프로파일 | 옵션 |
|---|---|
| light | `--decoys 2` |
| medium | `--import-protect --resource-protect --decoys 4` |
| max | `--import-protect --resource-protect --integrity --guard --lzma --fake-sections 2 --decoys 8` |

### 런타임

![runtime](docs/bench/runtime.svg)

| 대상 | 기준 ms | light | medium | max |
|---|---|---|---|---|
| strings64 | 45.7 | 429.2 (+840%) | 327.2 (+616%) | 295.3 (+546%) |
| handle64 | 24.4 | 326.6 (+1236%) | 258.3 (+957%) | 366.5 (+1399%) |
| procdump64 | 38.8 | 4544.0 (+11609%) | 4626.0 (+11820%) | 4456.6 (+11384%) |
| hello_net | 69.7 | 76.1 (+9%) | 94.3 (+35%) | 63.8 (-8%) |
| gui_probe | 24.5 | 260.2 (+962%) | 268.1 (+994%) | 292.4 (+1093%) |

### 크기

![size](docs/bench/size.svg)

| 대상 | 기준 B | light | medium | max |
|---|---|---|---|---|
| strings64 | 478088 | 581632 (+21.7%) | 579584 (+21.2%) | 581632 (+21.7%) |
| handle64 | 416144 | 519680 (+24.9%) | 532480 (+28.0%) | 552448 (+32.8%) |
| procdump64 | 743752 | 848896 (+14.1%) | 848384 (+14.1%) | 850432 (+14.3%) |
| hello_net | 3584 | 94720 (+2542.9%) | 103936 (+2800.0%) | 123904 (+3357.1%) |
| gui_probe | 98816 | 202240 (+104.7%) | 208384 (+110.9%) | 210432 (+113.0%) |

보호 적용 자체는 대상과 프로파일에 따라 240.6~758.7 ms가 걸렸습니다. 짧은 실행에서는 고정 스텁 시작 비용이 지배적이라 상대 오버헤드가 가장 빠른 대상에서 크게 나타납니다. `procdump64` 보호본은 기준(-1)과 다른 종료 코드(3221226505)를 반환했습니다.

### 스텁 시작 비용

`docs\bench\STARTUP.md`의 프로파일(짧은 CLI 페이로드, `/DUMBRA_PROFILE` 빌드, 5회 중앙값, TSC 사이클):

| 측정 | 값 | 출처 |
|---|---|---|
| 기준 hello.exe | 8.66 ms | `docs\bench\STARTUP.md` |
| 보호본, 시작 비용 최적화 전 | 83.67 ms (기준 9.36 ms) | `MERGE_NOTES3.md` |
| 보호본, 현재 | 27.76 ms | `docs\bench\STARTUP.md` |

현재 확장 레이어 비용은 62,514,528 사이클(2.30 GHz에서 약 27.2 ms)이고, 최적화 전에는 202,258,465 사이클(약 88.1 ms)이었습니다. 현재 프로파일에서 anti-VM이 확장 레이어의 95.7%, anti-hook 2.4%, `ah_iat` 0.8%를 차지하고 나머지는 모듈·SSN 검사, anti-debug, 무결성입니다.

## 연구 참고

설계는 다음 주제의 분석 문서들에 기반합니다.

- **계층형 프로텍터 설계** - 외부 셸과 내부 레이어의 책임 분리, PE 헤더·예외 처리·가상 메모리와의 상호작용, 두 레이어가 동시에 활성화될 때의 순서 계약.
- **Windows anti-debug 레퍼런스** - PEB/TEB, `NtQueryInformationProcess`, 디버그 오브젝트, DRx, 핸들 테이블, 타이밍, .NET 런타임 검사와 각 우회 기법.
- **anti-analysis 연구 정리** - anti-VM/샌드박스 휴리스틱, anti-dump·자기 방어, 커널 모드 제약(PatchGuard, HVCI, CET), 우회 저항성.
- **PE/패커 내부 구조** - import/export/resource/TLS/CFG/load-config 재작성, 섹션 주입, 리베이스와 IAT의 상호작용.
- **런타임 가설 검증 기록** - 로더 동작, IAT/rebase 상호작용, SEH/unwind, x86/x64 차이에 대한 실험과 결과.
- **가중 대응 엔진 설계** - 계열별 상한, 최소 독립 계열 수, 밴드와 히스테리시스.
- **하드닝 체크리스트와 리스크 등록부** - 우선순위 결정과 릴리스 준비.

## 빌드

요구 사항: Windows, MSVC(`cl`, `lib`), Python 3.

```
python build.py
```

`build.py`는 MSVC 환경(`vcvars64.bat` / `vcvars32.bat`)을 불러온 뒤 Release(`cl /O2 /DNDEBUG`)로 다음을 만듭니다.

- `build\umbra.exe` - CLI (`src\*.cpp` 중 `dropper.cpp` 제외)
- `build\stub\x64\stub.bin` + `stub_meta.txt`
- `build\stub\x86\stub.bin` + `stub_meta.txt`
- `build\dropper.exe` - 페이로드를 내장한 드로퍼 (기본 페이로드: `build\umbra.exe`)

옵션: `--clean`, `--payload PATH`, `--no-dropper`.

검증:

```
python tests\stub_selftest.py
python tests\oep_dump_test.py
```

`stub_selftest.py`는 픽스처를 light/medium/max 프로파일로 보호해 실행하고, anti-VM·anti-debug/CLR·결정 엔진 하네스를 컴파일합니다. `oep_dump_test.py`는 `--guard` 유무에 따라 OEP에서 덤프했을 때 디코이 평문이 남는지, 가드 페이지가 모두 `PAGE_GUARD` 상태인지 확인합니다. 세부 내용은 `docs\STUB_DESIGN.md`에 있습니다.

## GUI

`gui\umbra_gui.pro`는 `build\umbra.exe`를 감싸는 Qt Widgets 프런트엔드를 빌드한다:

```
cd gui
qmake umbra_gui.pro
nmake
build\umbra_gui.exe
```

모든 CLI 옵션을 컨트롤로 사용할 수 있다(플래그, 디코이/가짜 섹션 수, 시드, 스텁 경로, CFG 정책, 추가 인자). 로그 뷰가 CLI의 stdout/stderr를 캡처하고 Run/Cancel로 작업을 제어한다. CLI 패스스루는 그대로 유지된다:

```
build\umbra_gui.exe --cli hello.exe hello_p.exe --decoys 4 --seed 1234ABCD
```

창과 실행 파일 아이콘은 `gui\umbra.ico`이며 `python gui\make_icon.py`로 생성한다(Pillow 필요).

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

`--stub-entry`는 스텁 옆 `stub_meta.txt` 값을 기본으로 씁니다. `--stub-tls-entry`는 `--allow-tls`를 포함하며, 대상에 TLS 디렉터리가 있을 때만 체이닝합니다. `--stub-config` 비트는 스텁 슬롯 영역에 기록됩니다: bit0 = 결정 엔진 강제, bit1 = 지역 게이트, bit2 = NXIC 필수, bit3 = 가드 필수. `--enterprise`는 `--log-only`를 포함해 서명·VDI·EDR 배포에서 오탐 종료를 막습니다.

## 파이프라인

`tools\pipeline.py`는 `umbra.exe`와 같은 옵션을 받고 단독으로도 쓸 수 있습니다.

```
python tools\pipeline.py hello.exe out.exe --import-protect --decoys 8 --dry-run
```

단계:

1. `analyze` - `pefile`/`capstone`이 있으면 API 매니페스트(`api_manifest.py`), 없으면 머신 지역 프로파일(`region_check.py`).
2. `private-iat` - `private_iat.py` (`private_iat_stub.cpp` 또는 미리 빌드한 `build\private_iat_stub.obj` 필요).
3. `inflate` - `inflate_sections.py`: 스텁 주입, 디코이 섹션, NXIT import 보호, NXRS 리소스 보호, CFG 재구성, IAT 분리, TLS 재작성.
4. `post` - `umbra_post.py`: LZMA 재인코딩, 가드 슬롯 설정, NXIC 무결성 테이블, 가짜 섹션.

## 드로퍼

`build\dropper.exe`는 빌드마다 새로 생성되는 256비트 ChaCha20 키와 논스로 암호화한 C 배열 페이로드를 담습니다(`tools\make_payload.py`가 `payload.h` 생성, `src\dropper.cpp`가 복호화). `%TEMP%`에 쓰지 않고 메모리에 매핑한 뒤 서스펜드된 자식 프로세스의 이미지로 실행하고 그 종료 코드를 반환합니다.

## 구성

```
src\        C++ 소스: umbra CLI (main, options, pipeline, process) + dropper.cpp
stub\       프리스탠딩 1단계 스텁 소스, build_stub.py, third-party\lzma
tools\      Python 파이프라인과 PE 도구 (pipeline.py, umbra_post.py, ...)
bench\      벤치마크 (bench.py, charts.py, profile_startup.py)
tests\      자체 테스트와 픽스처
docs\       설계·도구·벤치마크 문서
build.py    Release 빌드 드라이버
build\      출력 (umbra.exe, dropper.exe, stub\<arch>\stub.bin)
```

하나의 프로젝트, 하나의 빌드: `build.py`가 같은 트리에서 모든 산출물을 만듭니다.

## API

이 저장소가 제공하는 인터페이스는 로컬 CLI(`umbra.exe`)와 로컬 Python 파이프라인(`tools\pipeline.py`)뿐입니다. 네트워크 API, 서버, 호스팅 서비스는 포함되지 않습니다. 두 인터페이스는 같은 옵션 집합을 사용하며, `--dry-run`으로 실행 계획과 JSON 요약을 미리 확인할 수 있습니다.

## 보안 및 법적 고지

- 교육 및 허가된 연구·테스트용입니다. 소유했거나 수정 권한이 있는 바이너리에만 사용하세요. 보증은 없으며 사용 책임은 사용자에게 있습니다.
- 외부 프로텍터를 대체하지 않는 독립적인 보호 레이어입니다. 제3자 프로텍터 엔진의 소스·바이너리·라이선스·문서를 포함하지 않습니다.
- 코드 가상화나 완전한 보호를 제공한다고 주장하지 않습니다. 결정 엔진의 판정은 휴리스틱이므로 오탐과 미탐이 있을 수 있습니다.
- 악성코드나 불법적인 목적으로 사용하지 마세요.

## 라이선스

MIT - [LICENSE](LICENSE) 참조.
