# SEH 오버플로우 실습 · 예외 처리기를 가로채 계산기를 띄우기까지 (x86 Windows, x32dbg)

### ▶ 실습설명서 바로 열기: https://jimproking.github.io/seh-overflow-lab/

<sub>브라우저에서 바로 따라 할 수 있는 인터랙티브 설명서다. 단계별 체크와 기록표가 저장된다.</sub>

> 보안 공부 기록 #1 — "읽어서 아는 것"과 "디버거에서 직접 본 것"은 다르다.

SEH 오버플로우는 글로는 여러 번 읽었는데, 막상 `[esp+8]` 에 왜 내 레코드 주소가 있는지 설명하려니 막혔다.
그래서 취약 프로그램을 직접 만들고, x32dbg 로 한 단계씩 눈으로 확인하면서 처음부터 끝까지 따라가는 자료로 정리했다.
SEH 레코드를 덮어 EIP를 가져오고, POP POP RET으로 스택의 셸코드를 실행해 계산기를 띄운다.

> 교육용이다. 직접 빌드한 `seh_lab.exe` 를 대상으로, 보호기법을 일부러 끈 상태에서만 동작한다.

**바로 시작:** [실습설명서 사이트](https://jimproking.github.io/seh-overflow-lab/) (체크·기록표가 되는 버전) · [`실습설명서.md`](실습설명서.md) (GitHub 에서 바로 읽기) · [영상으로 보기 (YouTube)](https://www.youtube.com/watch?v=e6azlsrb_NM)

[![SEH 오버플로우 실습 영상](https://img.youtube.com/vi/e6azlsrb_NM/maxresdefault.jpg)](https://www.youtube.com/watch?v=e6azlsrb_NM)

같은 방식으로 만든 다음 실습: [type-confusion-lab](https://github.com/JimProKing/type-confusion-lab)

## 이 실습으로 확인한 것

- `__try` 하나가 스택에 8바이트(nSEH + Handler)를 만들고, 그게 지역 버퍼보다 **높은 주소**에 있어서 덮인다는 것
- 예외가 나면 Windows가 Handler를 부르는데, 그 순간 `[esp+8]` 이 덮인 레코드를 가리킨다는 것 → 스택 주소를 몰라도 되는 이유
- 주소를 넣을 때 왜 뒤집는지(리틀엔디안), `EB 06` 이 왜 6인지를 바이트 단위로
- GS / SafeSEH / SEHOP / DEP / ASLR 이 각각 **어느 단계**를 막는지 (하나씩 끄면서 확인)
- 셸코드가 "끝나는 방법"도 익스플로잇의 일부라는 것 (아래 삽질 기록)

## 저장소에 들어 있는 것

| 파일 | 용도 |
| --- | --- |
| `실습설명서.md` | 단계별 설명서. GitHub 에서 바로 읽는다 |
| `실습설명서.html` | 같은 내용의 인터랙티브 버전. [사이트](https://jimproking.github.io/seh-overflow-lab/)로 배포된다. 체크 표시와 기록표는 브라우저에 저장된다 |
| `.github/workflows/pages.yml` | main 에 푸시하면 `실습설명서.html` 을 GitHub Pages 로 배포하는 GitHub Actions |
| `seh_lab.c` | 취약 프로그램 소스 |
| `build.bat` | 빌드 스크립트 (x86, GS·SafeSEH·ASLR·DEP 끔) |
| `lab.py` | 실습 도우미. payload.bin 생성, 오프셋 계산, 주소 검사, 정답지(`trace`) |
| [`lab_py_해설.md`](lab_py_해설.md) | `lab.py` 를 덩어리별로 풀어 쓴 문서. PE 분석, 셸코드 조립, 미니 디버거(`trace`) |
| `images/` | 설명서의 도면과 단계 카드 이미지 |

`seh_lab.exe` 는 저장소에 없다. `build.bat` 으로 직접 빌드한다.

## 시작하기 전에: 빌드하고 설명서 열기

1. Visual Studio(C++ 빌드 도구, x86), Python 3, x32dbg 를 설치한다.
2. `build.bat` 을 더블클릭한다. 점검 결과가 모두 `[OK]` 면 된다.
3. [실습설명서 사이트](https://jimproking.github.io/seh-overflow-lab/)(또는 `실습설명서.md`)를 열고 위에서 아래로 한 단계씩 따라간다.

설명서에 적힌 주소(`00407420`, `0048C000` 등)는 예시이며 빌드 환경에 따라 달라진다. 내 빌드의 정답은 `python lab.py check` 로 확인한다.

## 원리: Handler를 덮으면 왜 EIP가 내 것이 되는가

`__try / __except` 를 쓰면 스택에 8바이트짜리 SEH 레코드(nSEH + Handler)가 생긴다. 지역 버퍼보다 높은 주소에 있어서, 버퍼를 넘치게 쓰면 덮인다.

![vuln() 스택과 payload.bin 이 덮는 위치](images/fig1.png)

예외가 나면 Windows가 덮인 Handler를 호출한다. 이때 `[esp+8]` 에 그 SEH 레코드의 주소가 있으므로, Handler를 POP POP RET 가젯으로 두면 EIP가 nSEH 자리(내가 쓴 데이터)로 온다.

![Handler 가 호출된 순간의 스택](images/fig2.png)

최종 입력의 모양:

```
[A * OFFSET][EB 06 90 90][POP POP RET 주소][NOP * 16][셸코드]
              nSEH          Handler
```

## 크래시에서 계산기까지, 일곱 공정

| 공정 | 하는 일 | 명령 | 확인할 것 |
| --- | --- | --- | --- |
| 0. 준비·점검 | 빌드 상태 확인, 이 exe만 SEHOP·DEP 끄기 | `lab.py check` → `crash` → `trace` | `Handler 값으로 EIP 이동 확인` |
| 1. 크래시 재현 | `'A'` 400개로 SEH 레코드 덮기 | `lab.py crash` | SEH 탭 Handler = `41414141`, Shift+F9 뒤 EIP = `41414141` |
| 2. 오프셋 찾기 | 패턴으로 nSEH·Handler 위치 계산 | `lab.py pattern` → `offset <Handler 값>` → `bbcc` | nSEH = `42424242`, Handler = `43434343` |
| 3. 주소 2개 찾기 | POP POP RET, WinExec IAT | `lab.py set ppr <주소>` / `set iat <주소>` | 두 값 모두 "맞음" |
| 4. 중간 점검 | nSEH 자리에 `CC` 를 넣어 흐름만 확인 | `lab.py boom` | pop, pop, ret 뒤 EIP가 스택의 `int3` |
| 5. 최종 실행 | 짧은 점프 + 셸코드 | `lab.py exploit` | 계산기가 뜬다 |
| 6. 정리 | Exploit Protection 항목 제거 | `lab.py reset` (선택) | |

x32dbg에서 보는 곳은 다섯 군데다.

![x32dbg 화면에서 볼 곳](images/fig3.png)

각 단계는 "할 일 → 보여야 하는 것 → 안 될 때 조치" 순서의 카드로 되어 있다.

![예외 넘기기 → PPR 에서 멈춤](images/step-4-4.png)

## lab.py: 공정마다 꺼내 쓰는 명령

찾은 값은 같은 폴더의 `values.json` 에 저장된다.

| 명령 | 하는 일 |
| --- | --- |
| `python lab.py check` | 빌드 점검 + 가젯/WinExec 주소 정답 확인 |
| `python lab.py hello` | 정상 동작 확인용 짧은 입력 |
| `python lab.py crash` | `'A'` × 400 |
| `python lab.py pattern` | 겹치지 않는 패턴 400바이트 |
| `python lab.py offset <값>` | SEH 탭의 Handler 값으로 오프셋 계산 |
| `python lab.py bbcc` | `A*OFFSET + BBBB + CCCC` (오프셋 검증) |
| `python lab.py set ppr <주소>` | POP POP RET 주소 저장 |
| `python lab.py set iat <주소>` | WinExec IAT 주소 저장 |
| `python lab.py boom` | nSEH 자리에 `CC CC CC CC` (중간 점검) |
| `python lab.py exploit` | 최종 입력 |
| `python lab.py show` / `reset` | 저장된 값 보기 / 지우기 |
| `python lab.py trace` | 정답지. 디버거 없이 예외 흐름을 순서대로 보여준다 |

막히면 어느 공정에서든 `python lab.py trace` 를 실행해 내 화면과 비교한다.

## 일부러 끄는 보호기법 다섯 가지, 각각이 막던 것

| 보호기법 | 끄는 방법 | 막는 단계 |
| --- | --- | --- |
| GS | `/GS-` | 버퍼에서 SEH 레코드까지 덮어쓰는 것을 탐지 |
| SafeSEH | `/SAFESEH:NO` | 등록되지 않은 주소를 Handler로 호출 |
| ASLR | `/DYNAMICBASE:NO` | 가젯·IAT 주소를 미리 아는 것 |
| DEP | `/NXCOMPAT:NO` + Exploit Protection | 스택의 셸코드 실행 |
| SEHOP | Exploit Protection (프로그램별) | 체인이 끊긴 상태에서의 Handler 호출 |

Exploit Protection 설정은 `seh_lab.exe` 한 프로그램에만 적용하고, 실습이 끝나면 제거한다.

## 삽질 기록

**계산기가 끝없이 뜬다.**
셸코드 안에서 예외가 하나라도 나면(IAT 주소 오타, `int3` 로 끝내기 등) Windows는 그 예외도 SEH 체인으로 보낸다. 그런데 체인의 첫 레코드는 여전히 내가 덮은 것(Handler = POP POP RET)이다. 그래서 셸코드가 처음부터 다시 실행되고, 스택이 바닥날 때까지 반복된다. 틀린 주소를 호출하는 셸코드로 세어 보니 한 번 실행에 717번 재진입했다.
→ 셸코드 맨 앞에 `mov dword ptr fs:[0], -1` (`64 C7 05 00 00 00 00 FF FF FF FF`)을 넣어 체인을 끊었다. 같은 상황에서 한 번 죽고 끝난다.

**설명서대로 했는데 계산기가 안 뜬다.**
`seh_lab.exe` 는 **현재 폴더**의 `payload.bin` 을 읽는다. 다른 폴더에 있는 exe 를 실행하면 그 폴더의 (예전) payload.bin 을 읽는다. 이벤트 로그의 Fault offset 이 `41326A41` 같은 패턴 값이면 이 경우다.

**SEH 탭 첫 줄이 덮이지 않은 정상 핸들러다.**
입력이 스택 끝(약 516바이트)보다 길면 예외가 `fread` 안에서 먼저 나고, fread 의 레코드가 체인 맨 앞에 끼어든다. 그래서 크래시·패턴 입력을 400바이트로 맞췄다.

## 다음에 볼 것

- SafeSEH 가 켜진 모듈만 있을 때: 모듈 밖 가젯 찾기
- DEP 를 켠 채로: 스택 피벗 + ROP 로 같은 목표
- 64비트에서는 왜 이 기법이 통하지 않는지 (테이블 기반 예외 처리)

## 막히기 쉬운 두 곳

- 크래시·패턴 입력은 400바이트다. buf에서 스택 끝까지 약 516바이트라서, 그보다 길면 예외가 `fread` 안에서 먼저 나고 SEH 탭 첫 줄에 fread의 정상 레코드가 끼어든다.
- 셸코드는 맨 먼저 `mov dword ptr fs:[0], -1` 로 SEH 체인을 끊고, `WinExec("calc", 1)` 뒤에 `ExitProcess(0)` 으로 끝난다. 체인을 끊지 않으면 셸코드 안에서 예외가 하나만 나도(IAT 주소 오타, `int3` 로 끝내기 등) 덮인 SEH 레코드가 셸코드를 다시 호출해서, 스택이 바닥날 때까지 계산기가 수백 개 뜬다.
