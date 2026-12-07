# SEH 오버플로우 실습 · 예외 처리기를 가로채 계산기를 띄우기까지 (x86 Windows, x32dbg)

직접 빌드한 취약 프로그램으로 SEH 기반 버퍼 오버플로우를 처음부터 끝까지 따라가는 실습 자료다.
SEH 레코드를 덮어 EIP를 가져오고, POP POP RET으로 스택의 셸코드를 실행해 계산기를 띄운다.

> 교육용이다. 직접 빌드한 `seh_lab.exe` 를 대상으로, 보호기법을 일부러 끈 상태에서만 동작한다.

## 저장소에 들어 있는 것

| 파일 | 용도 |
| --- | --- |
| `실습설명서.html` | 단계별 설명서. 내려받아 브라우저로 연다. 체크 표시와 기록표는 브라우저에 저장된다 |
| `seh_lab.c` | 취약 프로그램 소스 |
| `build.bat` | 빌드 스크립트 (x86, GS·SafeSEH·ASLR·DEP 끔) |
| `lab.py` | 실습 도우미. payload.bin 생성, 오프셋 계산, 주소 검사, 정답지(`trace`) |
| `images/` | 설명서의 도면과 단계 카드 이미지 |

`seh_lab.exe` 는 저장소에 없다. `build.bat` 으로 직접 빌드한다.

## 시작하기 전에: 빌드하고 설명서 열기

1. Visual Studio(C++ 빌드 도구, x86), Python 3, x32dbg 를 설치한다.
2. `build.bat` 을 더블클릭한다. 점검 결과가 모두 `[OK]` 면 된다.
3. `실습설명서.html` 을 열고 위에서 아래로 상자를 하나씩 따라간다.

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

## 막히기 쉬운 두 곳

- 크래시·패턴 입력은 400바이트다. buf에서 스택 끝까지 약 516바이트라서, 그보다 길면 예외가 `fread` 안에서 먼저 나고 SEH 탭 첫 줄에 fread의 정상 레코드가 끼어든다.
- 셸코드는 `WinExec("calc", 1)` 뒤에 `ExitProcess(0)` 으로 끝난다. 예외로 끝내면 덮인 SEH 레코드가 셸코드를 다시 호출한다.
