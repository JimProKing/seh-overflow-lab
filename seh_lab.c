#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>

// 실습용 POP POP RET 가젯 (바이트: 58 58 C3)
// naked: 컴파일러가 프롤로그를 안 붙여서 함수 시작 주소 = 가젯 주소
__declspec(naked) void gadget(void) {
    __asm {
        pop eax
        pop eax
        ret
    }
}

void vuln(const char* path) {
    char buf[256];
    FILE* f = fopen(path, "rb");
    if (!f) { printf("cannot open %s\n", path); return; }

    __try {
        size_t n = fread(buf, 1, 2000, f);   // 버그: 256바이트 버퍼에 2000바이트까지
        printf("read %u bytes\n", (unsigned)n);
        *(volatile int*)0 = 0;                // 일부러 예외 발생 (Access Violation)
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("exception handled normally\n");
    }
    fclose(f);
}

int main(int argc, char** argv) {
    // 실행은 안 되지만 gadget/WinExec을 바이너리에 남기기 위한 코드
    if (argc > 99) { gadget(); WinExec("calc", SW_SHOW); }

    vuln(argc > 1 ? argv[1] : "payload.bin");
    return 0;
}