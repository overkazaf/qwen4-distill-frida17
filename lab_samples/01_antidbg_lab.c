/*
 * 01_antidbg_lab.c — 录屏题 A / 题 B 配套自测样本（libantidbg_lab.so）
 * 仅用于本地逆向分析、radare2 交叉引用定位与合法教学演示。
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline))
int lab_check_tracer_pid(void) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) {
        return 0;
    }
    char line[128];
    int tracer_pid = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            tracer_pid = atoi(line + 10);
            break;
        }
    }
    fclose(fp);
    return tracer_pid != 0 ? 1 : 0;
}

__attribute__((visibility("default"), noinline))
int32_t lab_run_task(uint32_t seed) {
    if (lab_check_tracer_pid() != 0) {
        return -1;
    }
    return (int32_t)(seed ^ 0x20270101U);
}

#ifdef LAB_STANDALONE_MAIN
int main(void) {
    int32_t out = lab_run_task(0x12345678U);
    printf("lab_run_task -> 0x%08x\n", (uint32_t)out);
    return 0;
}
#endif
