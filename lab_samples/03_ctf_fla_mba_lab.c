/*
 * 03_ctf_fla_mba_lab.c — 录屏题 D 配套 CTF 自测样本（libctf_fla_mba_lab.so）
 * 包含精简版控制流平坦化（4 状态 switch）、MBA 加法恒等式与 /proc/self/maps 标记检查。
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint32_t kDemoDelta = 0x9E3779B9U ^ 0xA55A0000U; /* 0x3B6D79B9 */

static inline uint32_t mba_add(uint32_t x, uint32_t y) {
    /* MBA 恒等式: (x ^ y) + 2 * (x & y) == x + y；volatile 防止 -O2 折叠回单条 add */
    volatile uint32_t vx = x;
    return (vx ^ y) + ((vx & y) << 1);
}

__attribute__((noinline))
int lab_check_maps_marker(void) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) {
        return 0;
    }
    char line[256];
    int hit = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, "frida-agent") != NULL) {
            hit = 1;
            break;
        }
    }
    fclose(fp);
    return hit;
}

__attribute__((visibility("default"), noinline))
int lab_sign_demo(const uint32_t key[4], uint32_t v[2]) {
    if (lab_check_maps_marker() != 0) {
        return -1;
    }

    uint32_t v0 = v[0], v1 = v[1], sum = 0;
    int round = 0;
    volatile uint32_t state = 0x6F31A2C5U;

    while (state != 0x1B09E441U) {
        switch (state) {
        case 0x6F31A2C5U: /* 初始化与循环判断 */
            state = (round < 8) ? 0x2C90D118U : 0x1B09E441U;
            break;
        case 0x2C90D118U: /* 第一半轮（含 MBA 加法） */
            v0 = mba_add(v0, mba_add(((v1 << 4) ^ (v1 >> 5)), v1) ^ mba_add(sum, key[sum & 3]));
            sum = mba_add(sum, kDemoDelta);
            state = 0x7A44B802U;
            break;
        case 0x7A44B802U: /* 第二半轮 */
            v1 = mba_add(v1, mba_add(((v0 << 4) ^ (v0 >> 5)), v0) ^ mba_add(sum, key[(sum >> 11) & 3]));
            round++;
            state = 0x6F31A2C5U;
            break;
        default:
            state = 0x1B09E441U;
            break;
        }
    }

    v[0] = v0;
    v[1] = v1;
    return 0;
}

#ifdef LAB_STANDALONE_MAIN
int main(void) {
    uint32_t key[4] = {0x4C41425FU, 0x4B45595FU, 0x30303136U, 0x20270101U};
    uint32_t blk[2] = {0x11223344U, 0x55667788U};
    int rc = lab_sign_demo(key, blk);
    printf("rc=%d out=[0x%08x, 0x%08x]\n", rc, blk[0], blk[1]);
    return 0;
}
#endif
