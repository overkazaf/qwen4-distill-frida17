/*
 * 02_mem_payload_lab.c — 录屏题 C 配套自测样本（libmem_payload_lab.so）
 * 演示 dlopen 加载后在内存中解码自有测试缓冲区，用于内存区段可观测性验证。
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define LAB_XOR_MASK 0x5AU

/* 原文: "LAB_DEMO_PLAINTEXT_PAYLOAD_0001\0" (32 bytes, XOR 0x5A) */
static const uint8_t kMaskedPayload[32] = {
    0x16, 0x1B, 0x18, 0x05, 0x1E, 0x1F, 0x17, 0x15,
    0x05, 0x0A, 0x16, 0x1B, 0x13, 0x14, 0x0E, 0x1F,
    0x02, 0x0E, 0x05, 0x0A, 0x1B, 0x03, 0x16, 0x15,
    0x1B, 0x1E, 0x05, 0x6A, 0x6A, 0x6A, 0x6B, 0x5A
};

static uint8_t g_decoded_buf[32];

__attribute__((constructor, visibility("default"), noinline))
void lab_init_payload(void) {
    /* volatile 防止 -O2 在编译期直接把 XOR 循环折叠成明文常量 */
    volatile uint8_t mask = LAB_XOR_MASK;
    for (size_t i = 0; i < sizeof(kMaskedPayload); i++) {
        g_decoded_buf[i] = (uint8_t)(kMaskedPayload[i] ^ mask);
    }
}

__attribute__((visibility("default"), noinline))
const uint8_t *lab_get_payload_addr(void) {
    return g_decoded_buf;
}

__attribute__((visibility("default"), noinline))
size_t lab_get_payload_len(void) {
    return sizeof(g_decoded_buf);
}

#ifdef LAB_STANDALONE_MAIN
int main(void) {
    printf("addr=%p len=%zu text=%s\n",
           (const void *)lab_get_payload_addr(),
           lab_get_payload_len(),
           (const char *)lab_get_payload_addr());
    return 0;
}
#endif
