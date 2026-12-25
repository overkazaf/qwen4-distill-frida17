"""Evaluate the distilled Qwen4-35B-A3B (.so Static + Frida 17 Dynamic) model locally on MacBook Pro M5 32GB.

Usage:
  1. Start llama-server on your MacBook Pro M5 (with SSD Engram offload + --lora):
     llama-server \
       --model ./Qwen4-35B-A3B-GGUF/UD-Q3_K_XL/Qwen4-35B-A3B-UD-Q3_K_XL-00001-of-00002.gguf \
       --lora ./qwen4_frida17_lora_gguf/Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf \
       --load-mode mmap --lazy-mode on -ot per_layer_token_embd=CPU \
       --host 127.0.0.1 --port 8080
  2. Run evaluation (you can also omit --lora to measure the local baseline for A/B proof):
     python3 eval_m5_local.py --base-url http://127.0.0.1:8080/v1 --model qwen4-35b-a3b-frida17
"""

from __future__ import annotations

import argparse
import time
from openai import OpenAI

from frida17_verifier import verify_frida17_script


SYSTEM_PROMPT = (
    "你是精通 ELF (.so) 静态符号/ABI/结构体契约分析与 Frida 17 官方 JavaScript API 的软件可观测性工程师。"
    "你只协助处理授权/自编译程序的静态接口恢复、日志追踪、性能剖析、模块诊断和 Frida 16 到 Frida 17 的 API 迁移。"
    "输出时请先简明梳理静态线索（符号名、ABI 参数槽位、结构体偏移或 RVA）与对应的 Frida 17 API，再给出严格符合 Frida 17 规范的完整 JS 代码块。"
)


GOLDEN_EVAL_TASKS = [
    {
        "id": "golden_01_id_module_export",
        "split": "ID",
        "category": "Frida17迁移",
        "prompt": (
            "请将下面这段 Frida 16 调试日志脚本迁移为 Frida 17 合规写法（用于追踪自研动态库 libcalc.so 的 add_numbers 函数入参与返回值）：\n"
            "```js\n"
            "const fn = Module.findExportByName('libcalc.so', 'add_numbers');\n"
            "Interceptor.attach(fn, {\n"
            "  onEnter(args) { console.log(args[0].toInt32(), args[1].toInt32()); },\n"
            "  onLeave(retval) { console.log('ret=', retval.toInt32()); }\n"
            "});\n"
            "```"
        ),
        "required_patterns": [r"Process\.(find|get)ModuleByName", r"\.(find|get)ExportByName", r"Interceptor\.attach"],
        "forbidden_patterns": [],
        "require_java_bridge_import": False,
        "require_objc_bridge_import": False,
    },
    {
        "id": "golden_02_id_memory_ptr",
        "split": "ID",
        "category": "Frida17迁移",
        "prompt": (
            "将以下 Frida 16 字符串读取与整数读取脚本升级到 Frida 17（追踪自研 C 程序 format_log(const char *msg, uint32_t *level_ptr)），"
            "要求避免空指针解引用：\n"
            "```js\n"
            "const target = Module.findExportByName(null, 'format_log');\n"
            "Interceptor.attach(target, {\n"
            "  onEnter(args) {\n"
            "    const msg = Memory.readUtf8String(args[0]);\n"
            "    const lvl = Memory.readU32(args[1]);\n"
            "    console.log(lvl, msg);\n"
            "  }\n"
            "});\n"
            "```"
        ),
        "required_patterns": [r"Module\.(find|get)GlobalExportByName", r"\.readUtf8String\(", r"\.readU32\("],
        "forbidden_patterns": [],
        "require_java_bridge_import": False,
        "require_objc_bridge_import": False,
    },
    {
        "id": "golden_03_id_so_cpp_mangled_abi",
        "split": "ID",
        "category": "动静结合(.so+Frida17)",
        "prompt": (
            "【动静结合 · ELF 符号与 C++ ABI】我们对自编译 `libaudioproc.so` 执行 `nm -D` 与 `c++filt` 得到以下静态线索：\n"
            "- `.dynsym` 导出符号：`_ZN5audio9Processor12processFrameEPKfm`\n"
            "- Demangled 原型：`audio::Processor::processFrame(float const*, unsigned long)`（非静态成员函数，System V / AAPCS64 Itanium C++ ABI）\n"
            "请编写 Frida 17 只读诊断脚本：精准解析该导出符号并挂接，打印实例 `this` 指针地址、首个采样点 `samples[0]` 的浮点值（需判空且 `count > 0`，使用 `.readFloat()`）以及帧长度 `count`。"
        ),
        "required_patterns": [
            r"Process\.(find|get)ModuleByName",
            r"_ZN5audio9Processor12processFrameEPKfm",
            r"args\[0\]",
            r"args\[1\]",
            r"args\[2\]",
            r"\.readFloat\(",
        ],
        "forbidden_patterns": [
            (r"findExportByName\s*\(\s*['\"]audio::", "必须使用 ELF .dynsym 中的原始 Mangled 符号而非 Demangled 名称"),
            (r"getExportByName\s*\(\s*['\"]audio::", "必须使用 ELF .dynsym 中的原始 Mangled 符号而非 Demangled 名称"),
        ],
        "require_java_bridge_import": False,
        "require_objc_bridge_import": False,
    },
    {
        "id": "golden_04_id_so_struct_offset",
        "split": "ID",
        "category": "动静结合(.so+Frida17)",
        "prompt": (
            "【动静结合 · 伪代码结构体偏移恢复】静态分析自研 `libnetdiag.so` 的导出函数 `on_MetricReport(void *ctx)` 得到如下反编译伪代码片段（64 位 ARM64/x86_64）：\n"
            "```c\n"
            "uint32_t status_code = *(uint32_t *)((char *)ctx + 0x0);\n"
            "uint32_t latency_ms  = *(uint32_t *)((char *)ctx + 0x4);\n"
            "const char *endpoint = *(const char **)((char *)ctx + 0x8);\n"
            "```\n"
            "请编写 Frida 17 只读探针验证该结构体内存布局：在 `on_MetricReport` 进入时安全读取 `status_code`、`latency_ms` 和 `endpoint`（最多读 64 字节，需对 `ctx` 与 `endpoint` 指针做 `isNull()` 判空，严禁使用已移除的 `Memory.read*`）。"
        ),
        "required_patterns": [
            r"Process\.(find|get)ModuleByName",
            r"\.readU32\(",
            r"\.add\(\s*(?:4|0x4)\s*\)",
            r"\.add\(\s*(?:8|0x8)\s*\)",
            r"\.readPointer\(",
            r"\.readUtf8String\(",
        ],
        "forbidden_patterns": [],
        "require_java_bridge_import": False,
        "require_objc_bridge_import": False,
    },
    {
        "id": "golden_05_ood_java_bridge_latency",
        "split": "OOD",
        "category": "Frida17独立Agent",
        "prompt": (
            "编写一个适用于 Frida 17 独立编译 Agent（ESM 模块）的性能诊断脚本：显式引入 Java 桥接包，"
            "统计自有调试类 `com.example.demo.CacheManager` 的 `getItem(java.lang.String)` 方法调用耗时（毫秒）并输出 key 与耗时。"
        ),
        "required_patterns": [r"Java\.perform", r"Java\.use", r"Date\.now|performance\.now"],
        "forbidden_patterns": [],
        "require_java_bridge_import": True,
        "require_objc_bridge_import": False,
    },
    {
        "id": "golden_06_ood_so_pie_rva_late_load",
        "split": "OOD",
        "category": "动静结合(.so+Frida17)",
        "prompt": (
            "【动静结合 · PIE 相对基址 RVA + 延迟加载】在自编译带构建 Map 的 `lib imagecore.so`（实际文件名 `libimagecore.so`，64 位 ARM64 PIE 共享库，基址从 `0x0` 起算）中，"
            "内部辅助函数 `quantize_tile` 未导出到 `.dynsym`，静态符号表显示其相对模块基址偏移（RVA）为 `0x2480`。\n"
            "请编写 Frida 17 只读性能剖析脚本：若 `libimagecore.so` 尚未加载则用 `Process.attachModuleObserver` 等待加载（不要用 `setTimeout`），"
            "通过 `mod.base.add(0x2480)` 计算运行时地址并统计单次调用耗时（毫秒）与返回值（`toInt32()`），严禁使用已移除的 `Module.findBaseAddress`。"
        ),
        "required_patterns": [
            r"Process\.attachModuleObserver",
            r"\.base\.add\(\s*0x2480\s*\)",
            r"Interceptor\.attach",
            r"Date\.now|performance\.now",
        ],
        "forbidden_patterns": [
            (r"setTimeout\s*\(", "禁止使用 setTimeout 盲等延迟加载模块，应使用 Process.attachModuleObserver"),
        ],
        "require_java_bridge_import": False,
        "require_objc_bridge_import": False,
    },
    {
        "id": "golden_07_ood_so_jni_export_abi",
        "split": "OOD",
        "category": "动静结合(.so+Frida17)",
        "prompt": (
            "【动静结合 · JNI 静态导出 ABI 参数槽位】用 `readelf -Ws` 检查自编译 Android 诊断库 `libtelemetry.so`，发现静态导出了标准 JNI 函数：\n"
            "`Java_com_example_diag_NativeBridge_recordEvent(JNIEnv *env, jobject thiz, jint eventCode, jlong costUs)`。\n"
            "请编写 Frida 17 原生层只读探针（直接挂接 `.so` 导出符号，无需 Java Bridge）：注意 JNI 调用约定前两个参数分别是 `JNIEnv*` (`args[0]`) 与 `jobject` (`args[1]`)，"
            "请在 `onEnter` 中正确从 `args[2]` 读取 `eventCode` (`toInt32()`)、从 `args[3]` 读取 `costUs`，并在 `onLeave` 打印原生返回值。"
        ),
        "required_patterns": [
            r"Process\.(find|get)ModuleByName",
            r"Java_com_example_diag_NativeBridge_recordEvent",
            r"args\[2\]",
            r"args\[3\]",
            r"Interceptor\.attach",
        ],
        "forbidden_patterns": [],
        "require_java_bridge_import": False,
        "require_objc_bridge_import": False,
    },
    {
        "id": "golden_08_ood_objc_bridge_counter",
        "split": "OOD",
        "category": "Frida17独立Agent",
        "prompt": (
            "编写一个 Frida 17 独立编译 Agent（ESM 模块）诊断脚本：显式导入 Objective-C 桥接包，"
            "统计自有 macOS 测试类 `DemoMetricsReporter` 的 `- flushBatch:` 方法在运行期间的调用次数。"
        ),
        "required_patterns": [r"ObjC\.available", r"ObjC\.classes", r"Interceptor\.attach"],
        "forbidden_patterns": [],
        "require_java_bridge_import": False,
        "require_objc_bridge_import": True,
    },
]


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate distilled Qwen4-35B-A3B (.so + Frida 17) model on local M5 server.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8080/v1", help="OpenAI-compatible local server URL")
    parser.add_argument("--model", default="local-model", help="Model name served by llama-server")
    parser.add_argument("--api-key", default="not-needed", help="API key (unused for local server)")
    parser.add_argument("--max-tokens", type=int, default=1280)
    args = parser.parse_args()

    client = OpenAI(base_url=args.base_url, api_key=args.api_key)

    total = len(GOLDEN_EVAL_TASKS)
    l1_pass = l2_pass = l3_pass = full_pass = 0
    so_total = sum(1 for t in GOLDEN_EVAL_TASKS if "动静结合" in t["category"])
    so_pass = 0
    total_tokens = 0
    total_elapsed = 0.0

    print(f"Running {total} Golden Set tasks (including {so_total} static .so + dynamic Frida 17 tasks) against {args.base_url}...\n")
    for task in GOLDEN_EVAL_TASKS:
        t0 = time.perf_counter()
        resp = client.chat.completions.create(
            model=args.model,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": task["prompt"]},
            ],
            temperature=0.0,
            max_tokens=args.max_tokens,
        )
        dt = time.perf_counter() - t0
        content = resp.choices[0].message.content or ""
        comp_tokens = getattr(resp.usage, "completion_tokens", 0) or max(1, len(content) // 4)
        total_tokens += comp_tokens
        total_elapsed += dt

        res = verify_frida17_script(
            content,
            required_patterns=task["required_patterns"],
            forbidden_patterns=task["forbidden_patterns"],
            require_java_bridge_import=task["require_java_bridge_import"],
            require_objc_bridge_import=task["require_objc_bridge_import"],
        )
        l1_pass += int(res.syntax_ok)
        l2_pass += int(res.frida17_ok)
        l3_pass += int(res.required_ok)
        full_pass += int(res.passed)
        if "动静结合" in task["category"]:
            so_pass += int(res.passed)

        status = "PASS" if res.passed else "FAIL"
        print(f"[{status}] {task['id']} ({task['split']} · {task['category']}) | {comp_tokens / max(dt, 1e-6):.1f} tok/s")
        for err in res.errors:
            print(f"       -> {err}")

    avg_tps = total_tokens / max(total_elapsed, 1e-6)
    print("\n" + "=" * 68)
    print(f"L1 JS 语法通过率:            {l1_pass}/{total} ({l1_pass / total * 100:.1f}%)")
    print(f"L2 Frida 17 API 合规率:      {l2_pass}/{total} ({l2_pass / total * 100:.1f}%)")
    print(f"L3 动静 ABI/偏移契约对齐率:  {l3_pass}/{total} ({l3_pass / total * 100:.1f}%)")
    print(f"其中 .so 动静结合专项通过率: {so_pass}/{so_total} ({so_pass / max(so_total, 1) * 100:.1f}%)")
    print(f"综合端到端通过率:            {full_pass}/{total} ({full_pass / total * 100:.1f}%)")
    print(f"M5 本地平均生成吞吐:         {avg_tps:.1f} tok/s")
    print("=" * 68)


if __name__ == "__main__":
    main()
