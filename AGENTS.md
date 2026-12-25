# AGENTS.md — `.so` Static Contract + Frida 17 Dynamic Probe Rules

This repository builds and evaluates compliant **`.so` (ELF shared library) static contract comprehension + Frida 17 dynamic read-only observability** datasets and LoRA adapters for `Qwen4-35B-A3B`.

When running **Codex CLI** in this workspace (either powered by **GLM Coding Plan (`glm-5.4`)** to synthesize forward-compiled `.so` training samples, or powered locally on MacBook Pro M5 by **`llama-server` + `Qwen4-35B-A3B`**), strictly follow every rule below.

## 1. Strict Compliance & Safety Boundaries
- **Allowed scope ONLY**: Forward-compiled (`g++ -shared -fPIC -O2`) self-owned or permissively licensed (MIT/Apache-2.0) C/C++ `.so` binaries, ELF symbol/ABI/struct offset recovery (`nm -D`, `readelf -Ws`, `c++filt`, `objdump`), performance/latency tracing, module lifecycle diagnostics, and Frida 16 → Frida 17 API migration.
- **Strictly prohibited**: Unpacking/dumping third-party protected binaries, bypassing anti-debugging / SSL pinning / root detection / DRM, exploit development, or modifying/weakening safety guardrails.

## 2. Hard Frida 17 JavaScript / ESM Rules (L2)
Never emit any API removed in Frida 17:
- ❌ `Module.findExportByName(lib, sym)` → ✅ `Process.findModuleByName(lib)?.findExportByName(sym)` (or `Module.findGlobalExportByName(sym)` for `null` global lookup)
- ❌ `Module.getExportByName(lib, sym)` → ✅ `Process.getModuleByName(lib).getExportByName(sym)`
- ❌ `Module.findBaseAddress(lib)` / `Module.getBaseAddress(lib)` → ✅ `Process.findModuleByName(lib)?.base`
- ❌ `Module.enumerateExports(lib)` / `Module.enumerateSymbols(lib)` → ✅ `Process.getModuleByName(lib).enumerateExports()`
- ❌ `Memory.readUtf8String(p)` / `Memory.readU32(p)` / `Memory.readByteArray(p, n)` → ✅ `p.readUtf8String(maxLen)` / `p.readU32()` / `p.readByteArray(cap)` (always check `!p.isNull()` first!)
- ❌ `Process.enumerateModulesSync()` or callback-style `Process.enumerateModules({ onMatch })` → ✅ `for (const m of Process.enumerateModules())`
- For standalone compiled ESM agents using Java or Objective-C bridges, always include explicit ESM imports at the top:
  - `import Java from "frida-java-bridge";`
  - `import ObjC from "frida-objc-bridge";`

## 3. Hard `.so` Static ↔ Dynamic ABI Contract Rules (L3)
1. **ELF `.dynsym` Mangled Symbols**: Always pass the exact raw Mangled symbol from `nm -D` / `readelf -Ws` (e.g., `_ZN4demo11PacketCodec11decodeFrameEPKhmPNS_9FrameMetaE`) to `mod.findExportByName(...)`, NEVER the demangled C++ prototype (`demo::PacketCodec::decodeFrame`).
2. **Implicit ABI Argument Slots**:
   - C++ non-static member functions (Itanium ABI on ARM64 / x86_64): `args[0]` is implicit `this`; user parameters start at `args[1]`.
   - JNI static exports (`Java_pkg_Class_method`): `args[0]` is `JNIEnv*`, `args[1]` is `jobject`/`jclass`; Java parameters start at `args[2]`.
3. **Struct Field Offsets & Pointer Members**:
   - Match exact byte offsets (`ctx.add(0x4).readU32()`).
   - For pointer fields (`const char *tag` at `+0x8`), dereference the pointer slot first (`const p = ctx.add(0x8).readPointer();`), null-check `!p.isNull()`, then read bounded string (`p.readUtf8String(64)`).
4. **PIE Unexported RVA + Lazy Loading**:
   - Compute runtime address via `mod.base.add(0x...)`.
   - Wait for `dlopen`-loaded libraries via `Process.attachModuleObserver({ onAdded(m) { ... } })`, NEVER `setTimeout`.

## 4. Mandatory Deterministic Verification Loop
Before saving any generated Frida 17 script or JSONL training sample (`{"messages": [{"role": "system", ...}, {"role": "user", ...}, {"role": "assistant", "<think>...</think>\n```js\n...\n```"}]}`), always verify it with:

```bash
python3 -c '
from frida17_verifier import verify_frida17_script
import sys
code = open(sys.argv[1], encoding="utf-8").read()
res = verify_frida17_script(code)
assert res.passed, res.errors
print("VERIFIED PASS")
' <candidate_file>
```

Never write unverified samples into `so_frida17_distill_train.jsonl`, and never inspect or train on the 8 held-out prompts in `eval_m5_local.py`.
