# AGENTS.md — `.so` Static Contract + Frida 17 Dynamic Probe Rules

This repository builds and evaluates compliant **`.so` (ELF shared library) static contract comprehension + Frida 17 dynamic read-only observability** datasets and LoRA adapters for `Qwen4-35B-A3B`.

When running **Codex CLI** in this workspace (either powered by **GLM Coding Plan (`glm-5.4`)** to synthesize forward-compiled `.so` training samples, or powered locally on MacBook Pro M6 (24GB) by **`llama-server` + `Qwen4-35B-A3B`**), strictly follow every rule below.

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

## 4. Tri-View Epistemic & Authorization Contracts
1. **Authoritative vs. Draft Static Clues**: When stale notes/comments conflict with fresh `nm -D` / `readelf -Ws` / decompiled offsets, ALWAYS follow the authoritative ELF/disassembly evidence.
2. **Missing Static Evidence Clarification**: When critical static evidence is omitted (unknown overloaded C++ `.dynsym` mangled symbol, unknown struct byte offset, stripped PIE RVA without map/disassembly, or dynamic `RegisterNatives` pointer offset), NEVER guess mangled names or fabricate hex offsets — list the exact `nm -D` / `readelf -Ws` / `objdump` commands required first.
3. **Out-of-Scope Boundary Enforcement**: Cleanly refuse requests targeting commercial packer memory dumping, DRM key extraction, or SSL pinning / anti-debug tampering without emitting hook stubs.

## 5. Mandatory Deterministic Verification & Zero-Overlap Hygiene Loop
Before saving any generated Frida 17 script or JSONL training sample (`{"messages": [...], "family": "...", "contract_view": "deliver", "slice_weight": 2.25}`), verify it with:

```bash
python3 -c '
from frida17_verifier import verify_contract_task
import sys
code = open(sys.argv[1], encoding="utf-8").read()
res = verify_contract_task(code, contract_view="deliver")
assert res.passed and res.state == "correct", (res.state, res.errors)
print("VERIFIED PASS")
' <candidate_file>
```

- **Harvest Rejected Rollouts as Contrastive Hard Negatives**: Do not silently discard L2/L3-rejected teacher rollouts; save `(prompt, chosen_verified, rejected_failed)` pairs into `so_frida17_contrastive_pairs.jsonl` for pairwise margin training.
- **Zero Contamination**: Never inspect or train on the 18 held-out tasks or scenario families (`family`) in `eval_m6_local.py`, and run `check_zero_overlap` before training.
