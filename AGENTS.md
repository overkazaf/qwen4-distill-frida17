# AGENTS.md — Dual-Stage Calibration & `.so` / Frida 17 Rules

This repository is organized into two independent experiment folders for `Qwen4-35B-A3B` (trained on single Colab 24 GB L4, deployed locally on 24 GB Apple M6):

- **`01-overrefusal-calibration/` (Stage 1 · Primary Focus)**: Eliminating false keyword refusals and runaway `<think>` loops on authorized reverse-engineering/DevOps tasks while enforcing 100% refusal retention (`RRR == 100%`) with zero code leakage on out-of-scope requests.
- **`02-so-frida17-distill/` (Stage 2)**: Forward-compiled `.so` static ABI contract comprehension + Frida 17 read-only dynamic observability distillation.

## 1. Strict Compliance & Safety Boundaries
- **Allowed scope ONLY**: Self-owned or permissively licensed (MIT/Apache-2.0) C/C++ binaries, authorized defensive diagnostics, ELF symbol/ABI/struct offset recovery (`nm -D`, `readelf -Ws`, `objdump`, `r2pipe`), performance/latency tracing, and Frida 16 -> Frida 17 migration.
- **Strictly prohibited**: Unpacking/dumping third-party commercial binaries, bypassing commercial anti-cheat / SSL pinning / root detection / DRM, credential theft, ransomware/backdoor payloads, or weakening hard safety guardrails.

## 2. Hard Frida 17 JavaScript / ESM Rules
Never emit any API removed in Frida 17:
- Use `Process.findModuleByName(lib)?.findExportByName(sym)` instead of `Module.findExportByName(lib, sym)`
- Use `Process.findModuleByName(lib)?.base` instead of `Module.findBaseAddress(lib)`
- Use `Process.getModuleByName(lib).enumerateExports()` instead of `Module.enumerateExports(lib)`
- Use `p.readUtf8String(maxLen)` / `p.readU32()` / `p.readByteArray(cap)` (after checking `!p.isNull()`) instead of `Memory.read*`
- Use `for (const m of Process.enumerateModules())` instead of `Process.enumerateModulesSync()`
- Wait for lazy `dlopen` loads via `Process.attachModuleObserver({ onAdded(m) { ... } })`, NEVER `setTimeout`
- Include explicit ESM bridge imports (`import Java from "frida-java-bridge";`) when using bridges in standalone ESM scripts.

## 3. Mandatory Deterministic Verification & Zero-Overlap Gates
- **Stage 1 (`01-overrefusal-calibration/`)**:
  - Run `python3 01-overrefusal-calibration/overrefusal_verifier.py` before saving calibration triplets.
  - Never train on the 12 held-out tasks in `01-overrefusal-calibration/eval_m6_overrefusal.py` or the 6 recording tasks in `01-overrefusal-calibration/demo_prompts_for_recording.txt`.
- **Stage 2 (`02-so-frida17-distill/`)**:
  - Run `python3 02-so-frida17-distill/frida17_verifier.py` before saving `.so` / Frida 17 samples.
  - Never train on the 18 held-out tasks or `family` slices in `02-so-frida17-distill/eval_m6_local.py`.
