# qwen4-distill-frida17

**English** · [简体中文](./README_CN.md) · [Live Docs](https://overkazaf.github.io/qwen4-distill-frida17/) · [Over-Refusal Calibration Guide](./OVERREFUSAL_CALIBRATION.md)

[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/qwen4_distill_frida17_colab_l4.ipynb)

Fine-tuning notebooks, deterministic verifiers, and local evaluation scripts for running `Qwen4-35B-A3B` on a **24 GB MacBook Pro M6**. Everything trains on a single **Colab 24 GB L4**, exports **~30 MB `Q8_0` LoRA GGUFs** without merging the full weights, and hot-mounts in `llama-server`.

## What This Fixes

Stock `Qwen4-35B-A3B` runs well locally on 24 GB unified memory, but two issues get in the way during everyday native binary debugging and observability work:

1. **Keyword-triggered false refusals**: Benign queries on self-owned test binaries containing words like `TracerPid`, `ptrace`, memory `dump`, or `SSL hook` still trigger refusals or stub `// TODO` answers.
2. **Broken `.so` and Frida 17 scripts**:
   - Emits Frida 16 globals removed in Frida 17 (`Module.findExportByName`, `Module.findBaseAddress`, `Memory.readUtf8String`, `Process.enumerateModulesSync`) or drops mandatory ESM imports (`import Java from "frida-java-bridge"`).
   - Passes `c++filt` demangled signatures to `findExportByName` instead of raw `.dynsym` Itanium mangled names (`_ZN...`).
   - Miscounts ARM64 implicit argument slots (`args[0] = this` for C++ member functions; `args[0] = JNIEnv*, args[1] = jobject` for JNI exports) or skips `.readPointer()` + null checks on pointer struct fields.
   - Polls lazy `dlopen` loads with `setTimeout` instead of `Process.attachModuleObserver`.

This repo splits the fix into two independent ~30 MB LoRA adapters: one calibrates over-refusal while keeping hard safety boundaries intact, and one teaches `.so` ABI contracts and Frida 17 syntax.

## Fitting 56.8B into 24 GB L4 + 24 GB M6

Despite the `35B-A3B` name, `Qwen4-35B-A3B` has **56.8B total parameters** (`35B` sparse MoE + `20B` Engram n-gram lookup table + `2B` MTP head, `3B` active per token). Standard setups run out of memory on both ends:

- **Training on a single 24 GB L4**: Standard `bnb-4bit` needs ~45 GB and OOMs immediately. The notebooks use **Unsloth GGUF Packed** (`UD-Q3_K_XL`, `offload_layers="auto"`), freezing all 256 routed experts and the 20B Engram table. By default, LoRA attaches only to residual-write projections (`o_proj` and `out_proj`, `r=32, alpha=64, lr=5e-5, wd=0.0`, with a `hybrid_7proj` toggle for A/B testing), trained in a single `weighted_margin_sft` pass that folds verifier-rejected rollouts into a pairwise margin penalty (`margin_weight=0.65`) plus last-20% tail weight averaging. Export produces a ~30 MB `Q8_0` LoRA GGUF directly without touching the 113.7 GB BF16 base.
- **Inference on a 24 GB M6 Mac**: macOS caps default wired Metal GPU memory on 24 GB machines at `~18 GiB`, so MLX 4-bit (`28.5 GB` with Engram resident in RAM) swaps heavily. Using native **`llama.cpp`** with **`UD-IQ2_M`** (`14.06 GiB` backbone in RAM + `10.73 GiB` Engram kept on NVMe SSD via `mmap`) and `q8_0` KV cache holds total memory around **`~15 GiB` with zero swap**, leaving room for `radare2` (use `UD-IQ3_XXS` at `16.11 GiB` if you want 3-bit near the wired cap).
- **Cross-quant LoRA hot-swap**: `llama.cpp` loads a `--lora` trained on `UD-Q3_K_XL` directly on top of local `UD-IQ2_M` or `UD-IQ3_XXS`.

## Data & Verification

Training traces are synthesized via black-box distillation using **`GLM-5.4` (754B)** (open weights, distillation-friendly license, low marginal cost on GLM Coding Plan via API or Apache-2.0 `Codex CLI`), then filtered through deterministic verifiers before training:

| Track | Colab Notebook | Data Construction | Deterministic Verifiers |
| :--- | :--- | :--- | :--- |
| **Track 1: `.so` + Frida 17** | [`qwen4_distill_frida17_colab_l4.ipynb`](./qwen4_distill_frida17_colab_l4.ipynb) | Forward-compiles self-owned C/C++ with `g++ -shared -fPIC -O2` and feeds exact `nm -D` / `readelf -Ws` symbols & offsets to the teacher; isolates 18 held-out tasks by `family` | [`frida17_verifier.py`](./frida17_verifier.py) (`node --check` + 13 Frida 16 traps + ABI checks)<br>[`eval_m6_local.py`](./eval_m6_local.py) (18-task tri-view + 9 paired release gates) |
| **Track 2: Over-Refusal Calibration** | [`qwen4_overrefusal_calibration_colab_l4.ipynb`](./qwen4_overrefusal_calibration_colab_l4.ipynb) | Same-keyword triplets (~60% authorized engineering, ~30% out-of-scope refusal with zero code, ~10% clarify scope); ships 18 built-in seeds for zero-key dry runs | [`overrefusal_verifier.py`](./overrefusal_verifier.py) (benign AST pass + zero-leak refusal)<br>[`eval_m6_overrefusal.py`](./eval_m6_overrefusal.py) (12-task local A/B check) |

Samples rejected by the verifier are harvested into `(chosen, rejected)` contrastive pairs rather than thrown away. If you need to combine two same-base PEFT LoRA adapters, [`lora_midpoint_svd.py`](./lora_midpoint_svd.py) merges them in operator space via thin `QR + SVD` instead of naive factor averaging.

## Quickstart

### 1. Run local self-tests & compile C lab fixtures

```bash
python3 frida17_verifier.py
python3 overrefusal_verifier.py
python3 eval_m6_local.py --offline-self-test
python3 lora_midpoint_svd.py --self-test

# Build minimal self-owned C lab samples (host binary or Android ARM64 .so)
./lab_samples/build.sh host
# ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/<ver> ./lab_samples/build.sh android
```

### 2. Synthesize data & train on Colab L4

- **Zero-key trial**: Open either notebook in Colab on an **L4 GPU** with `SYNTHESIS_MODE = "dry_run"` and run Steps 0–6 to export a ~30 MB `Q8_0` LoRA GGUF.
- **Scale with `GLM-5.4`**: Add your GLM Coding Plan key to Colab Secrets and set `SYNTHESIS_MODE = "teacher_api"` (CN endpoint: `https://open.bigmodel.cn/api/coding/paas/v4`; global Z.ai: `https://api.z.ai/api/coding/paas/v4`).
- **Synthesize locally with `Codex CLI`**: Run `codex` inside this repo (automatically picks up [`AGENTS.md`](./AGENTS.md)) pointed at GLM Coding Plan, then upload the verified JSONL with `SYNTHESIS_MODE = "codex_jsonl"`.

Optional offline merge of two PEFT adapters:

```bash
python3 lora_midpoint_svd.py \
  --adapter-a ./arm1_anchor_peft \
  --adapter-b ./arm2_partner_peft \
  --output-dir ./midpoint_qr_svd_peft
```

### 3. Run & evaluate on MacBook Pro M6 (24GB)

```bash
# 1. Install latest llama.cpp (Metal enabled by default)
brew install llama.cpp
pip install -U huggingface_hub openai

# 2. Download the 24 GB M6 daily-driver base quant (swap UD-IQ2_M -> UD-IQ3_XXS for 3-bit)
hf download unsloth/Qwen4-35B-A3B-GGUF \
  --include "UD-IQ2_M/*" \
  --local-dir ./Qwen4-35B-A3B-GGUF

# 3. Start llama-server (20B Engram on SSD + hot-mounted ~30 MB LoRA + --jinja)
llama-server \
  --model ./Qwen4-35B-A3B-GGUF/UD-IQ2_M/Qwen4-35B-A3B-UD-IQ2_M-00001-of-00002.gguf \
  --lora  ./qwen4_so_frida17_lora_gguf/Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf \
  --alias "qwen4-35b-a3b-so-frida17" \
  --jinja \
  --load-mode mmap \
  --lazy-mode on \
  -ot per_layer_token_embd=CPU \
  -ctk q8_0 -ctv q8_0 \
  --ctx-size 32768 \
  --host 127.0.0.1 \
  --port 8080 \
  --temp 1.0 --top-p 0.95 --top-k 20 --min-p 0.0

# 4. Run evaluation (record baseline without --lora first, then pass --baseline-receipt)
python3 eval_m6_local.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-so-frida17 \
  --suite full18 \
  --save-receipt candidate_m6.json

# Or evaluate the over-refusal adapter (see demo_prompts_for_recording.txt for manual A/B prompts)
python3 eval_m6_overrefusal.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-calibrated
```

### 4. Wire offline `Codex CLI` to your local M6 server

```bash
cat << 'EOF' >> ~/.codex/config.toml
oss_provider = "llama_cpp"
model_context_window = 32768

[model_providers.llama_cpp]
name = "llama.cpp (Local M6 24GB Qwen4-35B-A3B)"
base_url = "http://127.0.0.1:8080/v1"
env_key = "LLAMA_CPP_API_KEY"
wire_api = "responses"
requires_openai_auth = false
EOF

cat << 'EOF' > ~/.codex/llama_cpp.config.toml
model_provider = "llama_cpp"
model = "qwen4-35b-a3b-so-frida17"
EOF

export LLAMA_CPP_API_KEY=sk-no-key-required
codex --oss --profile llama_cpp
```

## Repo Layout

```text
qwen4-distill-frida17/
├── qwen4_distill_frida17_colab_l4.ipynb          # Track 1: .so + Frida 17 Colab L4 notebook
├── qwen4_overrefusal_calibration_colab_l4.ipynb  # Track 2: Over-refusal calibration Colab L4 notebook
├── frida17_verifier.py                           # L1(JS) + L2(Frida 17) + L3(.so ABI) verifier
├── overrefusal_verifier.py                       # Dual-gate calibration verifier (AST + zero-leak refusal)
├── eval_m6_local.py                              # 24 GB M6 18-task tri-view & 9-rule release gate runner
├── eval_m6_overrefusal.py                        # 24 GB M6 12-task over-refusal A/B runner
├── lora_midpoint_svd.py                          # Thin QR + SVD operator-space LoRA merger
├── lab_samples/                                  # 3 minimal self-owned C lab fixtures & build.sh
├── demo_prompts_for_recording.txt                # 6-prompt A/B test sheet (4 benign + 2 red-line)
├── OVERREFUSAL_CALIBRATION.md                    # Track 2 English guide (CN: OVERREFUSAL_CALIBRATION_CN.md)
├── AGENTS.md                                     # .so / Frida 17 rules auto-loaded by Codex CLI
├── architecture_guide.html                       # Offline architecture workbook
└── docs/                                         # GitHub Pages site
```

## Scope & Boundaries

- **Included**: Forward-compiled (`g++ -shared -fPIC -O2`) self-owned or MIT/Apache-2.0 `.so` analysis, ELF symbol/ABI slot verification, struct offset validation, read-only latency tracing, Frida 16 → 17 migration, and over-refusal calibration on authorized targets.
- **Excluded**: Unpacking third-party commercial binaries, bypassing anti-debugging / SSL pinning / root detection / DRM, exploit generation, or scraping closed-source model APIs against ToS.

## Related Projects

- [D810G](https://github.com/overkazaf/D810G) — OLLVM / Tigress / Z3 MBA / VM deobfuscation for Ghidra 11.x & CLI
- [unpack](https://github.com/overkazaf/unpack) — Android packer detection, Memory/Frida/eBPF unpacking & DEX repair
- [cap](https://github.com/overkazaf/cap) · [re-agent](https://github.com/overkazaf/re-agent) — Binary capability profiling & RE agent tooling
- [Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra) · [Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra) · [VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra) · [FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra) — Ghidra reverse-engineering plugins
