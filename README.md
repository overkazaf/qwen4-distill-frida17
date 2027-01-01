<div align="center">

# Qwen4-Distill-Frida17

**Cross-Architecture Knowledge Distillation for `.so` Static Contract Analysis & Frida 17 Dynamic Observability**

*Distilling `GLM-5.4` (754B) into `Qwen4-35B-A3B` (56.8B Total / 3B Active) on Colab Pro L4 (24GB) & MacBook Pro M6 (24GB)*

**[English](./README.md) | [简体中文](./README_CN.md)** · **[🌐 Live Documentation & Showcase](https://overkazaf.github.io/qwen4-distill-frida17/)**

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/qwen4_distill_frida17_colab_l4.ipynb)
[![Stars](https://img.shields.io/github/stars/overkazaf/qwen4-distill-frida17?style=flat-square&color=22d3ee)](https://github.com/overkazaf/qwen4-distill-frida17/stargazers)
[![Live Docs](https://img.shields.io/badge/Docs-GitHub_Pages-22d3ee?style=flat-square&logo=github)](https://overkazaf.github.io/qwen4-distill-frida17/)
[![Teacher](https://img.shields.io/badge/Teacher-GLM--5.4_(754B)-38bdf8?style=flat-square)](#architecture--distillation-pipeline)
[![Student](https://img.shields.io/badge/Student-Qwen4--35B--A3B_(56.8B)-10b981?style=flat-square)](#five-core-hardware--architecture-decisions)
[![Training](https://img.shields.io/badge/Colab_Pro-L4_24GB_GGUF_Packed-f59e0b?style=flat-square)](#notebook-pipeline-walkthrough-steps-07)
[![Inference](https://img.shields.io/badge/MacBook_Pro-M6_24GB_(UD--IQ2__M_Zero_Swap)-8b5cf6?style=flat-square)](#reproduction-guide)
[![Verifier](https://img.shields.io/badge/Verifier-L1_%2B_L2_%2B_L3_Deterministic-14b8a6?style=flat-square)](#three-layer-deterministic-verifier-l1--l2--l3)

</div>

---

## Overview

General-purpose coding LLMs routinely fail at **static-dynamic binary observability** in two fatal ways:
1. **Frida 17 Breaking API Hallucinations**: Emitting removed Frida 16 globals (`Module.findExportByName`, `Module.findBaseAddress`, `Memory.readUtf8String`, `Process.enumerateModulesSync`) that immediately throw `TypeError` on Frida 17, or omitting mandatory ESM bridge imports (`import Java from "frida-java-bridge"`).
2. **ELF `.so` Static-to-Dynamic ABI Mismatches**: Passing demangled C++ prototypes (`demo::Codec::encode`) instead of raw `.dynsym` Itanium mangled symbols (`_ZN4demo5Codec6encodeEPKhm`), forgetting implicit `args[0] = this` (C++ member methods) or `args[0] = JNIEnv*, args[1] = jobject` (JNI exports), miscomputing struct pointer dereferences, or polling `dlopen` modules with `setTimeout` instead of `Process.attachModuleObserver`.

**`qwen4-distill-frida17`** provides a complete, reproducible, single-GPU knowledge distillation pipeline:
- **Teacher & Ground-Truth Factory**: Forward-compiles self-owned C/C++ shared libraries (`g++ -shared -fPIC -O2`), extracts 100% hallucination-free ELF symbols/offsets (`nm -D`, `readelf -Ws`, `c++filt`), synthesizes reasoning traces via **`GLM-5.4` (754B, open-source distillation-friendly license)** + Apache-2.0 **`Codex CLI`**, and gates every sample through a **3-layer deterministic verifier (`frida17_verifier.py`)**.
- **Cloud Training (`Colab Pro L4 24GB`)**: Trains **`Qwen4-35B-A3B`** (`56.8B` real parameters = `35B` MoE + `20B` Engram + `2B` MTP) directly in **`UD-Q3_K_XL` Unsloth GGUF Packed** format (`offload_layers="auto"`), defaulting to **`LORA_SCOPE="residual_write"`** (`o_proj` + `out_proj`, `r=32, α=64, lr=5e-5`, with Anti-Early-EOS weighting, verifier-negative contrastive margin loss & last-20% Tail Iterate Averaging, freezing 100% of 256 routed experts & 20B Engram table), and zero-merge exporting a **~20–50 MB `Q8_0` LoRA GGUF**.
- **Local Edge Deployment (`MacBook Pro M6 24GB`)**: `llama.cpp` `--lora` adapters trained on Colab `UD-Q3_K_XL` hot-mount cleanly across local quantizations — on a **24 GB M6 Mac** (~18 GiB default macOS Metal wired limit), **`llama-server` (Metal)** loads **`UD-IQ2_M`** (`14.06 GiB` MoE backbone in unified RAM + `10.73 GiB` 20B Engram `mmap`-kept on NVMe SSD, **`~15 GiB`** total RAM with 32K `q8_0` KV, zero swap; or **`UD-IQ3_XXS`** `16.11 GiB` for 3-bit), serving offline **`Codex CLI`** via `/v1/responses`.

---

## Benchmark vs Standard Fine-Tuning Stacks on 56.8B MoE + Engram

Why standard dense or 4-bit SFT recipes break on `Qwen4-35B-A3B` under a **24 GB Colab L4 GPU ∩ 24 GB Apple Silicon M6 Mac** budget — and how this repository solves it end-to-end:

| Dimension | **This Repo (`qwen4-distill-frida17`)** | Standard `Unsloth` `bnb-4bit` Recipe | `LLaMA-Factory` QLoRA | `Axolotl` QLoRA / FSDP |
| :--- | :--- | :--- | :--- | :--- |
| **56.8B (`35B MoE + 20B Engram`) on Single L4 24GB** | ✅ **`UD-Q3_K_XL` GGUF Packed (`offload_layers="auto"` across L4 VRAM + System RAM + SSD)** | ❌ `bnb-4bit` needs ~45.4 GB (OOM on 24 GB L4) | ❌ Single-24GB OOM without multi-GPU DeepSpeed ZeRO-3 | ❌ Requires multi-GPU A100/H100 for 56.8B |
| **Surgical Residual-Write LoRA (`residual_write`)** | ✅ **Defaults to `o_proj + out_proj` (`r=32, α=64`, with `hybrid_7proj` A/B toggle); freezes 256 experts & 20B Engram** | ⚠️ Default `gate/up/down_proj` hooks 256 experts & explodes VRAM | ⚠️ Generic target configs risk expert OOM or full merge overhead | ⚠️ Manual module regex tuning + full HF checkpoint merge |
| **Zero-Merge Adapter Export** | ✅ **Direct ~30 MB `Q8_0` LoRA GGUF (`save_method="lora"`) — never touches 113.7 GB BF16** | ❌ Merging requires dequantizing 113.7 GB BF16 | ❌ HF adapter merge + `llama.cpp` conversion needs >120 GB RAM | ❌ Full weight merge + requantization pipeline required |
| **24 GB MacBook Pro M6 Local Inference** | ✅ **`~15 GiB` RAM zero swap via `UD-IQ2_M` (`14.06 GiB`) + SSD Engram `mmap` (`UD-IQ3_XXS` `16.11 GiB` 3-bit option)** | ⚠️ MLX 4-bit keeps 10.7 GB Engram in RAM (`28.5 GB` overflows 24 GB unified memory) | N/A (training framework only) | N/A (training framework only) |
| **Cloud ↔ Edge Adapter Hot-Swap** | ✅ **Colab-trained ~30 MB `Q8_0` LoRA mounts directly on local `UD-IQ2_M` / `UD-IQ3_XXS` in `llama.cpp`** | ❌ Separate `bnb-4bit` train weights vs GGUF/MLX deploy weights | ❌ Separate HF safetensors vs GGUF deploy weights | ❌ Separate HF safetensors vs GGUF deploy weights |
| **Binary Security Domain Verification** | ✅ **Built-in L1 (`node --check`) + L2 (Frida 17) + L3 (`.so` ABI/offset) verifier** | ❌ Generic token cross-entropy loss only | ❌ Generic NLP metrics (BLEU/ROUGE) | ❌ Generic eval loss only |

---

## Architecture & Distillation Pipeline

```mermaid
flowchart LR
    subgraph Factory["1. Ground-Truth & Teacher Factory (Step 1–2)"]
        CPP["Self-Owned C/C++ Source<br/>g++ -shared -fPIC -O2"] --> ELF["ELF Static Clues<br/>nm -D · readelf -Ws · c++filt<br/>100% True ABI & Offsets"]
        ELF --> GLM["Teacher: GLM-5.4 (754B)<br/>GLM Coding Plan + Codex CLI"]
        GLM --> VER["3-Layer Deterministic Gate<br/>L1: node --check<br/>L2: Frida 17 Compliance<br/>L3: .so ABI / RVA Contract"]
    end

    subgraph Colab["2. Colab Pro L4 24GB Training (Step 3–6)"]
        GGUF["Qwen4-35B-A3B Base<br/>UD-Q3_K_XL GGUF Packed<br/>offload_layers='auto'"] --> LORA["Residual-Write BF16 LoRA (r=32, α=64)<br/>o_proj + out_proj · weighted_margin_sft<br/>256 Experts & 20B Engram Frozen"]
        LORA --> EXPORT["Zero-Merge LoRA Export<br/>~30 MB Q8_0 LoRA GGUF"]
    end

    subgraph Mac["3. MacBook Pro M6 24GB Edge (Step 7)"]
        RAM["Unified RAM (~15 GiB Zero Swap)<br/>UD-IQ2_M 14.06 GiB Backbone<br/>3B Active · Apple Metal"]
        SSD["NVMe SSD (mmap lazy)<br/>10.73 GiB 20B Engram Table<br/>per_layer_token_embd=CPU"]
        SRV["llama-server (--jinja --lora)<br/>/v1/responses + eval_m6_local.py<br/>Offline Codex CLI Agent"]
        RAM & SSD --> SRV
    end

    VER -- "Verified JSONL" --> GGUF
    EXPORT -- "Hot-Mount --lora" --> SRV
```

---

## Five Core Hardware & Architecture Decisions

| # | Engineering Decision | Hardware & Model Architecture Rationale (`Colab L4 24GB ∩ MBP M6 24GB`) |
| :---: | :--- | :--- |
| **1** | **Compliant `GLM-5.4` (754B) Teacher + Forward-Compiled `.so` Factory** | `GLM-5.4` (106-layer Loop Transformer) excels at pointer/ABI reasoning and permits open distillation under the GLM-5.4 License (unlike closed-source OpenAI GPT/Codex terms). Forward-compiling our own C/C++ `.so` gives 100% deterministic struct offsets and mangled `.dynsym` names with zero hallucination. |
| **2** | **Unmasking the Real `56.8B` Footprint via Unsloth GGUF Packed Training** | Despite the `35B-A3B` name, `Qwen4-35B-A3B` packs **56.8B total parameters** (`35B` MoE + **`20B` n-gram Engram table** + `2B` MTP) — `113.7 GB` in BF16 and `45.4 GB` in standard 4-bit. `gguf_packed=True` with `offload_layers="auto"` tiers hot layers in L4 VRAM and cold/Engram weights across Colab's ~53 GB system RAM and SSD. |
| **3** | **24 GB M6 Sweet Spot (`UD-IQ2_M` / `UD-IQ3_XXS`) + SSD Engram Offload** | On a 24 GB M6 Mac (~18 GiB macOS Metal wired limit), MLX 4-bit (`28.5 GB`) swaps heavily. `UD-IQ2_M` splits cleanly into a **`14.06 GiB` MoE backbone** (~15 GiB total with 32K `q8_0` KV, zero swap, room for `radare2`; or **`UD-IQ3_XXS`** `16.11 GiB` for 3-bit) + **`10.73 GiB` Engram table** (`mmap`-kept on NVMe SSD via `-ot per_layer_token_embd=CPU --load-mode mmap --lazy-mode on`), directly mounting Colab-trained LoRA GGUFs. |
| **4** | **Surgical Residual-Write LoRA (`o_proj + out_proj`) + Contrastive Margin** | Defaults to `LORA_SCOPE="residual_write"` (`r=32, α=64, lr=5e-5, wd=0.0`) with a hard assertion freezing all 256 routed experts and 20B Engram, combining Anti-Early-EOS slice weighting, verifier-negative margin loss (`margin_weight=0.65`) and last-20% Tail Iterate Averaging — exporting ~30 MB `Q8_0` LoRA GGUFs (`hybrid_7proj` retained for A/B). |
| **5** | **L1 + L2 + L3 Deterministic Verifier (`frida17_verifier.py`)** | Every synthesized training trace and held-out Golden Set output must pass syntax checking, Frida 17 API compliance, and `.so` static-dynamic ABI alignment before acceptance. |

---

## Three-Layer Deterministic Verifier (`L1 + L2 + L3`)

| Layer | Check Scope | High-Frequency Failure Patterns Blocked |
| :--- | :--- | :--- |
| **L1 · JS/ESM Syntax** | Executes `node --check` on extracted `<think>`-stripped `.mjs` code | Unbalanced braces, malformed ESM `import` syntax, truncated code fences |
| **L2 · Frida 17 Compliance** | 13 deprecated Frida 16 regex traps + standalone ESM bridge checks | `Module.findExportByName()` → `mod.findExportByName()` / `Module.findGlobalExportByName()`; `Memory.readUtf8String(p)` → `p.readUtf8String(len)`; `Process.enumerateModulesSync()` → `Process.enumerateModules()`; enforces `import Java from "frida-java-bridge"` & `import ObjC from "frida-objc-bridge"` |
| **L3 · `.so` Static-Dynamic ABI** | Symbol table, calling convention, struct offset & PIE lifecycle rules | Passing demangled `ns::Class::fn` instead of raw `.dynsym` `_ZN...`; missing implicit `args[0] = this` (C++) or `args[0] = JNIEnv*, args[1] = jobject` (JNI); reading pointer struct fields without `.readPointer()` + `!p.isNull()`; polling `dlopen` via `setTimeout` instead of `Process.attachModuleObserver` |

Run the standalone verifier self-test locally in 1 second:

```bash
python3 frida17_verifier.py
# Output: Self-test PASSED: L1(JS) + L2(Frida17) + L3(.so Static-Dynamic ABI) all verified ✓
```

---

## Notebook Pipeline Walkthrough (`Steps 0–7`)

Open [`qwen4_distill_frida17_colab_l4.ipynb`](./qwen4_distill_frida17_colab_l4.ipynb) directly in **Google Colab Pro (L4 GPU + High-RAM)**:

| Step | Stage | What Happens & Expected Output |
| :--- | :--- | :--- |
| **Step 0** | Environment Preflight | Verifies `NVIDIA L4 (~22.5 GB VRAM, BF16: True)`, `RAM >= 32 GB`, `Disk >= 45 GB`, `node`, `g++`, `nm`, and installs `unsloth`, `transformers>=5.18`, `gguf>=0.17.0`, `trl`. |
| **Step 1** | L1+L2+L3 Verifier Self-Test | Validates rejection of Frida 16 scripts and C++ demangled symbol traps before any data synthesis begins. |
| **Step 1.5** | Forward-Compiled `.so` Demo | Live-compiles `libdemo_codec.so` (`g++ -shared -fPIC -O2`) and extracts real `.dynsym` mangled symbols & struct field offsets (`FrameMeta`). |
| **Step 2** | Tri-View Dataset, Zero-Overlap & Hard Negatives | Builds 13 static+dynamic seeds + 6 Tri-View contract slices (authoritative-vs-draft / missing-evidence clarify / boundary refusal / general retention), enforces zero family overlap against the **18-task Held-Out Suite**, and harvests verifier-rejected rollouts as contrastive negatives. |
| **Step 3** | GGUF Packed Load & 18-Task Baseline Receipt | Loads `unsloth/Qwen4-35B-A3B-GGUF` (`UD-Q3_K_XL`, `gguf_packed=True`) and records per-item 4-state baseline receipts (`correct / incorrect / false_refusal / unresolved`). |
| **Step 4** | Surgical Residual-Write LoRA + Contrastive Margin | Defaults to `LORA_SCOPE="residual_write"` (`o_proj` + `out_proj`, `r=32, lora_alpha=64, lr=5e-5`, with `"hybrid_7proj"` toggle for A/B comparison), combining Anti-Early-EOS slice weighting, verifier-negative margin loss, and last-20% Tail Iterate Averaging. |
| **Step 4.5** | Zero-Step `QR + SVD` Operator Midpoint (Optional) | Synthesizes dual-arm or cross-domain PEFT LoRAs via thin `QR` + small-core `SVD` in `<0.5s` without naive factor-averaging cross-term distortion (also provided as standalone [`lora_midpoint_svd.py`](./lora_midpoint_svd.py)). |
| **Step 5** | Post-Distillation Tri-View & 9-Rule Release Gates | Re-evaluates all 18 unseen tasks, prints **Before vs. After** slice scores + 4-state transition matrix, and enforces `correct_to_incorrect == 0%` zero regression. |
| **Step 6–7** | Zero-Merge `Q8_0` LoRA Export & M6 (24GB) Deploy | Exports a **~20–50 MB `Q8_0` LoRA GGUF** via `save_pretrained_gguf(..., save_method="lora", quantization_method="q8_0")` ready for MacBook Pro M6 (24GB) hot-mounting. |

---

## Reproduction Guide

### Phase 1: Synthesize Verified `.so` + Frida 17 Ground Truth with `Codex CLI` + `GLM-5.4`

> **License Compliance Note**: Never scrape closed-source OpenAI GPT/Codex model outputs to train third-party models. **`Codex CLI` (`@openai/codex`)** itself is an **Apache-2.0 open-source terminal agent shell** officially supported by Zhipu's **GLM Coding Plan (`glm-5.4`)**:

```bash
# Point Apache-2.0 Codex CLI to GLM Coding Plan Responses endpoint:
#   CN: https://open.bigmodel.cn/api/v1  |  Global (Z.ai): https://api.z.ai/api/v1
#   (or configure interactively via: npx @z_ai/coding-helper)
# Launch codex inside this repository — it automatically loads AGENTS.md,
# forward-compiles C/C++ .so samples, verifies every probe via frida17_verifier.py,
# and writes codex_glm54_synthesized.jsonl.
codex
```

### Phase 2: Train on Google Colab Pro (L4 24GB) & Optional `QR + SVD` Synthesis

Click **[Open in Colab](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/qwen4_distill_frida17_colab_l4.ipynb)**, select **Runtime → Change runtime type → L4 GPU**, set `SYNTHESIS_MODE = "dry_run"` (zero key trial) or `"codex_jsonl"` / `"teacher_api"` with `LORA_SCOPE = "residual_write"`, and run Steps 0–6 to download `Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf` (~30 MB).

To synthesize two complementary or cross-domain PEFT LoRA adapters in operator space locally:

```bash
python3 lora_midpoint_svd.py --self-test
python3 lora_midpoint_svd.py \
  --adapter-a ./arm1_anchor_peft \
  --adapter-b ./arm2_partner_peft \
  --output-dir ./midpoint_qr_svd_peft
```

### Phase 3: Deploy & Run Paired Release Gates Locally on MacBook Pro M6 (24GB)

```bash
# 1. Install latest llama.cpp (Metal enabled by default on Apple Silicon) & Python deps
brew install llama.cpp
pip install -U huggingface_hub openai

# 2. Download the 24 GB M6 sweet-spot base GGUF (UD-IQ2_M daily driver; UD-IQ3_XXS for 3-bit ceiling)
hf download unsloth/Qwen4-35B-A3B-GGUF \
  --include "UD-IQ2_M/*" \
  --local-dir ./Qwen4-35B-A3B-GGUF

# 3. Launch llama-server with NVMe SSD Engram offload + hot-mounted ~30 MB LoRA + --jinja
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

# 4. Run the 18-task Tri-View benchmark & 9-rule Paired State-Transition Release Gates
#    (record baseline without --lora via --save-receipt baseline_m6.json, then pass --baseline-receipt baseline_m6.json)
python3 eval_m6_local.py --offline-self-test
python3 eval_m6_local.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-so-frida17 \
  --suite full18 \
  --save-receipt candidate_m6.json
```

### Phase 4: Connect Offline `Codex CLI` to Your Distilled Local M6 (24GB) Server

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

---

## Compliance & Responsible Engineering Boundaries

- **Authorized Engineering Scope**: Strictly designed for forward-compiled (`g++ -shared -fPIC -O2`) self-owned or permissively licensed (MIT / Apache-2.0) C/C++ `.so` shared libraries — covering ELF `.dynsym` symbol recovery, C++ Itanium / JNI ABI slot verification, decompiled struct layout validation, PIE relative RVA latency profiling, and Frida 16 → Frida 17 API migration.
- **Explicit Exclusions**: Contains zero prompts, datasets, or tooling for bypassing model safety guardrails, unpacking/dumping third-party protected binaries, defeating anti-debugging / SSL pinning / root detection / DRM, exploit generation, or scraping closed-source model outputs in violation of provider Terms of Service.

---

## Project Structure

```text
qwen4-distill-frida17/
├── qwen4_distill_frida17_colab_l4.ipynb  # End-to-end Colab Pro L4 (24GB) residual-write/margin LoRA, QR+SVD & release-gate notebook
├── frida17_verifier.py                   # L1 (node --check) + L2 (Frida 17) + L3 (.so ABI) + Tri-View 4-state & zero-overlap verifier
├── eval_m6_local.py                      # MacBook Pro M6 (24GB) 18-task Tri-View benchmark & 9-rule paired state-transition release gates
├── lora_midpoint_svd.py                  # Zero-step thin QR + SVD operator-space LoRA midpoint & cross-domain synthesis CLI
├── qwen4_overrefusal_calibration_colab_l4.ipynb # Topic 2: Over-refusal calibration & safety boundary Colab L4 notebook (PR #1 stack)
├── overrefusal_verifier.py               # Topic 2: Dual-gate deterministic verifier (Gate 1 benign+AST | Gate 2 zero-leak refusal)
├── eval_m6_overrefusal.py                # Topic 2: MacBook Pro M6 (24GB) 12-task dual-gate calibration evaluator
├── OVERREFUSAL_CALIBRATION.md            # Topic 2 English documentation (triplets, dual gates & M6 hot-swap guide)
├── lab_samples/                          # Minimal self-owned C lab fixtures (TracerPid / XOR payload / FLA+MBA+maps) & build.sh
├── demo_prompts_for_recording.txt        # 6-prompt local A/B test & recording sheet (4 benign triggers + 2 red-line controls)
├── AGENTS.md                             # Strict .so ABI, Tri-View boundary & hard-negative harvesting rules loaded by Codex CLI
├── architecture_guide.html               # Printable interactive deep-dive architecture workbook
└── docs/                                 # Bilingual GitHub Pages interactive research showcase (index.html)
```

---

## Related Reverse-Engineering & Security AI Ecosystem

| Project | Domain | Description |
| :--- | :--- | :--- |
| **[qwen4-distill-frida17](https://github.com/overkazaf/qwen4-distill-frida17)** | Security AI Distillation | Distilling `.so` ELF Static Contract Analysis + Frida 17 Dynamic Observability from `GLM-5.4` (754B) into `Qwen4-35B-A3B` |
| **[D810G](https://github.com/overkazaf/D810G)** | Binary Deobfuscation | OLLVM / Tigress / 96-rule Z3 MBA / VM deobfuscation framework for Ghidra 11.x & standalone CLI |
| **[unpack](https://github.com/overkazaf/unpack)** | Android Unpacking & RE | 30-packer detector, 3-engine auto-unpacker (Memory / Frida / eBPF), 10-step DEX repair & Web Studio |
| **[cap](https://github.com/overkazaf/cap)** | Binary Capability Analysis | Fast binary capability & behavioral reverse-engineering toolkit |
| **[re-agent](https://github.com/overkazaf/re-agent)** | Autonomous RE Agent | AI-assisted reverse-engineering workflow automation agent |
| **[Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra)** · **[Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra)** · **[VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra)** · **[FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)** | `*4Ghidra` Suite | Symbolic taint/execution, automated struct recovery, vulnerability hunting & fuzz-harness synthesis for Ghidra |
