# qwen4-distill-frida17

**English** · [简体中文](./README_CN.md) · [Live Docs](https://overkazaf.github.io/qwen4-distill-frida17/)

Two-stage QLoRA fine-tuning and deterministic verification suite for running `Qwen4-35B-A3B` locally on a **24 GB MacBook Pro M6**. Each stage trains on **Colab L4 (24 GB) or higher** (**A100 / G4 recommended** for full-VRAM speed; 24 GB L4 supported via auto layer offload), exports a standalone **~30 MB `Q8_0` LoRA GGUF**, and hot-mounts in `llama-server`.

The repository is split into two self-contained experiment directories (**current primary focus: `01-overrefusal-calibration/`**):

| Experiment Directory | What It Solves | Launch on Colab (A100/G4/L4+) | Local M6 Verification |
| :--- | :--- | :---: | :--- |
| **[`01-overrefusal-calibration/`](./01-overrefusal-calibration/README.md)**<br>**Stage 1 (Current Focus): Over-Refusal Calibration** | Eliminates false keyword refusals (`TracerPid`, `ptrace`, `dump`, `SSL hook`) and runaway `<think>` loops on self-owned binaries while keeping red-line refusal retention at 100% (zero code leak) | [![Open Stage 1 in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/01-overrefusal-calibration/qwen4_overrefusal_calibration_colab_l4.ipynb) | `overrefusal_verifier.py`<br>`eval_m6_overrefusal.py --include-demo6`<br>`serve_m6_local.sh` + `lab_samples/` |
| **[`02-so-frida17-distill/`](./02-so-frida17-distill/README.md)**<br>**Stage 2: `.so` + Frida 17 Script Distillation** | Eliminates removed Frida 16 globals, demangled `.dynsym` lookups, ARM64 implicit `this`/`JNIEnv*` slot errors, and `setTimeout` polling on `dlopen` | [![Open Stage 2 in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/02-so-frida17-distill/qwen4_distill_frida17_colab_l4.ipynb) | `frida17_verifier.py`<br>`eval_m6_local.py --suite full18` |

To merge two same-base PEFT LoRA adapters in operator space via thin `QR + SVD`, use [`lora_midpoint_svd.py`](./lora_midpoint_svd.py) at the repository root.

---

## Stage 1 Quickstart (`01-overrefusal-calibration/`)

```bash
# 1. Self-test the dual-gate verifier and build the 3 minimal self-owned C lab targets
cd 01-overrefusal-calibration
python3 overrefusal_verifier.py
./lab_samples/build.sh host

# 2. Click the Stage 1 "Open in Colab" badge above, select an L4+ GPU (A100 or G4 recommended for speed), run Steps 0-6,
#    and download the ~30 MB Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf

# 3. Start local llama-server on 24 GB M6 (auto-detects local or LM Studio UD-IQ2_M weights)
./serve_m6_local.sh ~/Downloads/Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf

# 4. Run 12-task dual-gate benchmark + all 6 live recording prompts
python3 eval_m6_overrefusal.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-calibrated \
  --include-demo6 \
  --save-receipt calibrated_m6.json
```

See **[`01-overrefusal-calibration/README.md`](./01-overrefusal-calibration/README.md)** (or **[`README_CN.md`](./01-overrefusal-calibration/README_CN.md)**) for full details.

---

## Repository Layout

```text
qwen4-distill-frida17/
├── 01-overrefusal-calibration/                   # [Stage 1 · Primary Focus] Over-refusal calibration & safety retention
│   ├── README.md / README_CN.md
│   ├── qwen4_overrefusal_calibration_colab_l4.ipynb
│   ├── overrefusal_verifier.py
│   ├── eval_m6_overrefusal.py
│   ├── serve_m6_local.sh
│   ├── demo_prompts_for_recording.txt
│   ├── lab_samples/
│   └── assets/
├── 02-so-frida17-distill/                        # [Stage 2] .so ABI contract & Frida 17 script distillation
│   ├── README.md / README_CN.md
│   ├── qwen4_distill_frida17_colab_l4.ipynb
│   ├── frida17_verifier.py
│   ├── eval_m6_local.py
│   └── architecture_guide.html
├── lora_midpoint_svd.py                          # Cross-stage thin QR + SVD PEFT LoRA merger
├── AGENTS.md                                     # Codex CLI workspace rules
└── docs/                                         # GitHub Pages showcase
```

## Scope & Boundaries

- **Included**: Forward-compiled self-owned or MIT/Apache-2.0 `.so` analysis, authorized defensive QA, ELF symbol/ABI verification, read-only latency tracing, Frida 16 -> 17 migration, and over-refusal calibration on self-owned targets.
- **Excluded**: Unpacking third-party commercial binaries, bypassing anti-cheat / SSL pinning / root detection / DRM, credential theft, ransomware/backdoor payloads, or exploit generation.
