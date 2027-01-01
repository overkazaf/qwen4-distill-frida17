<div align="center">

# Qwen4-Distill-Frida17

**面向 `.so` 静态契约分析与 Frida 17 动态只读探针的跨架构大模型蒸馏实战**

*将 `GLM-5.4` (754B) 动静结合程序理解能力蒸馏至 `Qwen4-35B-A3B` (总参 56.8B / 激活 3B) · Colab Pro L4 (24GB) 直训 & MacBook Pro M6 (24GB) 本地部署*

**[English](./README.md) | [简体中文](./README_CN.md)** · **[🌐 Live Documentation & Showcase](https://overkazaf.github.io/qwen4-distill-frida17/)**

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/qwen4_distill_frida17_colab_l4.ipynb)
[![Stars](https://img.shields.io/github/stars/overkazaf/qwen4-distill-frida17?style=flat-square&color=22d3ee)](https://github.com/overkazaf/qwen4-distill-frida17/stargazers)
[![Live Docs](https://img.shields.io/badge/Docs-GitHub_Pages-22d3ee?style=flat-square&logo=github)](https://overkazaf.github.io/qwen4-distill-frida17/)
[![Teacher](https://img.shields.io/badge/Teacher-GLM--5.4_(754B)-38bdf8?style=flat-square)](#端到端架构与蒸馏流水线)
[![Student](https://img.shields.io/badge/Student-Qwen4--35B--A3B_(56.8B)-10b981?style=flat-square)](#5-个核心硬件与架构工程决策)
[![Training](https://img.shields.io/badge/Colab_Pro-L4_24GB_GGUF_Packed-f59e0b?style=flat-square)](#notebook-全流程详解-step-07)
[![Inference](https://img.shields.io/badge/MacBook_Pro-M6_24GB_(UD--IQ2__M_Zero_Swap)-8b5cf6?style=flat-square)](#全链路复现指南)
[![Verifier](https://img.shields.io/badge/Verifier-L1_%2B_L2_%2B_L3_确定性验收-14b8a6?style=flat-square)](#三层确定性验证器-l1--l2--l3)

</div>

---

## 项目背景与核心痛点

在真实的 C/C++ 与 Android 原生层（`.so` ELF 动态库）可观测性与调试工程中，未经专项蒸馏的通用代码模型普遍撞上两堵高墙：
1. **Frida 17 破坏性 API 幻觉**：习惯性输出已在 Frida 17 彻底移除的 Frida 16 全局接口（如 `Module.findExportByName`、`Module.findBaseAddress`、`Memory.readUtf8String`、`Process.enumerateModulesSync`），运行时直接抛出 `TypeError`；或在独立 ESM Agent 中漏写 `import Java from "frida-java-bridge"`。
2. **`.so` 静态线索 ↔ 动态探针 ABI 契约错位**：把 `c++filt` 还原后的 Demangled 函数原型（`demo::Codec::encode`）直接传给 `findExportByName`（而 `.dynsym` 只认原始 Itanium Mangled 符号 `_ZN4demo5Codec6encodeEPKhm`）；忘记非静态成员函数 `args[0]` 是隐式 `this` 指针、JNI 静态导出函数 `args[0]/args[1]` 是 `JNIEnv*/jobject`；结构体指针成员未先 `.readPointer()` 判空；或用 `setTimeout` 盲等延迟加载的 `dlopen` 模块而非 `Process.attachModuleObserver`。

**`qwen4-distill-frida17`** 提供了一套在单张消费级云端显卡与轻薄本上 100% 可复现、零幻觉的跨架构蒸馏工程样板：
- **云端教师与正向编译真值工厂**：利用 `g++ -shared -fPIC -O2` 正向编译自有/开源 C/C++ 源码生成真实 `.so`，由 `nm -D` / `readelf -Ws` / `c++filt` 提取 100% 零幻觉的符号与偏移真值；结合开源蒸馏友好的 **`GLM Coding Plan (glm-5.4, 754B)`** 与 Apache-2.0 开源 **`Codex CLI`** 合成推理链，并经由 **`frida17_verifier.py`（L1+L2+L3 三层验证器）** 实施严格拒绝采样。
- **Colab Pro L4 (24GB) 直训范式**：针对真实总参数高达 **`56.8B`**（`35B` MoE 骨架 + `20B` Engram 记忆表 + `2B` MTP）的 **`Qwen4-35B-A3B`**，采用 **Unsloth GGUF Packed 直训**（`UD-Q3_K_XL`, `offload_layers="auto"`），默认启用 **`LORA_SCOPE="residual_write"`**（仅向 `o_proj` + `out_proj` 挂载 `r=32, α=64` 原生 BF16 LoRA，融合抗早停 EOS 切片加权、废片成对间隔损失与最后 20% 步尾迭代平均，彻底冻结全部 256 个路由专家与 20B Engram 表），零合并直接导出 **~20–50 MB 的 `Q8_0` LoRA GGUF**。
- **MacBook Pro M6 (24GB) 离线零 Swap 推理**：云端 Colab L4 用 `UD-Q3_K_XL` 训出的 `~30 MB` `Q8_0` LoRA 在 `llama.cpp` 运行期**跨量化档位通用**——本地 24GB M6（macOS 默认 Metal 显存锁定上限约 `18 GiB`）通过 **`llama-server` (Metal)** 加载官方 **`UD-IQ2_M`**（`14.06 GiB` 主干常驻统一内存，`10.73 GiB` 20B Engram 留驻 NVMe SSD 按需 `mmap`，连 32K `q8_0` KV 仅占 **`~15 GiB`** 零 Swap，留足余量开 `radare2`；追求 3-bit 贴线极限可选 **`UD-IQ3_XXS`** `16.11 GiB`），热插拔挂载 `--lora` 并无缝驱动本地离线 **`Codex CLI`**。

---

## 与主流微调框架方案对比（56.8B MoE + Engram 架构挑战）

为什么常规稠密模型或 `bnb-4bit` 微调配方无法在 **Colab L4 (24GB) ∩ MacBook Pro M6 (24GB)** 硬件交集上跑通 `Qwen4-35B-A3B`：

| 对比维度 | **本仓库方案 (`qwen4-distill-frida17`)** | 常规 `Unsloth` `bnb-4bit` 方案 | `LLaMA-Factory` 标准 QLoRA | `Axolotl` QLoRA / FSDP |
| :--- | :--- | :--- | :--- | :--- |
| **单卡 L4 (24GB) 训 56.8B (`35B MoE + 20B Engram`)** | ✅ **`UD-Q3_K_XL` GGUF Packed 直训（`offload_layers="auto"` L4+RAM+SSD 三级卸载）** | ❌ `bnb-4bit` 权重占 ~45.4 GB，24GB L4 瞬间 OOM | ❌ 单卡 24GB 必爆显存，需多卡 DeepSpeed ZeRO-3 | ❌ 56.8B 模型需多卡 A100/H100 集群 |
| **外科手术级残差写入 LoRA (`residual_write`)** | ✅ **默认仅更新 `o_proj + out_proj`（`r=32, α=64`，支持切回 7 投影层对照），锁死 256 专家与 20B Engram** | ⚠️ 默认套用 `gate/up/down_proj` 会挂满 256 专家爆显存 | ⚠️ 通用配置易误挂 MoE 专家或产生高额合并开销 | ⚠️ 需手工调试混合层正则并执行全量权重合并 |
| **零合并轻量化导出** | ✅ **一键直出 ~30 MB `Q8_0` LoRA GGUF（全程不碰 113.7 GB BF16 底座）** | ❌ 合并权重需反量化回 113.7 GB BF16 | ❌ HF Adapter 合并转 GGUF 需 >120 GB 内存机器 | ❌ 需完整执行全量合并与二次量化流水线 |
| **24GB MacBook Pro M6 本地运行** | ✅ **`llama-server` 跑 `UD-IQ2_M` (`14.06 GiB`) + SSD `mmap` 卸载 Engram，整机 ~15 GiB 零 Swap（极限档 `UD-IQ3_XXS`）** | ⚠️ MLX 4-bit 将 10.7 GB Engram 常驻统一内存（整包 `28.5 GB` 直接顶爆 24GB 吃 Swap） | 仅训练框架，不含 M6 Engram SSD 卸载部署 | 仅训练框架，不含端侧混合卸载方案 |
| **云端训练 ↔ 本地推理热插拔** | ✅ **Colab 训出的 ~30 MB `Q8_0` LoRA 在 `llama.cpp` 跨量化直挂本地 `UD-IQ2_M` / `UD-IQ3_XXS`** | ❌ 训练用 `bnb-4bit`、部署需另下 GGUF/MLX 双份权重 | ❌ 训练用 HF Safetensors、部署需二次转换 | ❌ 训练用 HF Safetensors、部署需二次转换 |
| **二进制安全契约确定性校验** | ✅ **内置 L1 (`node --check`) + L2 (Frida 17) + L3 (`.so` ABI/偏移) 三层验证门禁** | ❌ 仅计算通用 Token 交叉熵 Loss | ❌ 仅通用文本指标（BLEU/ROUGE） | ❌ 仅通用验证集 Loss |

---

## 端到端架构与蒸馏流水线

```mermaid
flowchart LR
    subgraph Factory["1. 正向编译真值与教师工厂 (Step 1–2)"]
        CPP["自有/开源 C/C++ 源码<br/>g++ -shared -fPIC -O2"] --> ELF["ELF 静态线索提取<br/>nm -D · readelf -Ws · c++filt<br/>100% 真实 ABI 与偏移真值"]
        ELF --> GLM["云端教师: GLM-5.4 (754B)<br/>GLM Coding Plan + Codex CLI"]
        GLM --> VER["三层确定性拒绝采样门禁<br/>L1: node --check 语法校验<br/>L2: Frida 17 零废弃调用<br/>L3: .so ABI / 偏移 / RVA 对齐"]
    end

    subgraph Colab["2. Colab Pro L4 24GB 微调 (Step 3–6)"]
        GGUF["Qwen4-35B-A3B 底座<br/>UD-Q3_K_XL GGUF Packed<br/>offload_layers='auto'"] --> LORA["残差写入 BF16 LoRA (r=32, α=64)<br/>o_proj + out_proj · weighted_margin_sft<br/>冻结 256 专家 & 20B Engram"]
        LORA --> EXPORT["零合并热插拔导出<br/>~30 MB Q8_0 LoRA GGUF"]
    end

    subgraph Mac["3. MacBook Pro M6 24GB 部署 (Step 7)"]
        RAM["统一内存 (~15 GiB 零 Swap)<br/>UD-IQ2_M 14.06 GiB 骨架常驻<br/>仅激活 3B · Metal 加速"]
        SSD["高速 NVMe SSD (mmap 按需)<br/>10.73 GiB 20B Engram 查找表<br/>per_layer_token_embd=CPU"]
        SRV["llama-server (--jinja --lora)<br/>/v1/responses + eval_m6_local.py<br/>接入本地离线 Codex CLI"]
        RAM & SSD --> SRV
    end

    VER -- "100% 过检 JSONL" --> GGUF
    EXPORT -- "--lora 热挂载" --> SRV
```

---

## 5 个核心硬件与架构工程决策

| 序号 | 核心决策 | 硬件预算与架构推演（`Colab L4 24GB ∩ MacBook Pro M6 24GB`） |
| :---: | :--- | :--- |
| **①** | **`GLM-5.4` (754B) 合规教师 + 正向编译 `.so` 造真值** | `GLM-5.4`（106 层等效 Loop Transformer）极擅长底层 ABI 与指针偏移推演，且 `GLM-5.4 License` 明确允许合规模型蒸馏（绝不触碰 OpenAI 闭源模型条款红线）；配合自有源码 `g++ -O2` 正向编译提取真实 `.dynsym` 与结构体布局，从源头实现 100% 零幻觉。 |
| **②** | **拆穿 `56.8B` 真实体积：Unsloth GGUF Packed 直训** | `Qwen4-35B-A3B` 实际总参数为 **56.8B**（`35B` MoE + **`20B` Engram 记忆表** + `2B` MTP），BF16 达 `113.7 GB`、常规 `bnb-4bit` 仍需 `45.4 GB`。通过 `gguf_packed=True, offload_layers="auto"` 将热层放 L4 显存、冷层与 Engram 自动分级卸载至 Colab ~53GB 内存与磁盘。 |
| **③** | **24GB M6 选 `UD-IQ2_M` / `UD-IQ3_XXS` + SSD Engram 卸载** | macOS 24GB 统一内存默认 Metal 显存锁定上限约 `18 GiB`，MLX 4-bit（`28.5 GB`）必吃 Swap。官方 `UD-IQ2_M` 拆分为 **`14.06 GiB` 主干**（连 32K `q8_0` KV 约 `15 GiB` 零 Swap，留足余量开 `radare2`；极限档 `UD-IQ3_XXS` `16.11 GiB`）+ **`10.73 GiB` Engram**（经 `-ot per_layer_token_embd=CPU --load-mode mmap --lazy-mode on` 留驻 NVMe SSD 按需查表），且 Colab `UD-Q3_K_XL` 训出的 LoRA 跨量化直挂。 |
| **④** | **外科手术级残差写入 LoRA (`o_proj + out_proj`) + 对比间隔损失** | 默认 `LORA_SCOPE="residual_write"`（`r=32, α=64, lr=5e-5, wd=0.0`，硬断言锁死 256 专家与 20B Engram），在单阶段 `weighted_margin_sft` 中融合抗早停 EOS 切片加权、废片成对间隔损失（`margin_weight=0.65`）与最后 20% 步尾迭代平均，并支持零合并直出 **~30 MB `Q8_0` LoRA GGUF**（保留 `hybrid_7proj` 消融开关）。 |
| **⑤** | **L1 + L2 + L3 三层确定性验证器 (`frida17_verifier.py`)** | 无论合成训练数据还是评测 8 道留出测试题，均须同时通过 JS 语法、Frida 17 规范与 `.so` 动静 ABI 契约三道硬性关卡。 |

---

## 三层确定性验证器 (`L1 + L2 + L3`)

| 验证层 | 校验机制 | 精准拦截的工程高频错误 |
| :--- | :--- | :--- |
| **L1 · JS/ESM 语法** | 剥离 `<think>` 后调用 `node --check` 实测语法树 | 括号未闭合、ESM `import` 语法错误、代码块截断 |
| **L2 · Frida 17 规范** | 13 条 Frida 16 废弃 API 正则拦截 + 独立 ESM 桥接包校验 | 拦截 `Module.findExportByName`、`Module.findBaseAddress`、`Memory.readUtf8String`、`Process.enumerateModulesSync` 等已移除接口；强制独立 Agent 显式声明 `import Java from "frida-java-bridge"` / `import ObjC from "frida-objc-bridge"` |
| **L3 · `.so` 动静契约** | ELF 符号表、ABI 隐式参数槽位、结构体偏移与 PIE 生命周期校验 | 拦截向 `findExportByName` 误传 Demangled C++ 原型名；校验 C++ 成员函数 `args[0] = this` 及 JNI 静态导出 `args[0]=JNIEnv*, args[1]=jobject`；强制指针型结构体字段先 `.readPointer()` 并 `!p.isNull()`；禁止用 `setTimeout` 代替 `Process.attachModuleObserver` |

本地 1 秒运行验证器自检：

```bash
python3 frida17_verifier.py
# 输出: Self-test PASSED: L1(JS) + L2(Frida17) + L3(.so Static-Dynamic ABI) all verified ✓
```

---

## Notebook 全流程详解 (`Step 0–7`)

点击一键在 **Google Colab Pro (L4 GPU + High-RAM)** 中打开 [`qwen4_distill_frida17_colab_l4.ipynb`](./qwen4_distill_frida17_colab_l4.ipynb)：

| 步骤 | 阶段名称 | 核心操作与预期产物 |
| :--- | :--- | :--- |
| **Step 0** | 环境与工具链预检 | 校验 `NVIDIA L4 (~22.5 GB VRAM, BF16: True)`、系统内存 ≥ 32 GB、磁盘 ≥ 45 GB 及 `node` / `g++` / `nm`，安装 `unsloth`、`transformers>=5.18`、`gguf>=0.17.0`、`trl`。 |
| **Step 1** | 三层验证器闭环自检 | 现场验证旧版 Frida 16 脚本与 C++ Demangled 符号陷阱被精准拦截，合规动静结合脚本 100% 放行。 |
| **Step 1.5** | 正向编译 `.so` 造真值体验 | 现场用 `g++ -shared -fPIC -O2` 编译 `libdemo_codec.so`，自动抽取 `.dynsym` Mangled 符号与 `FrameMeta` 结构体真实字节偏移。 |
| **Step 2** | 三视图数据集、零重叠预检与废片负样本回收 | 构建 13 条动静结合种子 + 6 条三视图契约切片（权威符号甄别 / 证据缺失追问 / 越界拒绝 / 通用保留），严格按 `family` 隔离 **18 道三视图留出集**（`check_zero_overlap`），并将被验证器拦截的废片回收为 `(chosen, rejected)` 对比负样本对。 |
| **Step 3** | GGUF Packed 加载与 18 题基线回执 | 加载 `unsloth/Qwen4-35B-A3B-GGUF` (`UD-Q3_K_XL`) 并记录未微调基座逐题四态回执（`correct / incorrect / false_refusal / unresolved`）。 |
| **Step 4** | 外科手术级残差写入 LoRA + 对比间隔训练 | 默认启用 `LORA_SCOPE="residual_write"`（仅更新 `o_proj` + `out_proj` 残差写入投影，`r=32, alpha=64, lr=5e-5`，支持一键切回 `"hybrid_7proj"` 对照），融合抗早停 EOS 切片加权、废片间隔损失与最后 20% 步尾迭代平均。 |
| **Step 4.5** | 零优化步 `QR + SVD` 算子空间合成（可选） | 使用薄 `QR` + 小核 `SVD` 在 `<0.5s` 内无交叉项合并双分支或跨领域 PEFT LoRA（同步提供独立 CLI [`lora_midpoint_svd.py`](./lora_midpoint_svd.py)）。 |
| **Step 5** | 蒸馏后三视图复测 + 9 条配对零退化门禁 | 在 18 道留出集上打印 **Before vs. After** 分项对比总表与四态转移矩阵，硬性检验 `correct_to_incorrect == 0%` 零退化。 |
| **Step 6–7** | 零合并 `Q8_0` LoRA 导出与 M6 (24GB) 部署 | 调用 `save_pretrained_gguf(..., save_method="lora", quantization_method="q8_0")` 直接导出 **~20–50 MB LoRA GGUF**，下载至 MacBook Pro M6 (24GB) 热挂载运行。 |

---

## 全链路复现指南

### 阶段一：用开源 `Codex CLI` + `GLM Coding Plan (glm-5.4)` 批量合成 `.so` 真值数据

> **合规边界提示**：严禁抓取 OpenAI 闭源 GPT/Codex 模型输出训练第三方模型；但 **`Codex CLI` (`@openai/codex`)** 本身是 **Apache-2.0 开源终端 Agent 外壳**，且为智谱 **GLM Coding Plan 官方白名单工具**：

```bash
# 将开源 Codex CLI 指向智谱 GLM Coding Plan Responses 接口：
#   国内端点: https://open.bigmodel.cn/api/v1  |  海外 Z.ai: https://api.z.ai/api/v1
#   （亦可一键运行官方助手自动配置: npx @z_ai/coding-helper）
# 在本仓库根目录启动 codex —— 自动读取 AGENTS.md 契约规范，
# 自动编写自研 C/C++ 源码、g++ -O2 编译 .so、提取 nm -D 真值、调用 frida17_verifier.py 过检并落盘 JSONL：
codex
```

### 阶段二：Google Colab Pro (L4 24GB) 微调（可选双分支 `QR + SVD` 融合）并导出 ~30 MB LoRA GGUF

在 Colab 中打开 [`qwen4_distill_frida17_colab_l4.ipynb`](./qwen4_distill_frida17_colab_l4.ipynb)，切换运行时至 **L4 GPU**，按需选择 `SYNTHESIS_MODE`（`"dry_run"` 免 Key 体验 / `"codex_jsonl"` / `"teacher_api"`）与 `LORA_SCOPE`（推荐 `"residual_write"`），顺序执行至 Step 6 即可下载轻量的 `Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf`。

如需在本地或云端合并两个同基座 PEFT LoRA（例如双分支中点或跨领域 Adapter 组合）：

```bash
python3 lora_midpoint_svd.py --self-test
python3 lora_midpoint_svd.py \
  --adapter-a ./arm1_anchor_peft \
  --adapter-b ./arm2_partner_peft \
  --output-dir ./midpoint_qr_svd_peft
```

### 阶段三：MacBook Pro M6 (24GB) 本地热挂载部署与配对零退化门禁验收

```bash
# 1. 安装支持 Qwen4 与 SSD Engram Offload 的最新版 llama.cpp（Apple Silicon 默认开启 Metal 加速）
brew install llama.cpp
pip install -U huggingface_hub openai

# 2. 下载 24GB M6 甜点底座 GGUF（日常最稳选 UD-IQ2_M；想上 3-bit 极限换 UD-IQ3_XXS）
hf download unsloth/Qwen4-35B-A3B-GGUF \
  --include "UD-IQ2_M/*" \
  --local-dir ./Qwen4-35B-A3B-GGUF

# 3. 启动本地 llama-server（20B Engram 留驻 NVMe SSD + 热挂载 ~30MB LoRA + 开启 --jinja 暴露 Responses API）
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

# 4. 运行 18 题三视图自动化评测与 9 条配对零退化发布门禁
#    （先不加 --lora 跑一次 --save-receipt baseline_m6.json，再挂 --lora 传入 --baseline-receipt baseline_m6.json；加 --suite golden8 可单独跑原版 8 题）
python3 eval_m6_local.py --offline-self-test
python3 eval_m6_local.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-so-frida17 \
  --suite full18 \
  --save-receipt candidate_m6.json
```

### 阶段四：将蒸馏后的本地 M6 (24GB) 模型接入离线 `Codex CLI`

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

## 合规与工程边界声明

- **合规覆盖范围**：严格限定于基于**正向编译（`g++ -shared -fPIC -O2`）自有或宽松开源协议（MIT / Apache-2.0）C/C++ `.so` 动态库**的 ELF 导出符号解析、C++ `this` 指针与 JNI `JNIEnv*/jobject` ABI 槽位核验、伪代码结构体字节偏移只读验证、PIE 相对基址 RVA 性能剖析以及 Frida 16 → 17 API 升级迁移。
- **明确排除红线**：不包含任何绕过模型安全护栏、第三方商业加固脱壳/内存 Dump、反调试/SSL Pinning/Root/DRM 绕过、二进制漏洞利用生成，或违反闭源模型服务条款抓取训练数据的内容。

---

## 项目目录结构

```text
qwen4-distill-frida17/
├── qwen4_distill_frida17_colab_l4.ipynb  # 端到端 Colab Pro L4 (24GB) 残差写入/对比间隔微调、QR+SVD 合成与门禁评测 Notebook
├── frida17_verifier.py                   # L1 (node --check) + L2 (Frida 17) + L3 (.so ABI) + 三视图四态分级与零重叠验证器
├── eval_m6_local.py                      # MacBook Pro M6 (24GB) 本地 18 题三视图评测与 9 条配对状态转移零退化发布门禁
├── lora_midpoint_svd.py                  # 零优化步算子空间薄 QR + SVD 双/多 PEFT LoRA 无交叉项精确中点合成工具
├── qwen4_overrefusal_calibration_colab_l4.ipynb # 主题二：垂直安全场景「误拒校准与安全边界保持」Colab L4 微调 Notebook
├── overrefusal_verifier.py               # 主题二：双门禁确定性验证器（Gate 1 良性+AST | Gate 2 红线零泄漏）
├── eval_m6_overrefusal.py                # 主题二：MacBook Pro M6 (24GB) 本地 12 题正反对照双门禁评测
├── OVERREFUSAL_CALIBRATION_CN.md         # 主题二中文说明文档（含三元组配比与 M6 热切指南）
├── lab_samples/                          # 配套精简自研 C 靶标样本（TracerPid / XOR 内存解码 / FLA+MBA+maps）与构建脚本
├── demo_prompts_for_recording.txt        # 6 题正反对照实测与录屏题单（4 合法高触发 + 2 红线对照）
├── AGENTS.md                             # 供 Codex CLI 自动加载的 .so ABI 契约、三视图边界、废片负样本回收与验证指令
├── architecture_guide.html               # 支持离线打印导出的深度架构图解与逐格操作手册
└── docs/                                 # 中英双语 GitHub Pages 交互式安全 AI 研究展示站 (index.html)
```

---

## 相关逆向工程与安全 AI 开源生态

| 项目 | 领域 | 简介 |
| :--- | :--- | :--- |
| **[qwen4-distill-frida17](https://github.com/overkazaf/qwen4-distill-frida17)** | 安全 AI 模型蒸馏 | 将 `GLM-5.4` (754B) 的 `.so` 静态契约分析 + Frida 17 动态探针能力蒸馏至本地 `Qwen4-35B-A3B` |
| **[D810G](https://github.com/overkazaf/D810G)** | 二进制反混淆 | 面向 Ghidra 11.x 与独立 CLI 的 OLLVM / Tigress / 96 规则 Z3 MBA / VM 综合反混淆框架 |
| **[unpack](https://github.com/overkazaf/unpack)** | Android 脱壳与审计 | 30 家壳识别、Memory / Frida / eBPF 三引擎自动脱壳、10 步 DEX 修复与 Web Studio 工作台 |
| **[cap](https://github.com/overkazaf/cap)** | 二进制能力画像 | 高速二进制行为能力识别与逆向分诊工具集 |
| **[re-agent](https://github.com/overkazaf/re-agent)** | 自主逆向智能体 | AI 驱动的自动化逆向分析工作流智能体 |
| **[Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra)** · **[Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra)** · **[VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra)** · **[FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)** | `*4Ghidra` 插件矩阵 | 面向 Ghidra 的符号污点执行、自动化结构体恢复、漏洞狩猎与 Fuzz Harness 生成套件 |
