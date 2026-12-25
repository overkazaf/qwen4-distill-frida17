# Qwen4 Distillation (`Qwen4-35B-A3B` Student) · `.so` 静态分析 + Frida 17 动静结合实战

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/qwen4_distill_frida17_colab_l4.ipynb)

面向软件工程师的 **Qwen4 蒸馏实战仓库**：以 **`GLM Coding Plan (glm-5.4)`**（搭配开源 **`Codex CLI`**）为教师与真值工厂、以 **`Qwen4-35B-A3B`** 为学生模型，围绕**「自编译/授权 `.so` 静态契约分析 ↔ Frida 17 动态只读探针验证」**动静结合场景，在 **Google Colab Pro (L4 24GB + High-RAM)** 上采用 **Unsloth GGUF Packed Training** 做 LoRA 蒸馏微调，导出仅几十 MB 的 `Q8_0` LoRA GGUF，并在 **MacBook Pro M5 (32GB)** 上通过 **`llama.cpp` (Metal) + SSD Engram Offload + `--lora` 热挂载 + 本地离线 `Codex CLI`** 运行与可验证评测。

## 合规与教学边界

- **覆盖范围（合规工程动静结合）**：基于**正向编译（`g++ -shared -fPIC -O2`）自有/开源 C/C++ `.so` 动态库**的 ELF 导出符号解析（`nm -D` / `readelf -Ws` / `c++filt`）、C++ `this` 指针与 JNI `JNIEnv*/jobject` ABI 槽位映射、反编译伪代码结构体字节偏移验证、PIE 相对基址 RVA 计算（`mod.base.add`）以及 Frida 16 → 17 API 迁移。
- **排除红线**：不包含任何绕过教师模型安全护栏、第三方加固脱壳/内存 Dump、反调试/SSL Pinning/Root/DRM 绕过、二进制漏洞挖掘，或违反闭源模型服务条款（如抓取 OpenAI 闭源 Codex/GPT 输出训练第三方模型）的内容。

## 5 个核心工程决策

| 决策项 | 选型 | 为什么必须这样设计？（Colab L4 24GB ∩ MacBook Pro M5 32GB） |
| :--- | :--- | :--- |
| **教师与真值工厂** | **`GLM Coding Plan (glm-5.4)` + `Codex CLI` 正向编译 `.so`** | `GLM-5.4`（754B 开源友好许可）允许合规蒸馏，且智谱 Coding Plan 官方原生支持 `Codex CLI`；通过正向编译自有 C/C++ `.so` 提取 `nm/readelf` 真值并用 `frida17_verifier.py` 闭环自检，100% 零幻觉。 |
| **加载与训练范式** | **Unsloth GGUF Packed 直训** (`UD-Q3_K_XL`, `offload_layers="auto"`) | `Qwen4-35B-A3B` 实际含 **56.8B** 参数（35B MoE + **20B Engram** + 2B MTP）；`UD-Q3_K_XL`（19.4GB 骨架 + 11.5GB Engram）在 L4 24GB 上稳训，在 32GB Mac 上把 Engram 放 SSD 后仅占 **~19–21GB 内存**，且达 **~35–45 tok/s**。 |
| **M5 本地推理引擎** | **`llama-server` (`--jinja`) + SSD Engram + 本地 `Codex CLI`** | `-ot per_layer_token_embd=CPU --load-mode mmap --lazy-mode on` 将 11.5GB Engram 留在 NVMe SSD 按需查表，同时原生暴露 `/v1/responses` 接口供 `codex --oss --profile llama_cpp` 零成本离线调用。 |
| **混合架构 LoRA** | 只挂 **Sparse Attention + Gated DeltaNet** 7 个投影层 | 冻结 256 个路由专家与 20B Engram，避免 OOM，且支持零合并导出 **~20–50MB `Q8_0` LoRA GGUF** 热插拔。 |
| **三层确定性验收** | **L1** (`node --check`) + **L2** (Frida 17) + **L3** (`.so` 动静契约) | 同时拦截语法错、Frida 16 废弃 API，以及把 Demangled C++ 名传给 `findExportByName`、漏掉 `this` 指针错读 `args[0]` 等动静结合高频错误。 |

## `Codex CLI` 双阶段联动指南（训练前造真值 ↔ 训练后跑本地 M5）

> **注意区分两个概念**：**不能**用 OpenAI 自家的闭源 GPT/Codex 模型输出去蒸馏 Qwen4（违反 OpenAI Usage Policies）；但 `Codex CLI` (`@openai/codex`) 本身是 **Apache-2.0 开源终端 Agent 外壳**，也是智谱 **GLM Coding Plan 官方白名单支持工具**：

1. **训练前（`Codex CLI` 接 `GLM Coding Plan glm-5.4` 批量造 `.so` 真值）**：
   - 国内智谱 Coding Plan Responses 端点：`https://open.bigmodel.cn/api/v1`（海外 Z.ai：`https://api.z.ai/api/v1`，亦可一键运行 `npx @z_ai/coding-helper` 配置），设置 `wire_api = "responses"`、`model = "glm-5.4"`、`model_reasoning_effort = "high"`。
   - 在本仓库目录启动 `codex`，它会自动读取 [`AGENTS.md`](AGENTS.md)，自动编写自研 C/C++ 代码、`g++ -O2` 编译 `.so`、`nm -D` 提真值、调用 `frida17_verifier.py` 校验并产出 `codex_glm54_synthesized.jsonl`。
2. **训练后（`Codex CLI` 接 MacBook Pro M5 本地 `llama-server` 离线实战）**：
   - 按 Notebook `Step 7` 启动带 `--lora` 与 `--jinja` 的本地 `llama-server`，执行 `codex --oss --profile llama_cpp`，即可用你亲手蒸馏的本地 56.8B 模型离线分析 ELF 符号并生成合规 Frida 17 探针。

## 目录结构

- `qwen4_distill_frida17_colab_l4.ipynb`：端到端 Colab Pro L4 (24GB) 训练与评测 Notebook（支持免 Key 干跑、`Codex CLI` 真值集导入与 `GLM Coding Plan` 断点续采）
- `architecture_guide.html`：独立可导出（含亮/暗主题与离线打印兼容色板）的交互式全架构图解与逐格操作手册
- `frida17_verifier.py`：独立的 L1 + L2 + L3 三层确定性验证器
- `eval_m5_local.py`：MacBook Pro M5 本地 `llama-server` 8 题 Golden Set（含 4 道 `.so` 动静结合专项题）验收脚本
- `AGENTS.md`：供 `Codex CLI` 自动加载的 `.so` ABI 契约、Frida 17 硬性规范与确定性校验指令
