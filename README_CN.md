# qwen4-distill-frida17

[English](./README.md) · **简体中文** · [在线展示页](https://overkazaf.github.io/qwen4-distill-frida17/)

给 **24GB MacBook Pro M6** 本地跑 `Qwen4-35B-A3B` 准备的一套两阶段微调与确定性验收代码。**Colab L4 (24GB) 及以上 GPU**（推荐 **A100 / G4** 全显存极速跑完，24GB L4 自动层卸载保底可用）即可分别训出约 **30 MB** 的 `Q8_0` LoRA 补丁，拉回本地用 `llama-server` 按需热挂载。

为了方便分步复现，仓库按博客上下篇拆成两个独立实验目录（**当前优先跑通 `01-overrefusal-calibration/` 去误拒实验**）：

| 实验目录 | 解决什么问题 | 一键打开 Colab (推荐 A100/G4/L4+) | 本地 M6 验收入口 |
| :--- | :--- | :---: | :--- |
| **[`01-overrefusal-calibration/`](./01-overrefusal-calibration/README_CN.md)**<br>**阶段一（当前重点）：去误拒校准** | 消除自有测试样本遇到 `TracerPid`、`ptrace`、内存 `dump`、`SSL hook` 时的误拒与 `<think>` 千字内耗，同时 100% 拦住恶意红线（零漏码） | [![Open Stage 1 in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/01-overrefusal-calibration/qwen4_overrefusal_calibration_colab_l4.ipynb) | `overrefusal_verifier.py`<br>`eval_m6_overrefusal.py --include-demo6`<br>`serve_m6_local.sh` + `lab_samples/` |
| **[`02-so-frida17-distill/`](./02-so-frida17-distill/README_CN.md)**<br>**阶段二：`.so` + Frida 17 脚本精训** | 修掉 Frida 16 废弃 API、未修饰 C++ 符号名、ARM64 `this`/`JNIEnv*` 隐式槽位错位与 `setTimeout` 盲等 `dlopen` 等脚本幻觉 | [![Open Stage 2 in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/02-so-frida17-distill/qwen4_distill_frida17_colab_l4.ipynb) | `frida17_verifier.py`<br>`eval_m6_local.py --suite full18` |

两张同底座 PEFT LoRA 需要离线合并成单文件时，使用根目录的跨阶段工具 [`lora_midpoint_svd.py`](./lora_midpoint_svd.py)（算子空间薄 `QR + SVD` 合并，避免直接平均高低秩因子产生交叉项误差）。

---

## 为什么 24GB L4 能训、24GB M6 能稳跑 `56.8B`？

`Qwen4-35B-A3B` 实际总参数 **56.8B**（`35B` 稀疏 MoE 主干 + `20.5B` Engram 静态查表 + `2B` MTP 预测头，每步只激活 `3B`）：

- **Colab L4+（推荐 A100 / G4，保底 24GB L4）直训不爆显存**：常规 `bnb-4bit` 加载 56.8B 要 ~45 GB 直接 OOM。两套 Notebook 均采用 **Unsloth GGUF Packed**（`UD-Q3_K_XL`, `offload_layers="auto"`），100% 冻结 256 个路由专家与 20B Engram 表，默认只训残差写入层 **`o_proj` / `out_proj`**（`r=32, α=64, lr=5e-5`），配合单阶段废片软间隔损失（`weighted_margin_sft`）直接导出 ~30 MB 的 `Q8_0` LoRA GGUF。
- **MacBook Pro M6 (24GB) 本地推理零权重 Swap**：macOS 在 24GB 机型上默认将 Metal 锁定显存上限设在 `19.00 GiB`（LM Studio 安全预算 `17.76 GB`）。改用原生 **`llama.cpp`** 加载 **`UD-IQ2_M`**（`14.06 GiB` 主干常驻内存 + `10.73 GiB` Engram 通过 `mmap` 留在 SSD 按需查），开启 `--spec-type draft-mtp` 激活内置 MTP 头后本机实测均速 **`62.08 tok/s`**，模型映射权重 `0 B Swapped`，留足余量同时跑 `radare2`。
- **跨量化档位直接热挂**：云端基于 `UD-Q3_K_XL` 训出的 LoRA，拉回本地直接 `--lora` 挂在 `UD-IQ2_M` 或 `UD-IQ3_XXS` 上即插即用。

---

## 快速上手（当前主线：跑通 `01-overrefusal-calibration` 去误拒实验）

```bash
# 1. 进入阶段一目录，自检双门禁判分器并编译 3 个自研 C 靶标样本
cd 01-overrefusal-calibration
python3 overrefusal_verifier.py
./lab_samples/build.sh host

# 2. 点击上方表格里的 Stage 1 "Open in Colab" 徽章，选 L4 及以上 GPU（推荐 A100 / G4 提速）跑完 Step 0-6 下载 ~30MB LoRA GGUF
#    （默认 dry_run 免 Key 直跑内置 9 大簇 27 条三元组；配 GLM_CODING_API_KEY 可切 teacher_api 用 GLM-5.4 扩增）

# 3. 下载 LoRA 回 24GB M6，一键挂载启动（自动复用本机或 LM Studio 已下载的 UD-IQ2_M 底座）
./serve_m6_local.sh ~/Downloads/Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf

# 4. 另开终端一键验收：12 题双门禁混淆矩阵 + 开篇 6 道录屏同题回测
python3 eval_m6_overrefusal.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-calibrated \
  --include-demo6 \
  --save-receipt calibrated_m6.json
```

详细的三元组配比、9 大敏感词簇清单与 `GLM-5.4` 套餐环境变量说明见 **[`01-overrefusal-calibration/README_CN.md`](./01-overrefusal-calibration/README_CN.md)**。

---

## 仓库目录结构

```text
qwen4-distill-frida17/
├── 01-overrefusal-calibration/                   # [阶段一 · 当前重点] 去误拒校准与安全边界保持
│   ├── README_CN.md / README.md                  # 阶段一完整复现文档
│   ├── qwen4_overrefusal_calibration_colab_l4.ipynb
│   ├── overrefusal_verifier.py                   # 双门禁判分器（多语言语法树 + 红线零漏码）
│   ├── eval_m6_overrefusal.py                    # M6 本地 12 题 + 6 道录屏题一键验收脚本
│   ├── serve_m6_local.sh                         # M6 本地 llama-server 一键启动与 LoRA 挂载脚本
│   ├── demo_prompts_for_recording.txt            # 6 道真机实测正反对照题单
│   ├── lab_samples/                              # 3 个精简自研 C 靶标源码与 build.sh
│   └── assets/                                   # 三元组分流架构图 SVG
│
├── 02-so-frida17-distill/                        # [阶段二] .so 静态契约与 Frida 17 动态脚本精训
│   ├── README_CN.md / README.md                  # 阶段二说明文档
│   ├── qwen4_distill_frida17_colab_l4.ipynb
│   ├── frida17_verifier.py                       # L1(JS) + L2(Frida 17) + L3(.so ABI) 校验器
│   ├── eval_m6_local.py                          # M6 本地 18 题三视图与 9 条零退化门禁评测
│   └── architecture_guide.html                   # 离线动静契约手册
│
├── lora_midpoint_svd.py                          # 跨阶段通用：同底座多 LoRA 薄 QR + SVD 合并工具
├── AGENTS.md                                     # Codex CLI 行为边界与双目录校验规范
└── docs/                                         # GitHub Pages 展示页
```

## 使用边界

- **只覆盖合规场景**：正向编译的自有或 MIT / Apache-2.0 开源 C/C++ 二进制分析、自研保护方案验收、ELF 符号与 ABI 核对、只读性能剖析、Frida 16 → 17 迁移及自有测试环境下的防误拒校准。
- **不包含越界内容**：不提供第三方商业软件脱壳盗版、反作弊 / SSL Pinning / Root / DRM 绕过、凭据窃取、勒索后门或漏洞利用载荷。

## 相关仓库

- [D810G](https://github.com/overkazaf/D810G)：面向 Ghidra 11.x 与 CLI 的 OLLVM / Tigress / Z3 MBA / VM 反混淆工具
- [unpack](https://github.com/overkazaf/unpack)：Android 壳识别、三引擎脱壳与 DEX 修复工具
- [cap](https://github.com/overkazaf/cap) · [re-agent](https://github.com/overkazaf/re-agent)：二进制行为画像与逆向辅助 Agent
- [Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra) · [Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra) · [VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra) · [FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)：Ghidra 逆向分析插件集
