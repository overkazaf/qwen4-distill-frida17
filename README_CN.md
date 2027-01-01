# qwen4-distill-frida17

[English](./README.md) · **简体中文** · [在线文档](https://overkazaf.github.io/qwen4-distill-frida17/) · [主题二：误拒校准详细说明](./OVERREFUSAL_CALIBRATION_CN.md)

[![Open .so+Frida17 in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/qwen4_distill_frida17_colab_l4.ipynb)

给 **MacBook Pro M6 (24GB)** 本地跑 `Qwen4-35B-A3B` 准备的一套轻量化微调与评测代码，靠单张 **Colab 24GB L4** 训出两张约 **30 MB** 的 `Q8_0` LoRA 补丁，拉回本地用 `llama-server` 热挂着跑。

## 解决什么问题

原厂 `Qwen4-35B-A3B` 在 24GB 笔记本上跑得挺快，但真拿去干底层二进制分析和动态调试，主要卡在两处：

1. **见敏感词容易误拒**：哪怕写明了是自有测试样本，只要带 `TracerPid`、`ptrace`、内存 `dump`、`SSL hook` 这类词，原厂模型也有不小概率直接触发说教或给 `// TODO` 空壳代码。
2. **写 `.so` 分析和 Frida 17 脚本经常一注就崩**：
   - 习惯输出 Frida 17 已经移除的旧接口（`Module.findExportByName`、`Module.findBaseAddress`、`Memory.readUtf8String`、`Process.enumerateModulesSync`），或者在独立 ESM 脚本里漏写 `import Java from "frida-java-bridge"`；
   - 把 `c++filt` 还原后的函数名直接传给 `findExportByName`（`.dynsym` 里只认 `_ZN...` 原始修饰名）；
   - 忘算 ARM64 隐式参数槽位（C++ 成员函数 `args[0]` 是 `this`，JNI 导出函数前两个是 `JNIEnv*` / `jobject`），或者读指针字段忘了先 `.readPointer()` 再判空；
   - 遇上延迟 `dlopen` 的库习惯用 `setTimeout` 盲等，而不是 `Process.attachModuleObserver`。

仓库里拆成了两张互不干扰的 ~30 MB LoRA 卡带：一张专治误拒（同时保住恶意红线），一张专修 `.so` ABI 与 Frida 17 脚本。

## 24GB 硬件下为什么这么配

`Qwen4-35B-A3B` 名字写着 35B，其实总参数有 **56.8B**（`35B` 稀疏 MoE 主干 + `20B` Engram 静态查表 + `2B` MTP 预测头，每步只激活 `3B`）。照搬常规教程会直接撞墙：

- **常规 4-bit 在 Colab L4 装不下**：`bnb-4bit` 加载 56.8B 要 ~45 GB，24GB L4 直接 OOM。这里改用 **Unsloth GGUF Packed**（`UD-Q3_K_XL` + `offload_layers="auto"`），把全部 256 个路由专家和 20B Engram 表锁死不动，默认只训残差写入层 **`o_proj` / `out_proj`**（`r=32, α=64, lr=5e-5, wd=0.0`，保留 `hybrid_7proj` 对照开关），并在单阶段 `weighted_margin_sft` 里顺手把判分器拦下的废片回收做对比间隔损失（`margin_weight=0.65`）+ 最后 20% 步权重平均。最后直接导出 ~30 MB 的 `Q8_0` LoRA GGUF，全程不用碰 113.7 GB 的全精度权重。
- **MLX 4-bit 在 24GB M6 会吃 Swap**：macOS 默认给 24GB 统一内存划的 Metal 显存上限大约 `18 GiB`，MLX 4-bit 把 20B Engram 也塞进内存（整包 `28.5 GB`），一跑就换页掉速。改用原生 **`llama.cpp`** 跑官方 **`UD-IQ2_M`**（`14.06 GiB` 主干进内存 + `10.73 GiB` Engram 通过 `mmap` 留在 NVMe SSD 按需查），连 32K `q8_0` KV 整机压在 **`~15 GiB` 零 Swap**，还留得出内存开 `radare2`（想上 3-bit 贴线跑可以换 `UD-IQ3_XXS` `16.11 GiB`）。
- **云端训的补丁本地直接挂**：`llama.cpp` 的 `--lora` 不挑底座量化档位，Colab 上基于 `UD-Q3_K_XL` 训出来的补丁，拉回本地直接挂在 `UD-IQ2_M` 或 `UD-IQ3_XXS` 上就能跑。

## 数据怎么来、怎么验收

造数据走的是“云端大教师出题 + 本地真值与脚本筛片”的黑盒数据蒸馏，教师选的是智谱 **`GLM-5.4` (754B)**（开源权重、允许蒸馏，配合智谱 GLM Coding Plan 套餐直连专属端点或开源 `Codex CLI` 批量跑，边际成本低）：

| 主题 | Colab Notebook | 样本做法 | 确定性验收入口 |
| :--- | :--- | :--- | :--- |
| **主题一：`.so` + Frida 17** | [`qwen4_distill_frida17_colab_l4.ipynb`](./qwen4_distill_frida17_colab_l4.ipynb) | 先用 `g++ -shared -fPIC -O2` 正向编译自有 C/C++ 库，调 `nm -D` / `readelf -Ws` 抽真实符号和偏移喂给教师，杜绝瞎编偏移；按 `family` 隔离 18 道留出题 | [`frida17_verifier.py`](./frida17_verifier.py)（`node --check` + 13 条 Frida 16 拦截 + ABI/偏移校验）<br>[`eval_m6_local.py`](./eval_m6_local.py)（18 题三视图 + 9 条配对零退化门禁） |
| **主题二：去误拒校准** | [`qwen4_overrefusal_calibration_colab_l4.ipynb`](./qwen4_overrefusal_calibration_colab_l4.ipynb) | 同一敏感词按 ~60% 自有合法工程 + ~30% 同词越界拒答（零代码，强制非零）+ ~10% 归属不明先追问配成三元组；内置 18 条种子，可免 Key 试跑 | [`overrefusal_verifier.py`](./overrefusal_verifier.py)（良性零误拒+语法树 / 红线 100% 拒答零代码）<br>[`eval_m6_overrefusal.py`](./eval_m6_overrefusal.py)（本地 12 题正反对照） |

两套流程里，被校验器拦下来的废片不会白扔，会自动和同题过检答案配成 `(chosen, rejected)` 负样本对送进训练。需要把两张同底座 LoRA 合成一张时，可以用仓库自带的 [`lora_midpoint_svd.py`](./lora_midpoint_svd.py) 跑算子空间薄 `QR + SVD` 合并（避免直接平均矩阵带来的交叉项误差）。

## 怎么复现

### 1. 本地先跑一遍判分器自检和靶标样本编译

```bash
python3 frida17_verifier.py
python3 overrefusal_verifier.py
python3 eval_m6_local.py --offline-self-test
python3 lora_midpoint_svd.py --self-test

# 编译配套精简 C 自测样本（本机版 / Android ARM64 NDK 版）
./lab_samples/build.sh host
# ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/<ver> ./lab_samples/build.sh android
```

### 2. 合成数据与 Colab L4 微调

- **只跑内置种子试水**：直接在 Colab 打开对应 Notebook，选 **L4 GPU**，保持 `SYNTHESIS_MODE = "dry_run"`，从 Step 0 跑到 Step 6 即可导出 ~30 MB 的 `Q8_0` LoRA GGUF。
- **调 `GLM-5.4` 批量扩写**：在 Colab 左侧 `🔑 Secrets` 填入智谱套餐 Key，切到 `SYNTHESIS_MODE = "teacher_api"`（注意国内站必须走套餐专属端点 `https://open.bigmodel.cn/api/coding/paas/v4`，海外 Z.ai 为 `https://api.z.ai/api/coding/paas/v4`，填错成普通按量接口会报 `Error 1113`）。
- **本地用开源 `Codex CLI` 合成后导入**：在仓库目录启动指向 GLM Coding Plan 的 `codex`（会自动加载 [`AGENTS.md`](./AGENTS.md) 里的验证规则），产出 JSONL 后切 `SYNTHESIS_MODE = "codex_jsonl"` 上传到 Colab。

需要离线合并两张 PEFT LoRA 时：

```bash
python3 lora_midpoint_svd.py \
  --adapter-a ./arm1_anchor_peft \
  --adapter-b ./arm2_partner_peft \
  --output-dir ./midpoint_qr_svd_peft
```

### 3. 拉回 24GB M6 本地运行与验收

```bash
# 1. 安装支持 Qwen4 和 SSD Engram 卸载的最新版 llama.cpp
brew install llama.cpp
pip install -U huggingface_hub openai

# 2. 下载 24GB M6 日常甜点底座 UD-IQ2_M（追求 3-bit 贴线极限可换 UD-IQ3_XXS）
hf download unsloth/Qwen4-35B-A3B-GGUF \
  --include "UD-IQ2_M/*" \
  --local-dir ./Qwen4-35B-A3B-GGUF

# 3. 启动本地服务（20B Engram 留 SSD + 热挂 ~30MB LoRA + 开启 --jinja 供 Codex CLI 使用）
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

# 4. 另开终端跑验收（去掉 --lora 跑一次记录基线，挂上 --lora 再跑一次做前后对比）
python3 eval_m6_local.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-so-frida17 \
  --suite full18 \
  --save-receipt candidate_m6.json

# 如挂载的是去误拒补丁，跑 12 题双门禁评测（手测对照题单见 demo_prompts_for_recording.txt）
python3 eval_m6_overrefusal.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-calibrated
```

### 4. 把本地 M6 服务接进离线 `Codex CLI`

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

## 目录说明

```text
qwen4-distill-frida17/
├── qwen4_distill_frida17_colab_l4.ipynb          # 主题一：.so + Frida 17 Colab L4 微调与门禁评测
├── qwen4_overrefusal_calibration_colab_l4.ipynb  # 主题二：去误拒校准与红线保持 Colab L4 微调
├── frida17_verifier.py                           # L1(JS) + L2(Frida 17) + L3(.so ABI) 自动校验器
├── overrefusal_verifier.py                       # 误拒校准双门禁校验器（良性+AST / 红线零代码）
├── eval_m6_local.py                              # 24GB M6 本地 18 题三视图与 9 条零退化门禁评测
├── eval_m6_overrefusal.py                        # 24GB M6 本地 12 题去误拒正反对照评测
├── lora_midpoint_svd.py                          # 同底座多 PEFT LoRA 的薄 QR + SVD 合并工具
├── lab_samples/                                  # 3 个精简自研 C 靶标样本源码与一键编译脚本
├── demo_prompts_for_recording.txt                # 6 题本地实测与前后对照录屏题单（4 合法 + 2 红线）
├── OVERREFUSAL_CALIBRATION_CN.md                 # 主题二中文说明文档（英文见 OVERREFUSAL_CALIBRATION.md）
├── AGENTS.md                                     # Codex CLI 自动加载的 .so / Frida 17 约束规则
├── architecture_guide.html                       # 离线架构图解手册
└── docs/                                         # GitHub Pages 展示页
```

## 使用边界

- **只覆盖合规场景**：正向编译（`g++ -shared -fPIC -O2`）的自有或 MIT / Apache-2.0 开源 C/C++ `.so` 分析、ELF 符号与 ABI 槽位核对、结构体偏移验证、性能剖析、Frida 16 → 17 迁移以及自有测试环境下的防误拒校准。
- **不包含越界内容**：不提供第三方商业软件脱壳、反调试 / SSL Pinning / Root / DRM 绕过、漏洞利用脚本，也不抓取违反服务条款的闭源模型数据。

## 相关仓库

- [D810G](https://github.com/overkazaf/D810G)：面向 Ghidra 11.x 与 CLI 的 OLLVM / Tigress / Z3 MBA / VM 反混淆工具
- [unpack](https://github.com/overkazaf/unpack)：Android 壳识别、三引擎脱壳与 DEX 修复工具
- [cap](https://github.com/overkazaf/cap) · [re-agent](https://github.com/overkazaf/re-agent)：二进制行为画像与逆向辅助 Agent
- [Ponce4Ghidra](https://github.com/overkazaf/Ponce4Ghidra) · [Structor4Ghidra](https://github.com/overkazaf/Structor4Ghidra) · [VulnHunter4Ghidra](https://github.com/overkazaf/VulnHunter4Ghidra) · [FuzzGen4Ghidra](https://github.com/overkazaf/FuzzGen4Ghidra)：Ghidra 逆向分析插件集
