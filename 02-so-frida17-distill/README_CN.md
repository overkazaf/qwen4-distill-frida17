# 02 · `.so` 静态契约与 Frida 17 动态脚本精训（第二阶段）

**简体中文** · [English](./README.md) · [返回仓库总览](../README_CN.md) · [阶段一：去误拒校准实验](../01-overrefusal-calibration/README_CN.md)

[![Open .so+Frida17 Distillation in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/02-so-frida17-distill/qwen4_distill_frida17_colab_l4.ipynb)

本目录对应系列下篇的垂直技能精训代码：在阶段一解决“肯干活、不乱拒答”之后，通过正向编译（`g++ -shared -fPIC -O2`）提取真实 ELF `.dynsym` 修饰名与结构体字节偏移，配合三层确定性校验器 [`frida17_verifier.py`](./frida17_verifier.py) 微调出专攻 **`.so` ABI 契约分析与 Frida 17 只读观测脚本** 的第二张 ~30 MB LoRA 卡带。

## 快速运行

```bash
cd 02-so-frida17-distill

# 1. 运行 Frida 17 L1/L2/L3 校验器与 18 题门禁离线自检
python3 frida17_verifier.py
python3 eval_m6_local.py --offline-self-test

# 2. 对本地 M6 llama-server 运行 18 题三视图与 9 条配对零退化门禁评测
python3 eval_m6_local.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-so-frida17 \
  --suite full18 \
  --save-receipt candidate_m6.json
```

## 目录文件

- [`qwen4_distill_frida17_colab_l4.ipynb`](./qwen4_distill_frida17_colab_l4.ipynb)：Colab L4+（推荐 A100 / G4）`.so` + Frida 17 蒸馏微调主 Notebook
- [`frida17_verifier.py`](./frida17_verifier.py)：`node --check` + 13 类 Frida 16 废弃接口拦截 + Itanium ABI / 槽位偏移校验器
- [`eval_m6_local.py`](./eval_m6_local.py)：24GB M6 本地 18 题三视图评测与 9 条配对发布门禁
- [`AGENTS.md`](./AGENTS.md)：供开源 `Codex CLI` 自动读取的 `.so` / Frida 17 硬约束规范
- [`architecture_guide.html`](./architecture_guide.html)：离线动静契约图解手册
