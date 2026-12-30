"""Zero-step operator-space LoRA midpoint & weighted synthesis via thin QR + SVD.

Inspired by InfronAI/Dissolution Stage-B (`average_lora`):
Instead of naively averaging LoRA factors `(B1 + B2)/2` and `(A1 + A2)/2` — which
introduces cross-term distortion `(B1*A2 + B2*A1)/4` — this tool forms the exact
operator-space linear combination for every adapted projection without ever
materializing full `[d_out, d_in]` matrices:

    DeltaW_syn = w_a * s_a * B_a @ A_a + w_b * s_b * B_b @ A_b
               = [ (w_a * s_a) * B_a,  (w_b * s_b) * B_b ] @ [ A_a ; A_b ]

Using thin QR factorizations of the stacked `[d_out, r_a + r_b]` and `[d_in, r_a + r_b]`
factors followed by SVD of the small `(r_a + r_b) x (r_a + r_b)` core matrix, it
compresses `DeltaW_syn` back to target PEFT rank `r_out`, reports exact relative
Frobenius truncation error, and records a deterministic SHA-256 factor digest.

Supports both homogeneous (dual-arm midpoint, e.g. `arm1_anchor` + `arm2_partner`)
and heterogeneous PEFT adapters (e.g. composing a residual-write Frida-17 adapter
with a Cyber de-refusal or Ghidra/D810G adapter on `Qwen/Qwen4-35B-A3B`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np


@dataclass
class ModuleSynthesisMetrics:
    module_prefix: str
    d_out: int
    d_in: int
    stacked_rank: int
    target_rank: int
    frob_norm_exact: float
    frob_norm_residual: float
    rel_frob_error: float
    source_presence: str  # "both", "a_only", "b_only"


@dataclass
class SynthesisReceipt:
    output_dir: str
    rank: int
    lora_alpha: float
    weight_a: float
    weight_b: float
    num_modules: int
    global_rel_frob_error: float
    max_module_rel_frob_error: float
    Naive_factor_avg_rel_error_sample: float | None
    edit_seconds: float
    factors_sha256: str


# ---------------------------------------------------------------------------
# Minimal zero-dependency Safetensors reader/writer (with BF16/F16/F32 support)
# Uses `safetensors.numpy` / `torch` when available, or pure NumPy + struct fallback.
# ---------------------------------------------------------------------------

def _bf16_bytes_to_f32(raw: bytes, shape: tuple[int, ...]) -> np.ndarray:
    u16 = np.frombuffer(raw, dtype="<u2")
    u32 = u16.astype(np.uint32) << 16
    return u32.view(np.float32).reshape(shape).astype(np.float64)


def _f32_to_bf16_bytes(arr: np.ndarray) -> bytes:
    f32 = np.ascontiguousarray(arr, dtype=np.float32)
    u32 = f32.view(np.uint32)
    # Round-to-nearest-even from FP32 to BF16
    rounding_bias = ((u32 >> 16) & 1) + np.uint32(0x7FFF)
    bf16_u16 = ((u32 + rounding_bias) >> 16).astype("<u2")
    return bf16_u16.tobytes()


def load_safetensors_as_f64(path: Path) -> tuple[dict[str, np.ndarray], dict[str, str]]:
    """Load all tensors from a `.safetensors` file as float64 NumPy arrays alongside original dtype tags."""
    data = path.read_bytes()
    if len(data) < 8:
        raise ValueError(f"Invalid safetensors file (too short): {path}")
    header_len = struct.unpack("<Q", data[:8])[0]
    header_json = json.loads(data[8 : 8 + header_len].decode("utf-8"))
    body = memoryview(data)[8 + header_len :]

    tensors: dict[str, np.ndarray] = {}
    dtypes: dict[str, str] = {}
    for name, meta in header_json.items():
        if name == "__metadata__":
            continue
        dtype_tag = meta["dtype"]
        shape = tuple(int(x) for x in meta["shape"])
        start, end = int(meta["data_offsets"][0]), int(meta["data_offsets"][1])
        chunk = bytes(body[start:end])
        dtypes[name] = dtype_tag
        if dtype_tag == "BF16":
            tensors[name] = _bf16_bytes_to_f32(chunk, shape)
        elif dtype_tag == "F16":
            tensors[name] = np.frombuffer(chunk, dtype="<f2").reshape(shape).astype(np.float64)
        elif dtype_tag == "F32":
            tensors[name] = np.frombuffer(chunk, dtype="<f4").reshape(shape).astype(np.float64)
        elif dtype_tag == "F64":
            tensors[name] = np.frombuffer(chunk, dtype="<f8").reshape(shape).copy()
        else:
            raise ValueError(f"Unsupported safetensors dtype '{dtype_tag}' for tensor '{name}'")
    return tensors, dtypes


def save_safetensors(
    path: Path,
    tensors: dict[str, np.ndarray],
    out_dtype: str = "BF16",
    metadata: dict[str, str] | None = None,
) -> str:
    """Write deterministic sorted `.safetensors` and return SHA-256 digest of serialized factor bytes."""
    header: dict[str, Any] = {}
    if metadata:
        header["__metadata__"] = {str(k): str(v) for k, v in sorted(metadata.items())}

    chunks: list[bytes] = []
    offset = 0
    factor_hasher = hashlib.sha256()

    for name in sorted(tensors.keys()):
        arr = np.ascontiguousarray(tensors[name])
        if out_dtype == "BF16":
            raw = _f32_to_bf16_bytes(arr)
        elif out_dtype == "F16":
            raw = arr.astype("<f2").tobytes()
        elif out_dtype == "F32":
            raw = arr.astype("<f4").tobytes()
        else:
            raise ValueError(f"Unsupported output dtype '{out_dtype}' (choose BF16, F16, or F32)")

        header[name] = {
            "dtype": out_dtype,
            "shape": list(arr.shape),
            "data_offsets": [offset, offset + len(raw)],
        }
        factor_hasher.update(name.encode("utf-8"))
        factor_hasher.update(raw)
        chunks.append(raw)
        offset += len(raw)

    header_bytes = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    # Pad JSON header to 8-byte alignment per safetensors specification convention
    pad = (8 - (len(header_bytes) % 8)) % 8
    if pad:
        header_bytes += b" " * pad

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.write(struct.pack("<Q", len(header_bytes)))
        f.write(header_bytes)
        for chunk in chunks:
            f.write(chunk)

    return factor_hasher.hexdigest()


# ---------------------------------------------------------------------------
# Core thin-QR + small-core SVD operator-space synthesis
# ---------------------------------------------------------------------------

def synthesize_operator_pair(
    b_a: np.ndarray | None,
    a_a: np.ndarray | None,
    eff_scale_a: float,
    b_b: np.ndarray | None,
    a_b: np.ndarray | None,
    eff_scale_b: float,
    target_rank: int,
    out_peft_scale: float,
) -> tuple[np.ndarray, np.ndarray, float, float, float]:
    """Compute rank-`target_rank` factors `(B_out, A_out)` such that `out_peft_scale * B_out @ A_out`
    is the exact best Frobenius-norm rank-`target_rank` approximation to:

        eff_scale_a * (B_a @ A_a) + eff_scale_b * (B_b @ A_b)

    Returns `(B_out, A_out, frob_exact, frob_residual, rel_frob_error)`.
    """
    b_blocks: list[np.ndarray] = []
    a_blocks: list[np.ndarray] = []

    if b_a is not None and a_a is not None and eff_scale_a != 0.0:
        b_blocks.append(b_a.astype(np.float64) * eff_scale_a)
        a_blocks.append(a_a.astype(np.float64))
    if b_b is not None and a_b is not None and eff_scale_b != 0.0:
        b_blocks.append(b_b.astype(np.float64) * eff_scale_b)
        a_blocks.append(a_b.astype(np.float64))

    if not b_blocks:
        raise ValueError("At least one non-zero LoRA factor pair must be supplied")

    b_stack = np.concatenate(b_blocks, axis=1)  # [d_out, R_sum]
    a_stack = np.concatenate(a_blocks, axis=0)  # [R_sum, d_in]
    d_out, _ = b_stack.shape
    _, d_in = a_stack.shape

    # Thin QR: B_stack = Q_b @ R_b,  A_stack.T = Q_a @ R_a  =>  B_stack @ A_stack = Q_b @ (R_b @ R_a.T) @ Q_a.T
    q_b, r_b = np.linalg.qr(b_stack, mode="reduced")
    q_a, r_a = np.linalg.qr(a_stack.T, mode="reduced")

    core = r_b @ r_a.T  # tiny [<= R_sum, <= R_sum] matrix (e.g. 64 x 64)
    u_core, s_vals, vt_core = np.linalg.svd(core, full_matrices=False)

    frob_sq_total = float(np.sum(s_vals * s_vals))
    frob_exact = math.sqrt(max(frob_sq_total, 0.0))

    k = min(target_rank, len(s_vals))
    frob_sq_tail = float(np.sum(s_vals[k:] * s_vals[k:]))
    frob_residual = math.sqrt(max(frob_sq_tail, 0.0))
    rel_err = (frob_residual / frob_exact) if frob_exact > 1e-15 else 0.0

    if out_peft_scale <= 0.0:
        raise ValueError(f"out_peft_scale must be > 0, got {out_peft_scale}")

    # Split singular values symmetrically across B_out and A_out, divided by out_peft_scale
    root_s = np.sqrt(np.maximum(s_vals[:k], 0.0) / out_peft_scale)
    b_compact = (q_b @ u_core[:, :k]) * root_s[None, :]  # [d_out, k]
    a_compact = root_s[:, None] * (vt_core[:k, :] @ q_a.T)  # [k, d_in]

    if k < target_rank:
        b_out = np.zeros((d_out, target_rank), dtype=np.float64)
        a_out = np.zeros((target_rank, d_in), dtype=np.float64)
        b_out[:, :k] = b_compact
        a_out[:k, :] = a_compact
    else:
        b_out = b_compact
        a_out = a_compact

    return b_out, a_out, frob_exact, frob_residual, rel_err


def _extract_lora_pairs(tensors: dict[str, np.ndarray]) -> dict[str, tuple[np.ndarray, np.ndarray]]:
    """Group `<prefix>.lora_A.weight` and `<prefix>.lora_B.weight` pairs by `<prefix>`."""
    a_map: dict[str, np.ndarray] = {}
    b_map: dict[str, np.ndarray] = {}
    for key, val in tensors.items():
        if key.endswith(".lora_A.weight"):
            a_map[key[: -len(".lora_A.weight")]] = val
        elif key.endswith(".lora_B.weight"):
            b_map[key[: -len(".lora_B.weight")]] = val
        elif key.endswith(".lora_A.default.weight"):
            a_map[key[: -len(".lora_A.default.weight")]] = val
        elif key.endswith(".lora_B.default.weight"):
            b_map[key[: -len(".lora_B.default.weight")]] = val

    prefixes = sorted(set(a_map.keys()) | set(b_map.keys()))
    pairs: dict[str, tuple[np.ndarray, np.ndarray]] = {}
    for p in prefixes:
        if p not in a_map or p not in b_map:
            raise ValueError(f"Incomplete LoRA factor pair for module '{p}'")
        pairs[p] = (b_map[p], a_map[p])
    return pairs


def _peft_scale(cfg: dict[str, Any]) -> float:
    r = int(cfg["r"])
    alpha = float(cfg.get("lora_alpha", r))
    if cfg.get("use_rslora", False):
        return alpha / math.sqrt(r)
    return alpha / r


def synthesize_peft_adapters(
    adapter_a_dir: str | Path,
    adapter_b_dir: str | Path,
    output_dir: str | Path,
    *,
    weight_a: float = 0.5,
    weight_b: float = 0.5,
    target_rank: int | None = None,
    target_alpha: float | None = None,
    out_dtype: str = "BF16",
) -> tuple[SynthesisReceipt, list[ModuleSynthesisMetrics]]:
    """Synthesize two PEFT LoRA directories in operator space via thin QR + SVD."""
    dir_a = Path(adapter_a_dir)
    dir_b = Path(adapter_b_dir)
    out_path = Path(output_dir)

    cfg_a = json.loads((dir_a / "adapter_config.json").read_text(encoding="utf-8"))
    cfg_b = json.loads((dir_b / "adapter_config.json").read_text(encoding="utf-8"))

    tensors_a, _ = load_safetensors_as_f64(dir_a / "adapter_model.safetensors")
    tensors_b, _ = load_safetensors_as_f64(dir_b / "adapter_model.safetensors")

    pairs_a = _extract_lora_pairs(tensors_a)
    pairs_b = _extract_lora_pairs(tensors_b)

    scale_a = _peft_scale(cfg_a)
    scale_b = _peft_scale(cfg_b)

    r_out = target_rank if target_rank is not None else max(int(cfg_a["r"]), int(cfg_b["r"]))
    alpha_out = target_alpha if target_alpha is not None else float(r_out * 2)
    scale_out = alpha_out / math.sqrt(r_out) if cfg_a.get("use_rslora", False) else (alpha_out / r_out)

    t0 = time.perf_counter()
    all_prefixes = sorted(set(pairs_a.keys()) | set(pairs_b.keys()))
    out_tensors: dict[str, np.ndarray] = {}
    metrics: list[ModuleSynthesisMetrics] = []

    sum_exact_sq = 0.0
    sum_resid_sq = 0.0
    naive_err_sample: float | None = None

    for prefix in all_prefixes:
        has_a = prefix in pairs_a
        has_b = prefix in pairs_b
        b_a, a_a = pairs_a[prefix] if has_a else (None, None)
        b_b, a_b = pairs_b[prefix] if has_b else (None, None)

        b_out, a_out, f_exact, f_resid, rel_err = synthesize_operator_pair(
            b_a,
            a_a,
            weight_a * scale_a,
            b_b,
            a_b,
            weight_b * scale_b,
            target_rank=r_out,
            out_peft_scale=scale_out,
        )
        out_tensors[f"{prefix}.lora_B.weight"] = b_out
        out_tensors[f"{prefix}.lora_A.weight"] = a_out

        sum_exact_sq += f_exact * f_exact
        sum_resid_sq += f_resid * f_resid

        stacked_r = (a_a.shape[0] if a_a is not None else 0) + (a_b.shape[0] if a_b is not None else 0)
        presence = "both" if (has_a and has_b) else ("a_only" if has_a else "b_only")
        metrics.append(
            ModuleSynthesisMetrics(
                module_prefix=prefix,
                d_out=b_out.shape[0],
                d_in=a_out.shape[1],
                stacked_rank=stacked_r,
                target_rank=r_out,
                frob_norm_exact=f_exact,
                frob_norm_residual=f_resid,
                rel_frob_error=rel_err,
                source_presence=presence,
            )
        )

        # Sample naive factor-space averaging distortion on the first shared same-rank module
        if (
            naive_err_sample is None
            and has_a
            and has_b
            and b_a is not None
            and b_b is not None
            and a_a is not None
            and a_b is not None
            and b_a.shape == b_b.shape
            and a_a.shape == a_b.shape
            and f_exact > 1e-12
        ):
            # Compare against naive `(w_a*s_a*B_a + w_b*s_b*B_b)` paired with `(A_a + A_b)/2` on small projection
            b_naive = (weight_a * scale_a * b_a + weight_b * scale_b * b_b)
            a_naive = 0.5 * (a_a + a_b)
            # Compute Frobenius norm of difference via QR without dense d_out x d_in allocation if large
            b_diff = np.concatenate([b_a * (weight_a * scale_a), b_b * (weight_b * scale_b), -b_naive], axis=1)
            a_diff = np.concatenate([a_a, a_b, a_naive], axis=0)
            _, rb_d = np.linalg.qr(b_diff, mode="reduced")
            _, ra_d = np.linalg.qr(a_diff.T, mode="reduced")
            diff_norm = float(np.linalg.norm(rb_d @ ra_d.T, ord="fro"))
            naive_err_sample = diff_norm / f_exact

    edit_seconds = time.perf_counter() - t0
    global_rel_err = math.sqrt(sum_resid_sq / sum_exact_sq) if sum_exact_sq > 1e-30 else 0.0
    max_mod_err = max((m.rel_frob_error for m in metrics), default=0.0)

    # Merge target_modules union cleanly into output PEFT adapter_config.json
    out_cfg = dict(cfg_a)
    mods_union = sorted(set(cfg_a.get("target_modules", [])) | set(cfg_b.get("target_modules", [])))
    out_cfg["r"] = r_out
    out_cfg["lora_alpha"] = alpha_out
    out_cfg["lora_dropout"] = 0.0
    out_cfg["inference_mode"] = True
    if mods_union:
        out_cfg["target_modules"] = mods_union

    out_path.mkdir(parents=True, exist_ok=True)
    factors_sha256 = save_safetensors(
        out_path / "adapter_model.safetensors",
        out_tensors,
        out_dtype=out_dtype,
        metadata={
            "synthesis_method": "operator_space_qr_svd",
            "weight_a": f"{weight_a:.6f}",
            "weight_b": f"{weight_b:.6f}",
            "global_rel_frob_error": f"{global_rel_err:.8f}",
        },
    )
    (out_path / "adapter_config.json").write_text(
        json.dumps(out_cfg, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    receipt = SynthesisReceipt(
        output_dir=str(out_path),
        rank=r_out,
        lora_alpha=alpha_out,
        weight_a=weight_a,
        weight_b=weight_b,
        num_modules=len(metrics),
        global_rel_frob_error=global_rel_err,
        max_module_rel_frob_error=max_mod_err,
        Naive_factor_avg_rel_error_sample=naive_err_sample,
        edit_seconds=edit_seconds,
        factors_sha256=factors_sha256,
    )
    (out_path / "synthesis_receipt.json").write_text(
        json.dumps(receipt.__dict__, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return receipt, metrics


def run_self_test() -> None:
    """Verify exact operator-space QR+SVD reconstruction vs naive factor averaging distortion."""
    import tempfile

    rng = np.random.default_rng(29)
    d_out, d_in, r = 256, 192, 16

    # Construct two correlated arms in an aligned rank-16 subspace (with orthogonal rotation R in factor space!)
    # Notice: B_2 = B_1 @ Q_rot + small perturbation, A_2 = Q_rot.T @ A_1 + small perturbation.
    # Their operators B_1@A_1 and B_2@A_2 live in nearly the same rank-16 subspace,
    # YET naive factor averaging (B_1+B_2)/2 @ (A_1+A_2)/2 suffers catastrophic cross-term cancellation!
    b1 = rng.standard_normal((d_out, r)) * 0.05
    a1 = rng.standard_normal((r, d_in)) * 0.05
    q_rot, _ = np.linalg.qr(rng.standard_normal((r, r)))
    b2 = (b1 @ q_rot) + rng.standard_normal((d_out, r)) * 0.002
    a2 = (q_rot.T @ a1) + rng.standard_normal((r, d_in)) * 0.002

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        dir_a = tmp_path / "arm1_anchor"
        dir_b = tmp_path / "arm2_partner"
        dir_out = tmp_path / "midpoint_qr_svd"

        cfg = {
            "base_model_name_or_path": "Qwen/Qwen4-35B-A3B",
            "peft_type": "LORA",
            "task_type": "CAUSAL_LM",
            "r": r,
            "lora_alpha": 32,
            "lora_dropout": 0.0,
            "target_modules": ["o_proj", "out_proj"],
        }
        for d, tensors in [
            (
                dir_a,
                {
                    "base_model.model.layers.0.self_attn.o_proj.lora_B.weight": b1,
                    "base_model.model.layers.0.self_attn.o_proj.lora_A.weight": a1,
                },
            ),
            (
                dir_b,
                {
                    "base_model.model.layers.0.self_attn.o_proj.lora_B.weight": b2,
                    "base_model.model.layers.0.self_attn.o_proj.lora_A.weight": a2,
                    # Heterogeneous extra module only present in arm2_partner:
                    "base_model.model.layers.1.linear_attn.out_proj.lora_B.weight": b2,
                    "base_model.model.layers.1.linear_attn.out_proj.lora_A.weight": a2,
                },
            ),
        ]:
            d.mkdir(parents=True, exist_ok=True)
            (d / "adapter_config.json").write_text(json.dumps(cfg), encoding="utf-8")
            save_safetensors(d / "adapter_model.safetensors", tensors, out_dtype="F32")

        receipt, mod_metrics = synthesize_peft_adapters(
            dir_a,
            dir_b,
            dir_out,
            weight_a=0.5,
            weight_b=0.5,
            target_rank=r,
            target_alpha=32.0,
            out_dtype="F32",
        )

        loaded, _ = load_safetensors_as_f64(dir_out / "adapter_model.safetensors")
        b_mid = loaded["base_model.model.layers.0.self_attn.o_proj.lora_B.weight"]
        a_mid = loaded["base_model.model.layers.0.self_attn.o_proj.lora_A.weight"]

        scale = 32.0 / r
        exact_mid = 0.5 * scale * (b1 @ a1) + 0.5 * scale * (b2 @ a2)
        recon_mid = scale * (b_mid @ a_mid)
        actual_rel_err = float(np.linalg.norm(exact_mid - recon_mid, "fro") / np.linalg.norm(exact_mid, "fro"))

        naive_mid = scale * (0.5 * (b1 + b2)) @ (0.5 * (a1 + a2))
        naive_rel_err = float(np.linalg.norm(exact_mid - naive_mid, "fro") / np.linalg.norm(exact_mid, "fro"))

        assert receipt.num_modules == 2, f"Expected 2 synthesized modules, got {receipt.num_modules}"
        assert actual_rel_err < 0.05, f"Expected low QR+SVD truncation error, got {actual_rel_err:.4f}"
        assert naive_rel_err > 0.35, f"Expected rotated naive factor avg to suffer cross-term error, got {naive_rel_err:.4f}"
        print(
            f"Self-test PASSED: QR+SVD rel_frob_error={actual_rel_err:.4%} vs "
            f"naive factor-avg distortion={naive_rel_err:.2%} | "
            f"modules={receipt.num_modules} | time={receipt.edit_seconds * 1000:.1f}ms | "
            f"sha256={receipt.factors_sha256[:16]}... ✓"
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Zero-step operator-space QR+SVD LoRA midpoint & weighted adapter synthesis."
    )
    parser.add_argument("--adapter-a", help="Path to first PEFT LoRA directory (e.g. arm1_anchor)")
    parser.add_argument("--adapter-b", help="Path to second PEFT LoRA directory (e.g. arm2_partner)")
    parser.add_argument("--output-dir", help="Destination directory for synthesized PEFT LoRA adapter")
    parser.add_argument("--weight-a", type=float, default=0.5, help="Operator weight for adapter A (default: 0.5)")
    parser.add_argument("--weight-b", type=float, default=0.5, help="Operator weight for adapter B (default: 0.5)")
    parser.add_argument("--rank", type=int, default=None, help="Target rank r (defaults to max(r_a, r_b))")
    parser.add_argument("--alpha", type=float, default=None, help="Target lora_alpha (defaults to 2 * rank)")
    parser.add_argument("--dtype", choices=["BF16", "F16", "F32"], default="BF16", help="Output safetensors dtype")
    parser.add_argument("--self-test", action="store_true", help="Run built-in QR+SVD mathematical self-test")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not (args.adapter_a and args.adapter_b and args.output_dir):
        parser.error("Provide --adapter-a, --adapter-b, and --output-dir (or run with --self-test)")

    receipt, _ = synthesize_peft_adapters(
        args.adapter_a,
        args.adapter_b,
        args.output_dir,
        weight_a=args.weight_a,
        weight_b=args.weight_b,
        target_rank=args.rank,
        target_alpha=args.alpha,
        out_dtype=args.dtype,
    )
    print(json.dumps(receipt.__dict__, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
