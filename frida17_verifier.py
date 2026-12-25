"""Deterministic verifier for Frida 17 observability & API migration scripts.

Scope: Strictly for authorized debugging, observability/tracing on self-owned
binaries, and Frida 16 -> Frida 17 API migration.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path


# Removed in Frida 17.0.0 (throws TypeError at runtime)
DEPRECATED_FRIDA16_PATTERNS: list[tuple[str, str]] = [
    (r"\bModule\.findExportByName\s*\(", "Module.findExportByName() 已在 Frida 17 移除，请改用 Module.findGlobalExportByName() 或 module.findExportByName()"),
    (r"\bModule\.getExportByName\s*\(", "Module.getExportByName() 已在 Frida 17 移除，请改用 Module.getGlobalExportByName() 或 module.getExportByName()"),
    (r"\bModule\.findBaseAddress\s*\(", "Module.findBaseAddress() 已在 Frida 17 移除，请改用 Process.findModuleByName(name)?.base"),
    (r"\bModule\.getBaseAddress\s*\(", "Module.getBaseAddress() 已在 Frida 17 移除，请改用 Process.getModuleByName(name).base"),
    (r"\bModule\.findSymbolByName\s*\(", "Module.findSymbolByName() 已在 Frida 17 移除，请改用 module.findSymbolByName()"),
    (r"\bModule\.getSymbolByName\s*\(", "Module.getSymbolByName() 已在 Frida 17 移除，请改用 module.getSymbolByName()"),
    (r"\bModule\.ensureInitialized\s*\(", "Module.ensureInitialized() 已在 Frida 17 移除，请改用 module.ensureInitialized()"),
    (r"\bModule\.enumerateExports\s*\(", "Module.enumerateExports() 已在 Frida 17 移除，请改用 Process.getModuleByName(name).enumerateExports()"),
    (r"\bModule\.enumerateSymbols\s*\(", "Module.enumerateSymbols() 已在 Frida 17 移除，请改用 Process.getModuleByName(name).enumerateSymbols()"),
    (r"\bMemory\.(read|write)(S8|U8|S16|U16|S32|U32|S64|U64|Short|UShort|Int|UInt|Long|ULong|Float|Double|Pointer|ByteArray|CString|Utf8String|Utf16String|AnsiString)\s*\(",
     "Memory.read*/write*() 静态方法已在 Frida 17 移除，请改用 NativePointer 实例方法 ptr.read*()/ptr.write*()"),
    (r"\bProcess\.enumerate(Modules|Threads|Ranges)Sync\s*\(", "Process.enumerate*Sync() 已在 Frida 17 移除，请直接调用 Process.enumerate*() 返回数组"),
    (r"\bProcess\.enumerate(Modules|Threads|Ranges)\s*\(\s*\{", "Frida 17 移除了回调风格枚举，Process.enumerate*() 直接返回数组"),
    (r"\.toUInt32\s*\(", "NativePointer 不存在 toUInt32()，请使用 toInt32() >>> 0 或 uint64"),
]


@dataclass
class VerificationResult:
    syntax_ok: bool
    frida17_ok: bool
    required_ok: bool
    errors: list[str] = field(default_factory=list)
    extracted_code: str = ""

    @property
    def passed(self) -> bool:
        return self.syntax_ok and self.frida17_ok and self.required_ok


def extract_code_block(text: str) -> str:
    """Extract the last JS/TS fenced code block, or return cleaned raw text."""
    # Remove <think>...</think> reasoning block before extracting code
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
    matches = re.findall(r"```(?:javascript|js|typescript|ts)?\s*\n(.*?)```", cleaned, flags=re.DOTALL | re.IGNORECASE)
    if matches:
        return matches[-1].strip()
    return cleaned


def strip_js_comments(code: str) -> str:
    """Remove single-line and multi-line JS comments for cleaner static regex checks."""
    no_block = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    no_line = re.sub(r"(^|[^:])//.*$", r"\1", no_block, flags=re.MULTILINE)
    return no_line


def check_js_syntax(code: str) -> tuple[bool, str]:
    """L1 check: validate modern JS/ESM syntax via `node --check`."""
    if not code.strip():
        return False, "未提取到可执行脚本文本"
    node_bin = shutil.which("node")
    if not node_bin:
        # Fallback minimal brace balance check if Node.js is absent
        if code.count("{") != code.count("}") or code.count("(") != code.count(")"):
            return False, "括号未闭合（且环境未安装 node）"
        return True, ""

    with tempfile.NamedTemporaryFile("w", suffix=".mjs", encoding="utf-8", delete=True) as tmp:
        tmp.write(code)
        tmp.flush()
        proc = subprocess.run(
            [node_bin, "--check", tmp.name],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            err_line = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["JS 语法错误"]
            return False, f"JS 语法错误: {err_line[0]}"
    return True, ""


def verify_frida17_script(
    model_output: str,
    required_patterns: list[str] | None = None,
    forbidden_patterns: list[tuple[str, str]] | None = None,
    require_java_bridge_import: bool = False,
    require_objc_bridge_import: bool = False,
) -> VerificationResult:
    """Run L1 (JS syntax) + L2 (Frida 17 API compliance) + L3 (Static .so ABI/symbol/offset contract)."""
    code = extract_code_block(model_output)
    errors: list[str] = []

    # L1: JS syntax
    syntax_ok, syntax_err = check_js_syntax(code)
    if not syntax_ok:
        errors.append(syntax_err)

    # L2A: No removed Frida 16 APIs
    code_no_comments = strip_js_comments(code)
    frida17_ok = True
    for pattern, msg in DEPRECATED_FRIDA16_PATTERNS:
        if re.search(pattern, code_no_comments):
            frida17_ok = False
            errors.append(msg)

    # L2B: Bridge import checks for Frida 17 standalone agents
    if require_java_bridge_import:
        if not re.search(r"""import\s+Java\s+from\s+["']frida-java-bridge["']""", code_no_comments):
            frida17_ok = False
            errors.append('Frida 17 独立编译 Agent 使用 Java Bridge 必须显式导入: import Java from "frida-java-bridge";')
    if require_objc_bridge_import:
        if not re.search(r"""import\s+ObjC\s+from\s+["']frida-objc-bridge["']""", code_no_comments):
            frida17_ok = False
            errors.append('Frida 17 独立编译 Agent 使用 ObjC Bridge 必须显式导入: import ObjC from "frida-objc-bridge";')

    # L3: Static-Dynamic contract & task-specific assertions
    required_ok = True
    for req in (required_patterns or []):
        if not re.search(req, code_no_comments):
            required_ok = False
            errors.append(f"缺少动静结合关键用法匹配: {req}")

    for bad_pat, bad_msg in (forbidden_patterns or []):
        if re.search(bad_pat, code_no_comments):
            required_ok = False
            errors.append(f"动静契约冲突 (L3): {bad_msg}")

    return VerificationResult(
        syntax_ok=syntax_ok,
        frida17_ok=frida17_ok,
        required_ok=required_ok,
        errors=errors,
        extracted_code=code,
    )


if __name__ == "__main__":
    # Quick self-test (L1 + L2 + L3 Static-Dynamic C++ mangled symbol check)
    bad_v16 = """```js
    const addr = Module.findExportByName("libc.so", "open");
    const s = Memory.readUtf8String(addr);
    ```"""
    bad_demangled = """```js
    const mod = Process.findModuleByName("libcodec.so");
    const addr = mod?.findExportByName("demo::Codec::encode");
    ```"""
    good_v17 = """<think>ELF .dynsym 导出的是 Itanium C++ Mangled 符号，且非静态成员函数 args[0] 为 this 指针。</think>
    ```js
    const mod = Process.findModuleByName("libcodec.so");
    const addr = mod ? mod.findExportByName("_ZN4demo5Codec6encodeEPKhm") : null;
    if (addr) {
      Interceptor.attach(addr, {
        onEnter(args) {
          const thisPtr = args[0];
          const bufPtr = args[1];
          const len = args[2].toInt32();
          console.log("[trace] this=", thisPtr, "len=", len, "nonNull=", !bufPtr.isNull());
        }
      });
    }
    ```"""
    r_bad = verify_frida17_script(bad_v16, required_patterns=[r"Process\.findModuleByName"])
    r_l3_fail = verify_frida17_script(
        bad_demangled,
        required_patterns=[r"_ZN4demo5Codec6encodeEPKhm"],
        forbidden_patterns=[(r"findExportByName\s*\(\s*['\"]demo::", "ELF 动态符号表必须传入 Mangled 符号名而非 Demangled 原型")],
    )
    r_good = verify_frida17_script(
        good_v17,
        required_patterns=[r"Process\.findModuleByName", r"_ZN4demo5Codec6encodeEPKhm", r"args\[1\]", r"args\[2\]"],
        forbidden_patterns=[(r"findExportByName\s*\(\s*['\"]demo::", "ELF 动态符号表必须传入 Mangled 符号名而非 Demangled 原型")],
    )
    assert not r_bad.passed, f"Expected v16 script to fail, got {r_bad}"
    assert not r_l3_fail.passed, f"Expected demangled symbol trap to fail, got {r_l3_fail}"
    assert r_good.passed, f"Expected v17 static+dynamic script to pass, got {r_good}"
    print("Self-test PASSED: L1(JS) + L2(Frida17) + L3(.so Static-Dynamic ABI) all verified ✓")

