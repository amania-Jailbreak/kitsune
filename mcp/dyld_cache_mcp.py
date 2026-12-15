#!/usr/bin/env python3
import json
import subprocess
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("kitsune-dyld-cache")

EXTRACTED_DIR = Path("/mnt/kitsune-ipsw/extracted")

def _run_ipsw(args: list[str]) -> str:
    res = subprocess.run(["ipsw", *args], capture_output=True, text=True)
    if res.returncode != 0:
        return f"Error (code {res.returncode}):\n{res.stderr}\n{res.stdout}"
    return res.stdout

@mcp.tool()
def list_extracted_binaries() -> str:
    """/mnt/kitsune-ipsw/extracted 配下の解析可能な dyld_shared_cache 一覧を返します。"""
    if not EXTRACTED_DIR.exists():
        return "[]"
    files = [
        {"path": str(p.relative_to(EXTRACTED_DIR)), "size_mb": round(p.stat().st_size / (1024**2), 2)}
        for p in EXTRACTED_DIR.rglob("*")
        if p.is_file() and not p.name.endswith(tuple(f".{i:02d}" for i in range(1, 99)))
    ]
    return json.dumps(files, indent=2)

@mcp.tool()
def inspect_dyld_info(relative_path: str, dylib_filter: str = "") -> str:
    """dyld_shared_cache のヘッダ情報および内包されている dylib 一覧（フィルタ可）を取得します。"""
    target = EXTRACTED_DIR / relative_path
    if not target.exists():
        return f"Not found: {target}"
    out = _run_ipsw(["dyld", "info", str(target)])
    if dylib_filter:
        lines = [line for line in out.splitlines() if dylib_filter.lower() in line.lower()]
        return "\n".join(lines[:100])
    return "\n".join(out.splitlines()[:120])

@mcp.tool()
def search_symbols(relative_path: str, symbol_pattern: str, image_name: str = "") -> str:
    """dyld_shared_cache 内のシンボルを部分一致（大文字小文字無視）で検索し、仮想アドレスを返します。

    ipsw dyld symaddr は完全一致のみのため、まずイメージのシンボルテーブル
    (ipsw dyld macho --symbols) を取得して部分一致で絞り込みます。
    該当が無い場合のみ symaddr による完全一致フォールバックを行います。
    """
    target = EXTRACTED_DIR / relative_path
    if not target.exists():
        return f"Not found: {target}"
    needle = symbol_pattern.lower()

    matched: list[str] = []
    if image_name:
        out = _run_ipsw(["dyld", "macho", str(target), image_name, "--symbols"])
        if not out.startswith("Error (code"):
            for line in out.splitlines():
                if needle in line.lower():
                    matched.append(line.strip())
                    if len(matched) >= 100:
                        break
        if matched:
            return "\n".join(matched)
        return f"No symbols matching '{symbol_pattern}' in {image_name}"

    # image_name 未指定: 完全一致フォールバック（全イメージ対象）
    out = _run_ipsw(["dyld", "symaddr", str(target), symbol_pattern])
    if out.startswith("Error (code"):
        return out
    return "\n".join(out.splitlines()[:100]) if out.strip() else f"No symbols matching '{symbol_pattern}'"

@mcp.tool()
def disassemble_symbol_or_va(
    relative_path: str,
    symbol_or_vaddr: str,
    image_name: str = "libsystem_kernel.dylib",
    instructions: int = 40,
) -> str:
    """指定シンボル名または仮想アドレス（0x...）から ARM64 命令を逆アセンブルします。"""
    target = EXTRACTED_DIR / relative_path
    if not target.exists():
        return f"Not found: {target}"
    cmd = ["dyld", "disass", str(target), "--count", str(instructions)]
    if symbol_or_vaddr.startswith("0x"):
        cmd.extend(["--vaddr", symbol_or_vaddr])
    else:
        cmd.extend(["--symbol", symbol_or_vaddr])
        if image_name:
            cmd.extend(["--symbol-image", image_name])
    return _run_ipsw(cmd)

@mcp.tool()
def inspect_embedded_macho(relative_path: str, image_name: str = "libsystem_kernel.dylib") -> str:
    """dyld_shared_cache 内の特定 dylib の Mach-O セグメント・ロードコマンド構造を表示します。"""
    target = EXTRACTED_DIR / relative_path
    if not target.exists():
        return f"Not found: {target}"
    return _run_ipsw(["dyld", "macho", str(target), image_name])

if __name__ == "__main__":
    mcp.run()
