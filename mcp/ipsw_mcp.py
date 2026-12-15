#!/usr/bin/env python3
import json
import subprocess
import urllib.request
import zipfile
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("kitsune-ipsw")

DB_FILE = Path("/mnt/kitsune-ipsw/watcher/catalog_db.json")
DOWNLOAD_DIR = Path("/mnt/kitsune-ipsw/downloads")
EXTRACTED_DIR = Path("/mnt/kitsune-ipsw/extracted")

@mcp.tool()
def search_catalog(keyword: str = "UniversalMac", limit: int = 10) -> str:
    """ローカル監視DBからキーワードに一致する最新ビルドを検索します。"""
    if not DB_FILE.exists():
        return "catalog_db.json がまだ生成されていません。watcher を実行してください。"
    db = json.loads(DB_FILE.read_text())
    results = [
        entry for entry in db.get("products", {}).values()
        if any(keyword.lower() in u.lower() for u in entry.get("urls", []))
    ]
    results.sort(key=lambda x: x.get("post_date", ""), reverse=True)
    return json.dumps(results[:limit], indent=2, ensure_ascii=False)

@mcp.tool()
def fetch_device_firmwares(identifier: str = "Mac15,12", limit: int = 5) -> str:
    """ipsw.me API から指定デバイス識別子（例: Mac15,12）の最新IPSW一覧と署名状態を取得します。"""
    url = f"https://api.ipsw.me/v4/device/{identifier}?type=ipsw"
    req = urllib.request.Request(url, headers={"User-Agent": "Kitsune-MCP/1.0"})
    with urllib.request.urlopen(req, timeout=15) as res:
        data = json.loads(res.read().decode("utf-8"))
    simplified = [
        {
            "version": f.get("version"),
            "buildid": f.get("buildid"),
            "signed": f.get("signed"),
            "size_gb": round(f.get("size", 0) / (1024**3), 2),
            "url": f.get("url"),
        }
        for f in data.get("firmwares", [])[:limit]
    ]
    return json.dumps(simplified, indent=2)

@mcp.tool()
def download_ipsw(url: str, filename: str = "") -> str:
    """指定URLのIPSWまたはPKGを /mnt/kitsune-ipsw/downloads にダウンロードします。"""
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    target_name = filename if filename else url.split("/")[-1].split("?")[0]
    out_path = DOWNLOAD_DIR / target_name
    if out_path.exists():
        return f"Already exists: {out_path} ({out_path.stat().st_size} bytes)"
    subprocess.run(["curl", "-fL", "-o", str(out_path), url], check=True)
    return f"Downloaded: {out_path} ({out_path.stat().st_size} bytes)"

@mcp.tool()
def list_ipsw_contents(ipsw_filename: str) -> str:
    """ダウンロード済みIPSW（ZIP）内のファイル一覧を確認します。"""
    ipsw_path = DOWNLOAD_DIR / ipsw_filename
    if not ipsw_path.exists():
        return f"File not found: {ipsw_path}"
    with zipfile.ZipFile(ipsw_path, "r") as zf:
        entries = [
            {"name": info.filename, "size_mb": round(info.file_size / (1024**2), 2)}
            for info in zf.infolist()
        ]
    entries.sort(key=lambda x: x["size_mb"], reverse=True)
    return json.dumps(entries[:30], indent=2)

@mcp.tool()
def extract_dyld_cache_from_ipsw(
    ipsw_filename: str,
    device: str = "Mac15,12",
    arch: str = "arm64e",
    subdir_name: str = "",
) -> str:
    """ipsw CLI を使ってユニバーサルIPSWから AEA 復号・サブキャッシュ展開を一括実行し、dyld_shared_cache を /mnt/kitsune-ipsw/extracted へ抽出します。"""
    ipsw_path = DOWNLOAD_DIR / ipsw_filename
    if not ipsw_path.exists():
        return f"IPSW not found: {ipsw_path}"

    tag = subdir_name if subdir_name else ipsw_path.stem
    out_dir = EXTRACTED_DIR / tag
    out_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        "ipsw", "extract",
        "--dyld",
        "--dyld-arch", arch,
        "--device", device,
        str(ipsw_path),
        "-o", str(out_dir),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        return f"ipsw extract failed (code {res.returncode}):\n{res.stderr}\n{res.stdout}"

    extracted = [
        {"path": str(p.relative_to(EXTRACTED_DIR)), "size_mb": round(p.stat().st_size / (1024**2), 2)}
        for p in out_dir.rglob("*") if p.is_file()
    ]
    return json.dumps({"extracted_to": str(out_dir), "files": extracted, "log": res.stdout}, indent=2)

if __name__ == "__main__":
    mcp.run()
