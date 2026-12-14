#!/usr/bin/env python3
"""Build aibroker-fpk: Go static binaries -> fnOS FPK (amd64 + arm64).

Usage:
    python build.py            # full build
    python build.py --skip-go  # reuse existing overlay binaries
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _env_path(name: str, fallback: str) -> Path:
    p = Path(os.environ.get(name, fallback))
    return p if p.is_absolute() else ROOT / p


# 可用环境变量覆盖：FPK_SKILL_DIR、GO_EXE
SKILL = _env_path("FPK_SKILL_DIR", r"C:\path\to\fn-fpk-builder-skill")
FPK_SCRIPT = SKILL / "scripts" / "fpk.py"

APPNAME = "aibroker"
VERSION = "1.1.13"
FNPACK_VERSION = "1.2.3"
FNPACK_SHA256 = "d7af4bd716b009c58f5bcd931615f39db121e7d4b75dc759e575c4fb2879b6ee"
FNPACK_URL = "https://static2.fnnas.com/fnpack/fnpack-1.2.3-windows-amd64"
GO_WINDOWS = _env_path("GO_EXE", r"C:\path\to\go1.25.0\bin\go.exe")

ARCHES = {"amd64": 62, "arm64": 183}  # ELF e_machine


def log(msg):
    print(msg, flush=True)


def die(msg, code=1):
    print("[错误] " + msg, file=sys.stderr, flush=True)
    sys.exit(code)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_go():
    if GO_WINDOWS.is_file():
        return str(GO_WINDOWS)
    g = shutil.which("go")
    if g:
        return g
    die("找不到 Go 工具链；请安装 Go 1.25 或修改 build.py 的 GO_WINDOWS。")


def ensure_fnpack():
    dest = ROOT / "tools" / "fnpack.exe"
    if dest.is_file() and sha256_file(dest) == FNPACK_SHA256:
        log(f"  fnpack 已校验：{dest}")
        return dest
    if dest.is_file():
        log("  本地 fnpack 哈希不符，重新下载官方版本 ...")
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        log("  下载官方 fnpack 1.2.3 (windows-amd64) ...")
    tmp = dest.with_suffix(".download")
    try:
        urllib.request.urlretrieve(FNPACK_URL, str(tmp))
    except Exception as e:
        die(f"fnpack 下载失败：{e}")
    actual = sha256_file(tmp)
    if actual != FNPACK_SHA256:
        tmp.unlink(missing_ok=True)
        die(f"fnpack SHA-256 不匹配！期望 {FNPACK_SHA256}，实际 {actual}。拒绝使用未校验二进制。")
    os.replace(tmp, dest)
    log(f"  fnpack 校验通过：{actual}")
    return dest


def verify_elf(path, arch):
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        die(f"{path} 不是 ELF 文件")
    machine = int.from_bytes(head[18:20], "little")
    expected = ARCHES[arch]
    if machine != expected:
        die(f"{path} 的 ELF e_machine={machine}，期望 {expected} ({arch})")
    log(f"  ELF 校验通过：{path.name} machine={machine}")


def build_go(go, arch):
    out = ROOT / "overlays" / arch / "app" / "bin" / APPNAME
    out.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "CGO_ENABLED": "0",
        "GOOS": "linux",
        "GOARCH": arch,
        "GOFLAGS": "-mod=vendor",
    })
    log(f"  编译 {arch} -> {out}")
    r = subprocess.run(
        [go, "build", "-trimpath", "-ldflags=-s -w", "-o", str(out), "./src"],
        cwd=str(ROOT), env=env, capture_output=True, text=True,
    )
    if r.returncode != 0:
        die(f"Go 编译 {arch} 失败：\n{r.stdout}\n{r.stderr}")
    verify_elf(out, arch)
    try:
        out.chmod(0o755)
    except Exception:
        pass
    return out


def make_icons(staging):
    try:
        from PIL import Image
    except ImportError:
        die("需要 Pillow 生成图标：python -m pip install Pillow")
    src = ROOT / "assets" / "ICON.PNG"
    if not src.is_file():
        die(f"缺少图标源：{src}")
    im = Image.open(src).convert("RGBA")
    targets = [
        (staging / "ICON.PNG", 64),
        (staging / "ICON_256.PNG", 256),
        (staging / "app" / "ui" / "images" / "icon_64.png", 64),
        (staging / "app" / "ui" / "images" / "icon_256.png", 256),
    ]
    for path, size in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        im.resize((size, size), Image.LANCZOS).save(path, "PNG")
    log("  图标已生成（64/256 各两份）")


def normalize_lf(root):
    for p in root.rglob("*"):
        if not p.is_file() or p.suffix.lower() in (".png", ".jpg", ".gz", ".ico"):
            continue
        data = p.read_bytes()
        if b"\x00" in data[:4096]:
            continue
        new = data.replace(b"\r\n", b"\n")
        if new != data:
            p.write_bytes(new)


def find_bash():
    candidates = [
        r"C:\Program Files\Git\usr\bin\bash.exe",
        r"C:\Program Files\Git\bin\bash.exe",
        "/bin/bash", "/usr/bin/bash",
    ]
    for c in candidates:
        if Path(c).is_file():
            return c
    return shutil.which("bash")


def stage_project():
    staging = ROOT / "build" / "package"
    if staging.exists():
        shutil.rmtree(staging)
    staging.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(ROOT / "template", staging)
    log(f"  构建目录：{staging}")

    mf = staging / "manifest"
    text = mf.read_text(encoding="utf-8").replace("{{VERSION}}", VERSION)
    if "{{" in text:
        die("manifest 仍有未回填占位符")
    mf.write_text(text, encoding="utf-8")

    make_icons(staging)
    normalize_lf(staging)

    for rel in ["config/privilege", "config/resource", "app/config/privilege",
                "app/config/resource", "app/ui/config",
                "wizard/install", "wizard/config", "wizard/uninstall"]:
        p = staging / rel
        try:
            json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:
            die(f"JSON 非法：{rel} -> {e}")

    entry = ""
    for line in mf.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^desktop_applaunchname\s*=\s*(.*)$", line.strip())
        if m:
            entry = m.group(1).strip()
    ui_cfg = json.loads((staging / "app" / "ui" / "config").read_text(encoding="utf-8"))
    if entry not in ui_cfg.get(".url", {}):
        die(f"desktop_applaunchname={entry} 与 app/ui/config 入口不匹配")

    for keeper in staging.rglob(".gitkeep"):
        keeper.unlink()

    bash = find_bash()
    if bash:
        for f in sorted((staging / "cmd").iterdir()):
            r = subprocess.run([bash, "-n", str(f)], capture_output=True, text=True)
            if r.returncode != 0:
                die(f"bash -n 失败：{f.name}\n{r.stderr}")
        log("  bash -n 通过：9 个生命周期脚本")
    else:
        log("  未找到 bash，跳过语法预检")
    return staging


def collect_files(root):
    out = {}
    if not root.is_dir():
        return out
    for p in root.rglob("*"):
        if p.is_file():
            out[p.relative_to(root).as_posix()] = p
    return out


def add_bytes(tar, name, data, mode=0o644):
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = 0
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    ti.type = tarfile.REGTYPE
    tar.addfile(ti, io.BytesIO(data))


def add_dir(tar, name):
    ti = tarfile.TarInfo(name.rstrip("/") + "/")
    ti.mode = 0o755
    ti.mtime = 0
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    ti.type = tarfile.DIRTYPE
    tar.addfile(ti)


def package_fpk(staging, arch, out_dir):
    """Build the .fpk directly with correct POSIX modes.

    Windows filesystems cannot carry exec bits, so fnpack's staging validator
    rejects cmd/* there. The resulting archive is validated with the skill's
    fpk.py inspect, which reads modes from the tar headers.
    """
    overlay = ROOT / "overlays" / arch
    app_files = collect_files(staging / "app")
    app_files.update(collect_files(overlay / "app"))  # arch binary overrides

    app_buf = io.BytesIO()
    with tarfile.open(fileobj=app_buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for d in ("bin", "config", "ui", "ui/images"):
            add_dir(tf, d)
        for rel, path in sorted(app_files.items()):
            data = path.read_bytes()
            mode = 0o755 if (rel == "bin/" + APPNAME or "/bin/" in rel) else 0o644
            add_bytes(tf, rel, data, mode)
    app_bytes = app_buf.getvalue()

    manifest = (staging / "manifest").read_text(encoding="utf-8")
    manifest = re.sub(r"^platform\s*=.*$", "platform = arm" if arch == "arm64" else "platform = x86",
                      manifest, flags=re.M)
    manifest = re.sub(r"^checksum\s*=.*\n?", "", manifest, flags=re.M)
    manifest += f"checksum = {hashlib.md5(app_bytes).hexdigest()}\n"

    fpk = out_dir / f"{APPNAME}-{VERSION}-fnos-{arch}.fpk"
    with tarfile.open(fpk, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        add_bytes(tf, "manifest", manifest.replace("\n", "\r\n").encode("utf-8"))
        add_bytes(tf, "app.tgz", app_bytes)
        for d in ("app", "config", "cmd", "wizard"):
            add_dir(tf, d)
        for rel, path in sorted(collect_files(staging / "cmd").items()):
            add_bytes(tf, "cmd/" + rel, path.read_bytes(), 0o755)
        for name in ("privilege", "resource"):
            p = staging / "config" / name
            add_bytes(tf, "config/" + name, p.read_bytes())
        for name in ("install", "config", "uninstall"):
            p = staging / "wizard" / name
            add_bytes(tf, "wizard/" + name, p.read_bytes())
        add_bytes(tf, "ICON.PNG", (staging / "ICON.PNG").read_bytes())
        add_bytes(tf, "ICON_256.PNG", (staging / "ICON_256.PNG").read_bytes())
    (out_dir / (fpk.name + ".sha256")).write_text(
        sha256_file(fpk) + "  " + fpk.name + "\n", encoding="utf-8")
    return fpk


def run_skill(args):
    cmd = [sys.executable, str(FPK_SCRIPT)] + args
    # fpk.py may emit package metadata containing emoji/CJK. Windows Python
    # otherwise decodes the pipe with the active GBK code page and can fail
    # before the JSON report reaches the builder.
    r = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if r.returncode != 0:
        die(f"skill 命令失败：{' '.join(cmd)}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def main():
    ap = argparse.ArgumentParser(description="aibroker -> fnOS FPK 构建")
    ap.add_argument("--skip-go", action="store_true", help="复用已有 overlay 二进制")
    args = ap.parse_args()

    if not FPK_SCRIPT.is_file():
        die(f"找不到 FPK skill：{FPK_SCRIPT}")
    dist = ROOT / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    log("=" * 60)
    log(f"aibroker {VERSION} -> fnOS FPK (amd64 + arm64)")
    log("=" * 60)

    go = find_go()

    if not args.skip_go:
        log("[1/4] Go 交叉编译 ...")
        for arch in ARCHES:
            build_go(go, arch)
    else:
        log("[1/4] 跳过 Go 编译，复用 overlay 二进制")
        for arch in ARCHES:
            p = ROOT / "overlays" / arch / "app" / "bin" / APPNAME
            if not p.is_file():
                die(f"缺少 overlay 二进制：{p}")
            verify_elf(p, arch)

    log("[2/4] 组装 FPK 源目录 ...")
    staging = stage_project()

    log("[3/4] 组装 FPK（显式写入 POSIX 执行位与校验和）...")
    for arch in ARCHES:
        fpk = package_fpk(staging, arch, dist)
        log(f"  {fpk.name} ({fpk.stat().st_size} bytes)")

    log("[4/4] 成品自检与 SHA-256 清单 ...")
    artifacts = sorted(dist.glob(f"{APPNAME}-{VERSION}-fnos-*.fpk"))
    if len(artifacts) != 2:
        die(f"期望 2 个 FPK，实际找到 {len(artifacts)} 个：{[a.name for a in artifacts]}")
    lines = []
    for fpk in artifacts:
        arch = "arm64" if "arm64" in fpk.name else "amd64"
        report = run_skill([
            "inspect", str(fpk), "--target-arch", arch, "--json",
        ])
        try:
            data = json.loads(report)
        except Exception:
            die(f"inspect 输出不是 JSON：{report}")
        if data.get("ok") is False or data.get("status") == "error":
            die(f"inspect 未通过：{fpk.name}\n{report}")
        digest = sha256_file(fpk)
        lines.append(f"{digest}  {fpk.name}")
        log(f"  {fpk.name}: {digest} ({fpk.stat().st_size} bytes)")
    (dist / "SHA256SUMS.txt").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    log("完成。产物在 " + str(dist))


if __name__ == "__main__":
    main()
