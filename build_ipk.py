#!/usr/bin/env python3
"""Build OpenWrt/iStoreOS packages for x86_64 & arm64:
  - .ipk : Classic opkg package (OpenWrt 22.03~24.10 / older iStoreOS)
  - .apk : Native APK v3 package via apk-tools 3.x (OpenWrt 25.12+ / new iStoreOS)
  - .run : Universal self-extracting installer for iStoreOS web "手动安装" & SSH one-liner
           (auto-detects apk / opkg / fallback tar, so iStore tracks install records & uninstall!)
"""
import gzip
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
VERSION = "1.1.0"
APK_VERSION = f"{VERSION}-r1"
PKG_NAME = "luci-app-modem-probe"
NOW = int(time.time())

TARGETS = [
    {
        "label": "x86_64",
        "binary": DIST / "modem-probe",
        "uname_pat": "x86_64",
        "arch_hint": "x86_64",
    },
    {
        "label": "arm64",
        "binary": DIST / "modem-probe-arm64",
        "uname_pat": "aarch64|arm64",
        "arch_hint": "ARM64 (aarch64)",
    },
]

# Common static payload files: (local_path, dest_rel_path, mode)
COMMON_FILES = [
    (ROOT / "openwrt/etc/init.d/modem-probe", "etc/init.d/modem-probe", 0o755),
    (ROOT / "openwrt/usr/share/luci/menu.d/luci-app-modem-probe.json", "usr/share/luci/menu.d/luci-app-modem-probe.json", 0o644),
    (ROOT / "openwrt/usr/share/rpcd/acl.d/luci-app-modem-probe.json", "usr/share/rpcd/acl.d/luci-app-modem-probe.json", 0o644),
    (ROOT / "openwrt/www/luci-static/resources/view/modem-probe/console.js", "www/luci-static/resources/view/modem-probe/console.js", 0o644),
    (ROOT / "probe/init.lua", "usr/share/modem-probe/init.lua", 0o644),
    (ROOT / "probe/config", "usr/share/modem-probe/config", 0o644),
    (DIST / "dnscheat-ctl-arm64", "usr/share/modem-probe/dnscheat-ctl-arm64", 0o755),
    (DIST / "dnscheat-ctl-arm", "usr/share/modem-probe/dnscheat-ctl-arm", 0o755),
]


def make_preinst(uname_pat: str, arch_hint: str) -> str:
    return f"""#!/bin/sh
[ -n "${{IPKG_INSTROOT}}" ] && exit 0
CUR_ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "$CUR_ARCH" in
    {uname_pat}) ;;
    *)
        echo "[modem-probe] 架构不匹配：当前设备为 $CUR_ARCH，本安装包适用于 {arch_hint}，请下载对应架构的安装包！" >&2
        exit 1
        ;;
esac
/etc/init.d/modem-probe stop >/dev/null 2>&1 || true
killall -9 modem-probe >/dev/null 2>&1 || true
exit 0
"""


POSTINST = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
mkdir -p /etc/modem-probe /tmp/modem-probe
chmod 755 /usr/bin/modem-probe /etc/init.d/modem-probe /usr/share/modem-probe/dnscheat-ctl-arm64 /usr/share/modem-probe/dnscheat-ctl-arm 2>/dev/null || true
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
/etc/init.d/uhttpd reload >/dev/null 2>&1 || true
/etc/init.d/modem-probe enable >/dev/null 2>&1 || true
/etc/init.d/modem-probe restart >/dev/null 2>&1 || true
echo "[modem-probe] 安装完成！请刷新 LuCI 网页，进入【服务 -> 光猫控制面板 -> 连接设置】填入光猫 IP 与 Telnet 凭据。"
exit 0
"""

PRERM = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/modem-probe stop >/dev/null 2>&1 || true
/etc/init.d/modem-probe disable >/dev/null 2>&1 || true
nft delete table inet modem_probe >/dev/null 2>&1 || true
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
exit 0
"""

CONFFILES = "/etc/modem-probe/config.json\n"


def make_run_header(label: str, uname_pat: str, arch_hint: str, apk_name: str, ipk_name: str) -> bytes:
    script = f"""#!/bin/sh
set -e

if [ "$1" = "--uninstall" ] || [ "$1" = "uninstall" ]; then
    echo "[modem-probe] 正在卸载..."
    if command -v apk >/dev/null 2>&1 && apk info -e {PKG_NAME} >/dev/null 2>&1; then
        apk del {PKG_NAME}
    elif command -v opkg >/dev/null 2>&1 && opkg list-installed 2>/dev/null | grep -q "^{PKG_NAME} "; then
        opkg remove {PKG_NAME}
    else
        /etc/init.d/modem-probe stop >/dev/null 2>&1 || true
        /etc/init.d/modem-probe disable >/dev/null 2>&1 || true
        nft delete table inet modem_probe >/dev/null 2>&1 || true
        rm -f /usr/bin/modem-probe /etc/init.d/modem-probe \\
              /usr/share/luci/menu.d/luci-app-modem-probe.json \\
              /usr/share/rpcd/acl.d/luci-app-modem-probe.json \\
              /www/luci-static/resources/view/modem-probe/console.js
        rm -rf /usr/share/modem-probe /tmp/modem-probe /tmp/luci-indexcache /tmp/luci-modulecache/*
        /etc/init.d/rpcd reload >/dev/null 2>&1 || true
    fi
    echo "[modem-probe] 卸载完成。"
    exit 0
fi

CUR_ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "$CUR_ARCH" in
    {uname_pat}) ;;
    *)
        echo "[modem-probe] 架构不匹配：当前路由器为 $CUR_ARCH，本安装包适用于 {arch_hint}，请下载对应架构文件！" >&2
        exit 1
        ;;
esac

TMPDIR="/tmp/modem-probe-run.$$"
mkdir -p "$TMPDIR"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

echo "[modem-probe] 正在解压 {PKG_NAME} v{VERSION} ({label})..."
sed '1,/^__ARCHIVE_BELOW__$/d' "$0" | tar -xz -C "$TMPDIR"

if command -v apk >/dev/null 2>&1 && [ -f "$TMPDIR/{apk_name}" ]; then
    echo "[modem-probe] 检测到 apk 包管理器，正在安装 {apk_name}..."
    apk add --allow-untrusted "$TMPDIR/{apk_name}"
elif command -v opkg >/dev/null 2>&1 && [ -f "$TMPDIR/{ipk_name}" ]; then
    echo "[modem-probe] 检测到 opkg 包管理器，正在安装 {ipk_name}..."
    opkg install --force-reinstall "$TMPDIR/{ipk_name}"
else
    echo "[modem-probe] 未检测到 apk/opkg，使用通用模式直接安装..."
    /etc/init.d/modem-probe stop >/dev/null 2>&1 || true
    killall -9 modem-probe >/dev/null 2>&1 || true
    tar -xzf "$TMPDIR/{ipk_name}" -C "$TMPDIR" ./data.tar.gz
    tar -xzf "$TMPDIR/data.tar.gz" -C /
    mkdir -p /etc/modem-probe /tmp/modem-probe
    chmod 755 /usr/bin/modem-probe /etc/init.d/modem-probe /usr/share/modem-probe/dnscheat-ctl-arm64 /usr/share/modem-probe/dnscheat-ctl-arm 2>/dev/null || true
    rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
    /etc/init.d/rpcd reload >/dev/null 2>&1 || true
    /etc/init.d/uhttpd reload >/dev/null 2>&1 || true
    /etc/init.d/modem-probe enable >/dev/null 2>&1 || true
    /etc/init.d/modem-probe restart >/dev/null 2>&1 || true
    echo "[modem-probe] 安装完成！请刷新 LuCI 网页，进入【服务 -> 光猫控制面板 -> 连接设置】填入光猫 IP 与 Telnet 凭据。"
fi

exit 0
__ARCHIVE_BELOW__
"""
    return script.replace("\r\n", "\n").encode("utf-8")


def add_bytes(tf: tarfile.TarFile, name: str, data: bytes, mode: int = 0o644):
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = NOW
    tf.addfile(ti, io.BytesIO(data))


def add_dir(tf: tarfile.TarFile, name: str, mode: int = 0o755):
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.DIRTYPE
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = NOW
    tf.addfile(ti)


def make_tar_gz(entries):
    """entries: list of (arcname, bytes_data_or_None_for_dir, mode)"""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=NOW) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
            seen_dirs = set()
            for arcname, data, mode in entries:
                parts = arcname.strip("./").split("/")
                cur = "."
                for p in parts[:-1]:
                    cur = cur + "/" + p
                    if cur not in seen_dirs:
                        add_dir(tf, cur + "/", 0o755)
                        seen_dirs.add(cur)
                if data is None:
                    dname = arcname if arcname.endswith("/") else arcname + "/"
                    if dname.rstrip("/") not in seen_dirs:
                        add_dir(tf, dname, mode)
                        seen_dirs.add(dname.rstrip("/"))
                else:
                    add_bytes(tf, arcname, data, mode)
    return buf.getvalue()


def normalize_lf(path: Path, is_text: bool) -> bytes:
    raw = path.read_bytes()
    if is_text:
        return raw.replace(b"\r\n", b"\n")
    return raw


def build_apk_v3(label: str, data_entries, preinst: str, out_apk: Path) -> bool:
    """Build a genuine OpenWrt 25.12+ APK v3 package using apk-tools 3.x (native or via WSL)."""
    apk_bin = os.environ.get("APK_BIN", "")
    use_wsl = False
    if apk_bin:
        pass
    elif os.name == "nt":
        use_wsl = True
        apk_bin = "/tmp/apk.static"
    else:
        apk_bin = shutil.which("apk") or "/tmp/apk.static"

    # Assemble clean payload tar on host, then stage as root inside Linux/WSL so ACLs are root:root
    payload_tar = make_tar_gz(data_entries)

    if use_wsl:
        win_tmp = Path(tempfile.mkdtemp(prefix="mp_apk_"))
        try:
            (win_tmp / "payload.tar.gz").write_bytes(payload_tar)
            (win_tmp / "pre-install.sh").write_bytes(preinst.replace("\r\n", "\n").encode("utf-8"))
            (win_tmp / "post-install.sh").write_bytes(POSTINST.replace("\r\n", "\n").encode("utf-8"))
            (win_tmp / "pre-deinstall.sh").write_bytes(PRERM.replace("\r\n", "\n").encode("utf-8"))

            def to_wsl(p: Path) -> str:
                s = str(p.resolve()).replace("\\", "/")
                if len(s) >= 2 and s[1] == ":":
                    return f"/mnt/{s[0].lower()}{s[2:]}"
                return s

            wsl_tmp = to_wsl(win_tmp)
            wsl_out = to_wsl(out_apk)
            sh_script = f"""set -e
if [ ! -x "{apk_bin}" ]; then
    echo "ERROR: {apk_bin} not found in WSL; skip .apk build" >&2
    exit 2
fi
STAGE="/tmp/mp_apk_stage_{label}_$$"
rm -rf "$STAGE"
mkdir -p "$STAGE/root"
tar -xzf "{wsl_tmp}/payload.tar.gz" -C "$STAGE/root"
chown -R 0:0 "$STAGE/root"
"{apk_bin}" mkpkg \\
  --info "name:{PKG_NAME}" \\
  --info "version:{APK_VERSION}" \\
  --info "arch:noarch" \\
  --info "description:LuCI2 control panel for China Telecom ZTE optical modems ({label})" \\
  --info "license:MIT" \\
  --info "url:https://github.com/ccqwertyui/luci-app-modem-probe" \\
  --info "maintainer:ccqwertyui" \\
  --script "pre-install:{wsl_tmp}/pre-install.sh" \\
  --script "post-install:{wsl_tmp}/post-install.sh" \\
  --script "pre-upgrade:{wsl_tmp}/pre-install.sh" \\
  --script "post-upgrade:{wsl_tmp}/post-install.sh" \\
  --script "pre-deinstall:{wsl_tmp}/pre-deinstall.sh" \\
  --files "$STAGE/root" \\
  --output "$STAGE/out.apk"
cp "$STAGE/out.apk" "{wsl_out}"
rm -rf "$STAGE"
"""
            res = subprocess.run(["wsl", "-u", "root", "sh", "-s"], input=sh_script.encode("utf-8"), capture_output=True)
            if res.returncode != 0:
                print(f"[WARN] APK v3 build failed for {label}: {res.stderr.decode('utf-8', 'ignore')}")
                return False
            return True
        finally:
            shutil.rmtree(win_tmp, ignore_errors=True)
    else:
        stage = Path(tempfile.mkdtemp(prefix=f"mp_apk_{label}_"))
        try:
            root_dir = stage / "root"
            root_dir.mkdir()
            with tarfile.open(fileobj=io.BytesIO(payload_tar), mode="r:gz") as tf:
                tf.extractall(root_dir)
            pre = stage / "pre-install.sh"
            post = stage / "post-install.sh"
            prerm = stage / "pre-deinstall.sh"
            pre.write_bytes(preinst.replace("\r\n", "\n").encode("utf-8"))
            post.write_bytes(POSTINST.replace("\r\n", "\n").encode("utf-8"))
            prerm.write_bytes(PRERM.replace("\r\n", "\n").encode("utf-8"))
            cmd = [
                apk_bin, "mkpkg",
                "--info", f"name:{PKG_NAME}",
                "--info", f"version:{APK_VERSION}",
                "--info", "arch:noarch",
                "--info", f"description:LuCI2 control panel for China Telecom ZTE optical modems ({label})",
                "--info", "license:MIT",
                "--info", "url:https://github.com/ccqwertyui/luci-app-modem-probe",
                "--info", "maintainer:ccqwertyui",
                "--script", f"pre-install:{pre}",
                "--script", f"post-install:{post}",
                "--script", f"pre-upgrade:{pre}",
                "--script", f"post-upgrade:{post}",
                "--script", f"pre-deinstall:{prerm}",
                "--files", str(root_dir),
                "--output", str(out_apk),
            ]
            subprocess.run(cmd, check=True)
            return True
        finally:
            shutil.rmtree(stage, ignore_errors=True)


def build_target(t):
    label = t["label"]
    bin_path: Path = t["binary"]
    if not bin_path.exists():
        raise FileNotFoundError(f"Missing binary: {bin_path}")

    data_entries = [
        ("./usr/bin/modem-probe", bin_path.read_bytes(), 0o755),
    ]
    installed_bytes = bin_path.stat().st_size

    for src, dst_rel, mode in COMMON_FILES:
        if not src.exists():
            raise FileNotFoundError(f"Missing file: {src}")
        is_text = dst_rel.endswith((".js", ".json", ".lua", "config", "modem-probe"))
        payload = normalize_lf(src, is_text)
        data_entries.append(("./" + dst_rel, payload, mode))
        installed_bytes += len(payload)

    preinst = make_preinst(t["uname_pat"], t["arch_hint"])
    data_tar_gz = make_tar_gz(data_entries)

    # 1. Classic OpenWrt .ipk (Architecture: all + preinst uname -m guard so all ARM64 sub-arches work!)
    control_txt = (
        f"Package: {PKG_NAME}\n"
        f"Version: {VERSION}\n"
        f"Section: luci\n"
        f"Architecture: all\n"
        f"Installed-Size: {installed_bytes}\n"
        f"Maintainer: ccqwertyui\n"
        f"Description: LuCI2 control panel for China Telecom ZTE optical modems ({label})\n"
    ).encode("utf-8")

    control_tar_gz = make_tar_gz([
        ("./control", control_txt, 0o644),
        ("./conffiles", CONFFILES.encode("utf-8"), 0o644),
        ("./preinst", preinst.replace("\r\n", "\n").encode("utf-8"), 0o755),
        ("./postinst", POSTINST.replace("\r\n", "\n").encode("utf-8"), 0o755),
        ("./prerm", PRERM.replace("\r\n", "\n").encode("utf-8"), 0o755),
    ])

    ipk_name = f"{PKG_NAME}_{VERSION}_{label}.ipk"
    ipk_path = DIST / ipk_name
    ipk_bytes = make_tar_gz([
        ("./debian-binary", b"2.0\n", 0o644),
        ("./data.tar.gz", data_tar_gz, 0o644),
        ("./control.tar.gz", control_tar_gz, 0o644),
    ])
    ipk_path.write_bytes(ipk_bytes)

    # 2. Native OpenWrt 25.12+ / new iStoreOS APK v3 .apk
    apk_name = f"{PKG_NAME}_{VERSION}_{label}.apk"
    apk_path = DIST / apk_name
    has_apk = build_apk_v3(label, data_entries, preinst, apk_path)
    apk_bytes = apk_path.read_bytes() if has_apk and apk_path.exists() else b""

    # 3. Universal self-extracting .run installer (iStoreOS web "手动安装" & SSH one-liner)
    run_payload_entries = [(f"./{ipk_name}", ipk_bytes, 0o644)]
    if apk_bytes:
        run_payload_entries.append((f"./{apk_name}", apk_bytes, 0o644))
    run_tar_gz = make_tar_gz(run_payload_entries)
    run_header = make_run_header(label, t["uname_pat"], t["arch_hint"], apk_name, ipk_name)
    run_name = f"{PKG_NAME}_{VERSION}_{label}.run"
    run_path = DIST / run_name
    run_path.write_bytes(run_header + run_tar_gz)

    print(
        f"[OK] {run_name} ({run_path.stat().st_size:,} B) | "
        f"{apk_name} ({len(apk_bytes):,} B) | "
        f"{ipk_name} ({len(ipk_bytes):,} B)"
    )


def main():
    DIST.mkdir(parents=True, exist_ok=True)
    # Remove legacy standalone/old arch filenames so dist/ stays clean
    for old in DIST.glob("luci-app-modem-probe_*"):
        old.unlink()
    for t in TARGETS:
        build_target(t)


if __name__ == "__main__":
    main()
