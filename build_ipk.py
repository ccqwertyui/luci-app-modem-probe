#!/usr/bin/env python3
"""Build standard OpenWrt .ipk (opkg) and standalone installer tar.gz for x86_64 & aarch64_generic."""
import io
import os
import tarfile
import time
import gzip
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
VERSION = "1.0.0"
PKG_NAME = "luci-app-modem-probe"
NOW = int(time.time())

TARGETS = [
    {
        "arch": "x86_64",
        "binary": DIST / "modem-probe",
        "tar_arch": "x86_64",
    },
    {
        "arch": "aarch64_generic",
        "binary": DIST / "modem-probe-arm64",
        "tar_arch": "arm64",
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

PREINST = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/modem-probe stop >/dev/null 2>&1 || true
killall -9 modem-probe >/dev/null 2>&1 || true
exit 0
"""

POSTINST = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
mkdir -p /etc/modem-probe /tmp/modem-probe
chmod 755 /usr/bin/modem-probe /etc/init.d/modem-probe /usr/share/modem-probe/dnscheat-ctl-arm64 /usr/share/modem-probe/dnscheat-ctl-arm 2>/dev/null
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
/etc/init.d/uhttpd reload >/dev/null 2>&1 || true
/etc/init.d/modem-probe enable >/dev/null 2>&1 || true
/etc/init.d/modem-probe restart >/dev/null 2>&1 || true
exit 0
"""

PRERM = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/modem-probe stop >/dev/null 2>&1 || true
/etc/init.d/modem-probe disable >/dev/null 2>&1 || true
nft delete table inet modem_probe >/dev/null 2>&1 || true
exit 0
"""

CONFFILES = """/etc/modem-probe/config.json
"""

INSTALL_SH = """#!/bin/sh
set -e
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
echo "[modem-probe] 正在安装到 OpenWrt / iStoreOS..."
/etc/init.d/modem-probe stop >/dev/null 2>&1 || true
killall -9 modem-probe >/dev/null 2>&1 || true
sleep 1
rm -f /usr/bin/modem-probe
tar -xzf "$SCRIPT_DIR/data.tar.gz" -C /
mkdir -p /etc/modem-probe /tmp/modem-probe
chmod 755 /usr/bin/modem-probe /etc/init.d/modem-probe /usr/share/modem-probe/dnscheat-ctl-arm64 /usr/share/modem-probe/dnscheat-ctl-arm
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache/* 2>/dev/null || true
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
/etc/init.d/uhttpd reload >/dev/null 2>&1 || true
/etc/init.d/modem-probe enable
/etc/init.d/modem-probe restart
echo "[modem-probe] 安装完成！请刷新 LuCI 网页，进入【服务 -> 光猫控制面板 -> 连接设置】填入光猫 IP 与 Telnet 密码。"
"""

UNINSTALL_SH = """#!/bin/sh
set -e
echo "[modem-probe] 正在停止服务并清理文件..."
/etc/init.d/modem-probe stop >/dev/null 2>&1 || true
/etc/init.d/modem-probe disable >/dev/null 2>&1 || true
nft delete table inet modem_probe >/dev/null 2>&1 || true
rm -f /usr/bin/modem-probe /etc/init.d/modem-probe \
      /usr/share/luci/menu.d/luci-app-modem-probe.json \
      /usr/share/rpcd/acl.d/luci-app-modem-probe.json \
      /www/luci-static/resources/view/modem-probe/console.js
rm -rf /usr/share/modem-probe /tmp/modem-probe /tmp/luci-indexcache /tmp/luci-modulecache/*
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
echo "[modem-probe] 卸载完成（如需清除已保存凭据可手动删除 /etc/modem-probe）。"
"""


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


def build_target(t):
    arch = t["arch"]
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

    data_tar_gz = make_tar_gz(data_entries)

    control_txt = (
        f"Package: {PKG_NAME}\n"
        f"Version: {VERSION}\n"
        f"Depends: libc\n"
        f"Section: luci\n"
        f"Architecture: {arch}\n"
        f"Installed-Size: {installed_bytes}\n"
        f"Maintainer: modem-probe\n"
        f"Description: LuCI2 control panel and kernel lab for ZTE optical modems (ONT)\n"
        f" Supports WAN/Bridge/VLAN/TR069 management, DPI traffic monitor, bridge DNS hijack sandbox,\n"
        f" kernel HTTP 302 redirect/pktpolicy/urlRedir lab, and zero-plugin web terminal.\n"
    ).encode("utf-8")

    control_tar_gz = make_tar_gz([
        ("./control", control_txt, 0o644),
        ("./conffiles", CONFFILES.encode("utf-8"), 0o644),
        ("./preinst", PREINST.encode("utf-8"), 0o755),
        ("./postinst", POSTINST.encode("utf-8"), 0o755),
        ("./prerm", PRERM.encode("utf-8"), 0o755),
    ])

    # Standard OpenWrt .ipk (tar.gz format, natively accepted by OpenWrt opkg)
    ipk_path = DIST / f"{PKG_NAME}_{VERSION}_{arch}.ipk"
    ipk_bytes = make_tar_gz([
        ("./debian-binary", b"2.0\n", 0o644),
        ("./data.tar.gz", data_tar_gz, 0o644),
        ("./control.tar.gz", control_tar_gz, 0o644),
    ])
    ipk_path.write_bytes(ipk_bytes)

    # Also build standalone universal tarball (works on BOTH opkg and apk OpenWrt 24.10 / iStoreOS!)
    bundle_path = DIST / f"{PKG_NAME}_{VERSION}_{t['tar_arch']}_standalone.tar.gz"
    bundle_bytes = make_tar_gz([
        ("./data.tar.gz", data_tar_gz, 0o644),
        ("./install.sh", INSTALL_SH.encode("utf-8"), 0o755),
        ("./uninstall.sh", UNINSTALL_SH.encode("utf-8"), 0o755),
    ])
    bundle_path.write_bytes(bundle_bytes)

    print(f"[OK] {ipk_path.name} ({len(ipk_bytes):,} B) | {bundle_path.name} ({len(bundle_bytes):,} B)")


def main():
    DIST.mkdir(parents=True, exist_ok=True)
    for t in TARGETS:
        build_target(t)


if __name__ == "__main__":
    main()
