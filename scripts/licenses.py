#!/usr/bin/env python3
"""Write the license texts that go with the packaged clients (#135) and the server.

Usage: scripts/licenses.py [--check] [--gradle <file>]

Writes apps/extension/src/licenses.txt, apps/android/app/src/main/assets/licenses.txt and deploy/licenses.txt: the license of rootpass and
of everything compiled or copied into each package. The Rust crates and their texts come from cargo (Cargo.lock);
where a crate offers MIT, MIT is used. The Android libraries are in ANDROID below, by Gradle group. Run it after a
dependency is added or removed. --check fails when a file is not current. --gradle takes the output of
`./gradlew :app:dependencies --configuration releaseRuntimeClasspath` and fails on a group that ANDROID does not name.
Versions are left out, so that an update alone does not change the files.
"""
import glob
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEXTS = os.path.join(ROOT, "scripts", "licenses")
APACHE = "Apache-2.0"

# Gradle groups in the release app, all under Apache-2.0 except those with a text of their own.
ANDROID = {
    "androidx": APACHE,
    "com.google.auto.value": APACHE,
    "com.google.code.findbugs": APACHE,
    "com.google.dagger": APACHE,
    "com.google.errorprone": APACHE,
    "com.google.guava": APACHE,
    "com.google.j2objc": APACHE,
    "com.google.zxing": APACHE,
    "jakarta.inject": APACHE,
    "javax.inject": APACHE,
    "net.java.dev.jna": APACHE,  # offered as LGPL-2.1-or-later OR Apache-2.0
    "org.checkerframework": "checker-qual.txt",
    "org.jetbrains": APACHE,
    "org.jetbrains.kotlin": APACHE,
    "org.jetbrains.kotlinx": APACHE,
    "org.jspecify": APACHE,
}


def read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return "\n".join(line.rstrip() for line in f.read().strip().splitlines())


def crates(package: str, target: str) -> list:
    """The crates linked into `package`, without build-time ones (proc macros and what only they use)."""
    meta = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT))
    known = {(p["name"], p["version"]): p for p in meta["packages"]}
    tree = subprocess.check_output(
        ["cargo", "tree", "-p", package, "-e", "normal,no-proc-macro", "--prefix", "none", "--target", target, "--locked"],
        cwd=ROOT, text=True)
    found = {tuple(line.split()[:2]) for line in tree.splitlines() if line.strip()}
    linked = [known[(name, version[1:])] for name, version in sorted(found)]
    return [p for p in linked if p["source"]]  # the workspace's own crates are rootpass itself


def crate_texts(p: dict) -> list:
    """The (name of the license, text) pairs that `p` is used under."""
    spdx = p["license"]
    files = glob.glob(os.path.join(os.path.dirname(p["manifest_path"]), "*"))
    files = sorted(f for f in files if re.match(r"LICEN[SC]E", os.path.basename(f).upper()))
    if spdx == "MPL-2.0":
        return [("MPL-2.0", read(os.path.join(TEXTS, "MPL-2.0.txt")))]
    out = []
    if "MIT" in spdx:
        mit = [f for f in files if "MIT" in os.path.basename(f).upper()] or files
        out.append(("MIT", read(mit[0])) if mit else None)
        spdx = "Unicode-3.0" if "AND Unicode-3.0" in spdx else ""
        files = [f for f in files if "UNICODE" in os.path.basename(f).upper()]
    if spdx:
        out.append((spdx, read(files[0])) if len(files) == 1 else None)
    if not out or None in out:
        sys.exit(f"{p['name']}: no license text found for {p['license']}")
    return out


def render(entries: list) -> str:
    """`entries`: (component, license, text). Components under the same text are listed together above it."""
    groups = {}
    for component, spdx, text in entries:
        groups.setdefault((spdx, text), []).append(component)
    parts = ["Licenses of rootpass and of the software it contains.\nWritten by scripts/licenses.py; do not edit."]
    for (spdx, text), names in groups.items():
        parts.append("=" * 80 + "\n" + "\n".join(dict.fromkeys(names)) + f"\n\nLicense: {spdx}\n\n{text}")
    return "\n\n".join(parts) + "\n"


def common(package: str, target: str) -> list:
    out = [("rootpass", "MIT", read(os.path.join(ROOT, "LICENSE-MIT")))]
    for p in crates(package, target):
        source = f" (source: https://crates.io/crates/{p['name']})" if p["license"] == "MPL-2.0" else ""
        out += [(p["name"] + source, spdx, text) for spdx, text in crate_texts(p)]
    out.append(("The Rust standard library", "MIT", read(os.path.join(TEXTS, "rust.txt"))))
    psl = "Public Suffix List (source: https://publicsuffix.org/list/public_suffix_list.dat)"
    out.append((psl, "MPL-2.0", read(os.path.join(TEXTS, "MPL-2.0.txt"))))
    return out


def android() -> list:
    out = common("rootpass-ffi", "aarch64-linux-android")
    for group, license_ in ANDROID.items():
        if license_ == APACHE:
            out.append((group, APACHE, read(os.path.join(ROOT, "LICENSE-APACHE"))))
        else:
            out.append((group, "MIT", read(os.path.join(TEXTS, license_))))
    out.append(("libffi (in JNA)", "MIT", read(os.path.join(TEXTS, "libffi.txt"))))
    out.append(("libyuv (in androidx.camera)", "BSD-3-Clause", read(os.path.join(TEXTS, "libyuv.txt"))))
    return out


def server() -> list:
    musl = ("musl libc", "MIT", read(os.path.join(TEXTS, "musl.txt")))
    return common("rootpass-server", "x86_64-unknown-linux-musl") + [musl]


def check_gradle(path: str) -> None:
    groups = set(re.findall(r"--- ([\w.-]+):[\w.-]+", open(path, encoding="utf-8").read()))
    if not groups:
        sys.exit(f"{path}: no dependencies found")
    unknown = {g for g in groups if g not in ANDROID and g.split(".")[0] != "androidx"}
    if unknown:
        sys.exit(f"Add the license of these Gradle groups to scripts/licenses.py: {', '.join(sorted(unknown))}")


def main() -> None:
    args = sys.argv[1:]
    if "--gradle" in args:
        check_gradle(args[args.index("--gradle") + 1])
        return
    stale = []
    for path, entries in {
        "apps/extension/src/licenses.txt": common("rootpass-wasm", "wasm32-unknown-unknown"),
        "apps/android/app/src/main/assets/licenses.txt": android(),
        "deploy/licenses.txt": server(),
    }.items():
        full, text = os.path.join(ROOT, path), render(entries)
        if "--check" in args:
            if not os.path.exists(full) or open(full, encoding="utf-8").read() != text:
                stale.append(path)
            continue
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    if stale:
        sys.exit(f"Not current, run scripts/licenses.py: {', '.join(stale)}")


main()
