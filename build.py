
import argparse
import glob
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(ROOT, "build")
STUB = os.path.join(ROOT, "stub")
SRC = os.path.join(ROOT, "src")
TOOLS = os.path.join(ROOT, "tools")

STUB_SOURCES = ["stub.cpp", "region_check.cpp", "anti_debug.cpp", "anti_vm.cpp",
                "anti_hook.cpp", "integrity.cpp", "pcs.cpp",
                "decision_engine.cpp", "lzma_decode.cpp",
                "third-party/lzma/LzmaDecode.cc"]
STUB_OBJECT_ORDER = ["pcs", "decision_engine", "integrity", "anti_vm",
                     "anti_hook", "anti_debug", "region_check", "lzma_decode",
                     "LzmaDecode"]

CLI_FLAGS = ["/O2", "/DNDEBUG", "/EHsc", "/std:c++17", "/W4", "/nologo"]
STUB_FLAGS = ["/O2", "/Oi-", "/DNDEBUG", "/GS-", "/guard:cf-", "/EHsc-",
              "/nologo"]
DROPPER_FLAGS = ["/O2", "/DNDEBUG", "/GS-", "/EHsc-", "/nologo"]
DROPPER_LINK = ["/link", "/ENTRY:dropper_entry", "/SUBSYSTEM:CONSOLE",
                "kernel32.lib"]


def log(message):
    print(message, flush=True)


def run(cmd, env, cwd=None):
    executable = shutil.which(cmd[0], path=env.get("PATH"))
    if executable:
        cmd = [executable] + cmd[1:]
    log("==> " + subprocess.list2cmdline(cmd))
    result = subprocess.run(cmd, env=env, cwd=cwd)
    if result.returncode != 0:
        raise SystemExit("command failed (%d): %s" %
                         (result.returncode, cmd[0]))


def find_vcvars(arch):
    name = "vcvars64.bat" if arch == "x64" else "vcvars32.bat"
    found = []
    pf86 = os.environ.get("ProgramFiles(x86)")
    vswhere = os.path.join(pf86 or "", "Microsoft Visual Studio", "Installer",
                           "vswhere.exe")
    if os.path.exists(vswhere):
        out = subprocess.run(
            [vswhere, "-latest", "-products", "*",
             "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
             "-property", "installationPath"],
            capture_output=True, text=True)
        for line in out.stdout.splitlines():
            line = line.strip()
            if line:
                found.append(os.path.join(line, "VC", "Auxiliary", "Build", name))
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(var)
        if not base:
            continue
        found += glob.glob(os.path.join(base, "Microsoft Visual Studio", "*",
                                       "*", "VC", "Auxiliary", "Build", name))
    for path in found:
        if os.path.exists(path):
            return path
    raise SystemExit("MSVC %s environment (%s) not found" % (arch, name))


def vc_env(arch):
    vcvars = find_vcvars(arch)
    log("==> " + vcvars)
    out = subprocess.run('"%s" >nul && set' % vcvars, shell=True,
                         capture_output=True, text=True, errors="ignore")
    env = dict(os.environ)
    for line in out.stdout.splitlines():
        key, sep, value = line.partition("=")
        if sep and key:
            env[key] = value
    return env


def build_stub(arch, env):
    out = os.path.join(BUILD, "stub", arch)
    os.makedirs(out, exist_ok=True)
    run([sys.executable, os.path.join(TOOLS, "fingerprint.py"), "gen", out,
         "--seed", "0x%08X" % int.from_bytes(os.urandom(4), "little")], env)
    sources = list(STUB_SOURCES)
    if arch == "x86":
        sources.append("x86crt.cpp")
    run(["cl", "/c"] + STUB_FLAGS + ["/I" + out, "/Fo" + out + "\\"] + sources,
        env, cwd=STUB)
    objects = list(STUB_OBJECT_ORDER)
    if arch == "x64":
        lib = shutil.which("lib", path=env.get("PATH")) or "lib"
        listing = subprocess.run([lib, "/nologo", "/list", "libcmt.lib"],
                                 env=env, cwd=out, capture_output=True,
                                 text=True)
        member = None
        for line in listing.stdout.splitlines():
            line = line.strip()
            if line.replace("/", "\\").lower().endswith("\\chkstk.obj") or \
                    line.lower() == "chkstk.obj":
                member = line
                break
        if member is None:
            raise SystemExit("chkstk.obj not found in libcmt.lib")
        run(["lib", "/nologo", "/extract:" + member, "libcmt.lib"],
            env, cwd=out)
        objects.append("chkstk")
    else:
        objects.append("x86crt")
    objects.append("stub")
    paths = [os.path.join(out, name + ".obj") for name in objects]
    run([sys.executable, os.path.join(STUB, "build_stub.py"),
         os.path.join(out, "stub.bin"), os.path.join(out, "stub_meta.txt")]
        + paths, env, cwd=STUB)
    log("    %s" % open(os.path.join(out, "stub_meta.txt")).read().strip())


def build_cli(env):
    out = os.path.join(BUILD, "cli")
    os.makedirs(out, exist_ok=True)
    sources = sorted(glob.glob(os.path.join(SRC, "*.cpp")))
    sources = [path for path in sources
               if os.path.basename(path) != "dropper.cpp"]
    if not sources:
        raise SystemExit("no sources in %s" % SRC)
    run(["cl"] + CLI_FLAGS + ["/Fo" + out + "\\",
         "/Fe:" + os.path.join(BUILD, "umbra.exe")] + sources, env, cwd=ROOT)


def build_dropper(env, payload):
    out = os.path.join(BUILD, "dropper")
    os.makedirs(out, exist_ok=True)
    header = os.path.join(out, "payload.h")
    run([sys.executable, os.path.join(TOOLS, "make_payload.py"),
         payload, header], env, cwd=TOOLS)
    run(["cl"] + DROPPER_FLAGS + ["/I" + out, "/Fo" + out + "\\",
         "/Fe:" + os.path.join(BUILD, "dropper.exe"),
         os.path.join(SRC, "dropper.cpp")] + DROPPER_LINK, env, cwd=ROOT)


def main():
    ap = argparse.ArgumentParser(description="Build Umbra Release artifacts")
    ap.add_argument("--payload", help="payload exe embedded in the dropper "
                    "(default: the built umbra.exe)")
    ap.add_argument("--clean", action="store_true", help="delete build first")
    ap.add_argument("--no-dropper", action="store_true")
    args = ap.parse_args()

    if args.clean and os.path.isdir(BUILD):
        shutil.rmtree(BUILD)
    os.makedirs(BUILD, exist_ok=True)

    env64 = vc_env("x64")
    build_cli(env64)
    build_stub("x64", env64)
    build_stub("x86", vc_env("x86"))
    if not args.no_dropper:
        payload = args.payload or os.path.join(BUILD, "umbra.exe")
        build_dropper(env64, os.path.abspath(payload))
    log("done.")


if __name__ == "__main__":
    main()
