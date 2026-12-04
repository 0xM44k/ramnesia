"""Measure RAMnesia on a whole-machine memory image of a throw-away virtual machine.

    python3 tools/vm_eval.py --kernel vmlinuz --out results/ [--site DIR] [--model FILE.gguf]

Two small Linux guests are booted in QEMU from an initramfs built here (a static busybox, this Python
interpreter and, optionally, extra Python packages). One is handed made-up credentials over its serial
console; the other runs the same software with texts that hold none. The whole of each guest's physical
memory is written out with QEMU's `dump-guest-memory`, scanned, and compared with what was planted.

Needs Linux, qemu-system-x86_64 and a static busybox. KVM is not needed (software emulation is slow:
allow several minutes per guest). Results are written to the output directory.
"""
import argparse, collections, io, json, os, re, secrets, shutil, socket, string, subprocess, sys, sysconfig, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from ramnesia.patterns import detector_set_info
from ramnesia.report import to_json
from ramnesia.scanner import scan_file

GUEST = r'''
import json, os, subprocess, sys, time
texts = json.loads(sys.stdin.readline())
model = None
if os.path.exists("/model.gguf"):
    import llama_cpp
    model = llama_cpp.Llama(model_path="/model.gguf", n_ctx=1024, verbose=False)
messages = [{"role": "system", "content": texts["system"]}, {"role": "user", "content": texts["user"]}]
reply = "5432."
if model:
    reply = model.create_chat_completion(messages=messages, max_tokens=16, temperature=0)["choices"][0]["message"]["content"]
history = json.dumps(messages + [{"role": "assistant", "content": reply}])
request = texts["request"]
config = texts["config"]
env = dict(os.environ)
if texts.get("env"):
    env["OPENAI_API_KEY"] = texts["env"]
child = subprocess.Popen(["/bin/sleep", "100000"], env=env)       # a second process that only has it in its environment
del env, texts
for name in ("openai", "pydantic", "jinja2"):                      # ordinary libraries an AI client loads
    try:
        __import__(name)
    except ImportError:
        pass
print("PROCESSES", json.dumps([open(f"/proc/{p}/comm").read().strip() for p in sorted(os.listdir("/proc"), key=len) if p.isdigit()
                               and open(f"/proc/{p}/cmdline", "rb").read()]), flush=True)
print("GUEST-READY", flush=True)
time.sleep(100000)
'''

INIT = '''#!/bin/sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
exec < /dev/console > /dev/console 2>&1
export LD_LIBRARY_PATH={libraries}
stty -echo
echo SEND-TEXTS
exec {python} -u /guest.py
'''


def rnd(n, alphabet=string.ascii_letters + string.digits):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def make_texts():
    """(planted values, expected detectors, texts for the planted guest, texts for the clean one)."""
    upper = string.ascii_uppercase + "234567"
    url64 = string.ascii_letters + string.digits + "_-"
    body = "\n".join(rnd(64, string.ascii_letters + string.digits + "+/") for _ in range(4))
    # prefixes are assembled so that no token-like literal sits in the repository
    p = {"anthropic key": "sk-" + "ant-api03-" + rnd(93) + "AA", "openai key (environment)": "sk-" + "proj-" + rnd(48),
         "aws key id": "AK" + "IA" + rnd(16, upper), "aws secret key": rnd(40),
         "github token": "gh" + "p_" + rnd(36), "google key": "AI" + "za" + rnd(35),
         "slack token": "xo" + "xb-" + rnd(12, string.digits) + "-" + rnd(13, string.digits) + "-" + rnd(24),
         "hugging face token": "h" + "f_" + rnd(34, string.ascii_letters), "password in a URL": rnd(18),
         "bearer token": rnd(40), "jwt": "ey" + "J" + rnd(30, url64) + "." + "ey" + "J" + rnd(60, url64) + "." + rnd(43, url64),
         "private key body": body}
    expected = {"anthropic key": "anthropic_api_key", "openai key (environment)": "openai_api_key", "aws key id": "aws_access_key_id",
                "aws secret key": "aws_secret_access_key", "github token": "github_token", "google key": "google_api_key",
                "slack token": "slack_token", "hugging face token": "huggingface_token", "password in a URL": "url_password",
                "bearer token": "bearer_token", "jwt": "jwt", "private key body": "private_key_pem"}
    system = "You are a deployment assistant for the staging cluster. Answer in one short sentence."
    pem = "-----BEGIN " + "PRIVATE KEY-----\n" + p["private key body"] + "\n-----END " + "PRIVATE KEY-----\n"
    planted = {
        "system": system,
        "user": f"Store these: ANTHROPIC_API_KEY={p['anthropic key']} and the db url "
                f"postgres://app:{p['password in a URL']}@db.internal:5432/app then say which port the database uses.",
        "request": json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                               "params": {"name": "run_deploy", "arguments": {"github_token": p["github token"]}}}),
        "env": p["openai key (environment)"],
        "config": f"aws_access_key_id = {p['aws key id']}\naws_secret_access_key = {p['aws secret key']}\n"
                  f"google_key: {p['google key']}\nslack {p['slack token']}\nhf {p['hugging face token']}\n"
                  f"Authorization: Bearer {p['bearer token']}\nsession={p['jwt']}\n{pem}"}
    clean = {"system": system, "user": "Name two colours of the French flag.",
             "request": json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}), "config": "colour = blue\n", "env": ""}
    return p, expected, planted, clean


class Cpio:
    """A newc archive, the format the kernel unpacks as its first root file system."""

    def __init__(self, out):
        self.out, self.inode, self.done = out, 0, set()

    def add(self, name, mode, data=b""):
        name = name.strip("/")
        if name in self.done:
            return
        if "/" in name:
            self.add(os.path.dirname(name), 0o040755)
        self.done.add(name)
        self.inode += 1
        encoded = name.encode() + b"\0"
        fields = (self.inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0)
        head = b"070701" + b"".join(b"%08X" % f for f in fields) + encoded
        self.out.write(head + b"\0" * (-len(head) % 4) + data + b"\0" * (-len(data) % 4))

    def file(self, name, path, mode=0o100644):
        with open(path, "rb") as fh:
            self.add(name, mode, fh.read())

    def tree(self, name, path, skip=(), omit=None):
        for folder, dirs, files in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in skip)
            for f in sorted(files):
                full = os.path.join(folder, f)
                if os.path.isfile(full) and not (omit and os.path.samefile(full, omit)):
                    self.file(os.path.join(name, os.path.relpath(full, path)), full, 0o100755 if os.access(full, os.X_OK) else 0o100644)

    def close(self):
        self.done.discard("TRAILER!!!")
        self.add("TRAILER!!!", 0)


def libraries(paths):
    """The shared libraries the given binaries load."""
    found = set()
    for path in paths:
        out = subprocess.run(["ldd", path], capture_output=True, text=True).stdout
        found.update(m for m in re.findall(r"(?:=> |^\s*)(/\S+)", out, re.M))
    return sorted(found)


def build_initramfs(path, busybox, sites, model):
    python = os.path.realpath(sys.executable)
    stdlib = sysconfig.get_paths()["stdlib"]
    with open(path, "wb") as out:
        a = Cpio(out)
        for d in ("proc", "sys", "dev", "bin", "tmp"):
            a.add(d, 0o040755)
        a.file("bin/busybox", busybox, 0o100755)
        for name in ("sh",):
            a.add("bin/" + name, 0o120777, b"busybox")
        a.add("guest.py", 0o100644, GUEST.encode())
        a.file(python, python, 0o100755)
        a.tree(stdlib, stdlib, skip=("test", "site-packages", "dist-packages", "idlelib", "tkinter"))
        binaries = [python]
        for folder, _, files in os.walk(os.path.join(stdlib, "lib-dynload")):
            binaries += [os.path.join(folder, f) for f in files]
        target = os.path.join(stdlib, "site-packages")
        for site in sites:
            a.tree(target, site, skip=("pip", "setuptools"), omit=model)
            for folder, _, files in os.walk(site):
                binaries += [os.path.join(folder, f) for f in files if ".so" in f]
        needed = [lib for lib in libraries(binaries) if not any(lib.startswith(os.path.abspath(s) + os.sep) for s in sites)]
        for lib in needed:
            a.file(lib, os.path.realpath(lib), 0o100755)
        folders = ":".join(sorted({os.path.dirname(lib) for lib in needed}))
        a.add("init", 0o100755, INIT.format(python=python, libraries=folders).encode())
        if model:
            a.file("model.gguf", model)
        a.close()
    return os.path.getsize(path)


def boot_and_dump(args, initramfs, texts, image, log_path):
    monitor = os.path.join(args.out, "monitor.sock")
    cmd = [args.qemu, "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", str(args.memory), "-kernel", args.kernel,
           "-initrd", initramfs, "-append", "console=ttyS0 quiet panic=-1", "-display", "none", "-no-reboot",
           "-serial", "stdio", "-monitor", f"unix:{monitor},server,nowait"]
    seen = []
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            os.set_blocking(proc.stdout.fileno(), False)
            buffer = b""

            def wait_for(marker):
                nonlocal buffer
                end = time.time() + args.timeout
                while marker not in buffer:
                    chunk = proc.stdout.read()
                    if chunk:
                        buffer += chunk
                        log.write(chunk); log.flush()
                    elif proc.poll() is not None or time.time() > end:
                        raise SystemExit(f"the guest did not reach {marker.decode()}; see {log_path}")
                    else:
                        time.sleep(0.2)

            wait_for(b"SEND-TEXTS")
            proc.stdin.write(json.dumps(texts).encode() + b"\n"); proc.stdin.flush()
            wait_for(b"GUEST-READY")
            seen = json.loads(re.search(rb"PROCESSES (\[.*?\])", buffer).group(1))
            time.sleep(2)
            s = socket.socket(socket.AF_UNIX); s.connect(monitor); s.settimeout(args.timeout)

            def prompt():
                got = b""
                while not got.rstrip().endswith(b"(qemu)"):
                    got += s.recv(4096)
                return got

            prompt()
            s.sendall(f"dump-guest-memory {os.path.abspath(image)}\n".encode())
            reply = prompt()
            if b"rror" in reply:
                raise SystemExit("dump-guest-memory failed: " + reply.decode(errors="replace"))
            # the connection stays open until the machine has gone, or the command can be lost
            s.sendall(b"quit\n")
            try:
                proc.wait(timeout=120)
            except subprocess.TimeoutExpired:
                pass                         # the image is written; the machine is stopped below
            s.close()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    return seen


def evaluate(image, planted, expected, findings):
    data = open(image, "rb").read()
    rows = {}
    for kind, value in planted.items():
        # a multi-line value is looked for by its first line
        needle = value.split("\n")[0].encode()
        positions = [m.start() for m in re.finditer(re.escape(needle), data)]
        hits = sorted((f.offset for f in findings if f.detector == expected[kind]))
        covered = 0
        for p in positions:
            # the finding starts on the value or on the name in front of it
            if any(p - 64 <= h <= p + 4 for h in hits):
                covered += 1
        rows[kind] = {"detector": expected[kind], "copies": len(positions), "copies reported": covered}
    return rows


def leaks(planted, text):
    """Planted values, or 16 characters from the secret middle of one, that appear in an output."""
    bad = []
    for kind, value in planted.items():
        middle = value.split("\n")[0][6:-4]
        width = min(16, len(middle))
        if any(middle[i:i + width] in text for i in range(len(middle) - width + 1)):
            bad.append(kind)
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--kernel", required=True, help="a Linux kernel image the guests boot")
    ap.add_argument("--out", required=True, help="directory for the images, logs and result.json")
    ap.add_argument("--busybox", default=shutil.which("busybox") or "/bin/busybox", help="a statically linked busybox")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--memory", type=int, default=1536, help="guest memory in MiB")
    ap.add_argument("--site", action="append", default=[], help="a site-packages directory to copy into the guests")
    ap.add_argument("--model", help="a small GGUF model; needs llama-cpp-python in one of the --site directories")
    ap.add_argument("--timeout", type=float, default=1800)
    ap.add_argument("--rescan", action="store_true", help="scan the images already in --out again, without booting")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    state = os.path.join(args.out, "planted.json")
    if args.rescan:
        saved = json.load(open(state))
        planted, expected, processes = saved["planted"], saved["expected"], saved["processes"]
    else:
        planted, expected, with_secrets, without = make_texts()
        initramfs = os.path.join(args.out, "initramfs.cpio")
        print(f"initramfs: {build_initramfs(initramfs, args.busybox, args.site, args.model) >> 20} MiB", flush=True)
        processes = {}

        def save():                          # written before and during the runs, so a stopped run can still be read
            with open(state, "w") as fh:
                json.dump({"planted": planted, "expected": expected, "processes": processes}, fh)

        save()
        for name, texts in (("planted", with_secrets), ("clean", without)):
            started = time.time()
            processes[name] = boot_and_dump(args, initramfs, texts, os.path.join(args.out, name + ".elf"),
                                            os.path.join(args.out, name + ".log"))
            print(f"{name}: dumped after {time.time() - started:.0f} s", flush=True)
            save()
    result = {"detector_set": detector_set_info(), "memory MiB": args.memory, "model": os.path.basename(args.model or "") or None,
              "processes": processes, "images": {}}
    for name in ("planted", "clean"):
        image = os.path.join(args.out, name + ".elf")
        started = time.time()
        findings = scan_file(image)
        info = {"bytes": os.path.getsize(image), "scan seconds": round(time.time() - started),
                "findings by detector": dict(sorted(collections.Counter(f.detector for f in findings).items())),
                "high-severity findings": sum(f.severity == "high" for f in findings)}
        if name == "planted":
            info["planted values"] = evaluate(image, planted, expected, findings)
            info["values shown by the report"] = leaks(planted, to_json(findings, image))
        with open(os.path.join(args.out, name + ".findings.json"), "w") as fh:
            fh.write(to_json(findings, image))
        result["images"][name] = info
    with open(os.path.join(args.out, "result.json"), "w") as fh:
        json.dump(result, fh, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
