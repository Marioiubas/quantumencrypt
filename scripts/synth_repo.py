#!/usr/bin/env python3
"""Generate a deterministic synthetic repository, and measure `aegisq scan` on it.

    python3 scripts/synth_repo.py generate --lines 1000000 OUT
    python3 scripts/synth_repo.py measure --aegisq target/release/aegisq --lines 1000000 \\
        --max-seconds 600 --max-rss-mib 1024 --record perf.json

`generate` writes exactly --lines lines of source and configuration into OUT
(which must not exist or be empty): Python, Java, Go, TypeScript, TSX,
JavaScript, C# and Rust files of 150 to 1,000 lines, plus an nginx.conf,
sshd_config and four dependency manifests per service of 24 files. About one
line in twenty calls a cryptographic API (hashes, ciphers, RSA and EC key
generation) or configures one, and a few comments and strings name
algorithms without using them. The output
depends only on --lines and --seed: it is byte-for-byte the same on every
machine and Python 3 version (the generator uses its own splitmix64
sequence, not `random`), and its SHA-256 is printed in the summary. It holds
no key material, no PEM block and nothing that looks like a secret.

`measure` generates the repository into --work (a temporary directory by
default), runs `/usr/bin/time -v aegisq scan REPO --reproducible --format json
--output REPORT`, and writes a JSON record: the workload (lines, files, bytes,
SHA-256), wall, user and system time, peak resident set size, the report's
finding count and scan statistics, and the machine. It exits 1 when the scan
fails, misses a file, finds nothing, or exceeds --max-seconds or
--max-rss-mib, and 2 on a usage error. docs/PERFORMANCE.md records the
bounds and the measurements; .github/workflows/perf.yml and ci.yml run it.

Standard library only; nothing is fetched.
"""

import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import subprocess
import sys
import tempfile

MAX_LINES = 20_000_000
MASK = (1 << 64) - 1


class Rng:
    """splitmix64: a fixed, portable sequence (not for anything secret)."""

    def __init__(self, seed):
        self.state = seed & MASK

    def next(self):
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
        return z ^ (z >> 31)

    def below(self, n):
        return self.next() % n

    def pick(self, items):
        return items[self.below(len(items))]

    def chance(self, one_in):
        return self.below(one_in) == 0


# Per language: file extension, directory, comment prefix, header and footer
# (formatted with {s} for the service and {n} for the file number), function
# open and close, the body indent, ordinary statements ({a}, {b}, {c} are
# numbers), cryptographic calls, and lines that only mention an algorithm.
LANGS = {
    "python": {
        "ext": ".py",
        "dir": "app",
        "comment": "#",
        "header": ["import hashlib", "import hmac", "import json", "from cryptography.hazmat.primitives.asymmetric import ec, rsa", ""],
        "footer": [],
        "open": "def handler_{n}_{f}(payload, secret, iv):",
        "close": ["", ""],
        "indent": "    ",
        "plain": [
            "value = len(payload) + {a}",
            "if value > {b}:",
            "items = [x * {a} for x in range({b})]",
            "record = {{\"id\": {a}, \"size\": value, \"ok\": True}}",
            "text = json.dumps(record, sort_keys=True)",
            "total = sum(items) % {c}",
        ],
        "ret": "return value",
        "crypto": [
            "digest = hashlib.md5(payload).hexdigest()",
            "digest = hashlib.sha256(payload).hexdigest()",
            "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
            "key = ec.generate_private_key(ec.SECP256R1())",
            "mac = hmac.new(secret, payload, hashlib.sha1).digest()",
        ],
        "mention": ["# hashlib.md5 was replaced here in {a}", "note = \"do not use hashlib.sha1(x) for {b}\""],
    },
    "java": {
        "ext": ".java",
        "dir": "src/main/java",
        "comment": "//",
        "header": ["package com.example.svc{s};", "", "import java.security.*;", "import javax.crypto.*;", "", "public class Handler{n} {{"],
        "footer": ["}}"],
        "open": "    public int handle{f}(byte[] payload, byte[] secret) throws Exception {{",
        "close": ["    }", ""],
        "indent": "        ",
        "plain": [
            "int value = payload.length + {a};",
            "if (value > {b}) {{ value -= {c}; }}",
            "StringBuilder sb = new StringBuilder(\"r{a}\");",
            "sb.append(value).append(':').append({b});",
            "long total = value * {c}L;",
            "java.util.List<Integer> items = java.util.List.of({a}, {b}, {c});",
        ],
        "ret": "return value;",
        "crypto": [
            "MessageDigest md = MessageDigest.getInstance(\"SHA-1\");",
            "Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");",
            "KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");",
            "Signature s = Signature.getInstance(\"SHA256withECDSA\");",
            "Cipher d = Cipher.getInstance(\"DESede/CBC/PKCS5Padding\");",
        ],
        "mention": ["// MessageDigest.getInstance(\"MD5\") was removed in {a}", "String note = \"never DES for {b}\";"],
    },
    "go": {
        "ext": ".go",
        "dir": "internal",
        "comment": "//",
        "header": [
            "package svc{s}",
            "",
            "import (",
            "\t\"crypto/aes\"",
            "\t\"crypto/ecdsa\"",
            "\t\"crypto/elliptic\"",
            "\t\"crypto/md5\"",
            "\t\"crypto/rand\"",
            "\t\"crypto/rsa\"",
            "\t\"crypto/sha256\"",
            ")",
            "",
        ],
        "footer": [],
        "open": "func handle{n}x{f}(payload, secret []byte) int {{",
        "close": ["}", ""],
        "indent": "\t",
        "plain": [
            "value := len(payload) + {a}",
            "if value > {b} {{ value -= {c} }}",
            "items := []int{{{a}, {b}, {c}}}",
            "for i := range items {{ value += items[i] }}",
            "label := \"r{a}\"",
            "_ = label",
        ],
        "ret": "return value",
        "crypto": [
            "k, _ := rsa.GenerateKey(rand.Reader, 2048)",
            "sum := sha256.Sum256(payload)",
            "h := md5.New()",
            "c, _ := aes.NewCipher(secret)",
            "p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
        ],
        "mention": ["// md5.New() is gone since {a}", "note := \"no sha1.New() for {b}\""],
    },
    "typescript": {
        "ext": ".ts",
        "dir": "src",
        "comment": "//",
        "header": ["import {{ createCipheriv, createECDH, createHash, generateKeyPairSync }} from \"crypto\";", ""],
        "footer": [],
        "open": "export function handle{n}x{f}(payload: Buffer, secret: Buffer, iv: Buffer): number {{",
        "close": ["}", ""],
        "indent": "  ",
        "plain": [
            "let value: number = payload.length + {a};",
            "if (value > {b}) {{ value -= {c}; }}",
            "const items = [{a}, {b}, {c}].map((x) => x * 2);",
            "const record = {{ id: {a}, size: value, ok: true }};",
            "const text = JSON.stringify(record);",
        ],
        "ret": "return value;",
        "crypto": [
            "const h = createHash(\"sha1\").update(payload).digest(\"hex\");",
            "const k = generateKeyPairSync(\"rsa\", {{ modulusLength: 2048 }});",
            "const c = createCipheriv(\"aes-256-gcm\", secret, iv);",
            "const e = createECDH(\"prime256v1\");",
            "const d = createHash(\"sha256\").update(payload).digest();",
        ],
        "mention": ["// createHash(\"md5\") was removed in {a}", "const note = \"no sha1 for {b}\";"],
    },
    "tsx": {
        "ext": ".tsx",
        "dir": "web",
        "comment": "//",
        "header": ["import {{ createHash }} from \"crypto\";", ""],
        "footer": [],
        "open": "export function View{n}x{f}(props: {{ payload: string; secret: string }}) {{",
        "close": ["}", ""],
        "indent": "  ",
        "plain": [
            "const size = props.payload.length + {a};",
            "const items = [{a}, {b}, {c}];",
            "const label = <span className=\"r{a}\">{{size}}</span>;",
        ],
        "ret": "return <div>{{label}}</div>;",
        "crypto": ["const h = createHash(\"sha1\").update(props.payload).digest(\"hex\");", "const d = createHash(\"md5\").update(props.secret).digest(\"hex\");"],
        "mention": ["// createHash(\"sha1\") is display-only here ({a})"],
    },
    "javascript": {
        "ext": ".js",
        "dir": "lib",
        "comment": "//",
        "header": ["const {{ createCipheriv, createHash, generateKeyPairSync }} = require(\"crypto\");", ""],
        "footer": [],
        "open": "function handle{n}x{f}(payload, secret, iv) {{",
        "close": ["}", ""],
        "indent": "  ",
        "plain": [
            "let value = payload.length + {a};",
            "if (value > {b}) {{ value -= {c}; }}",
            "const items = [{a}, {b}, {c}].map((x) => x + 1);",
            "const text = JSON.stringify({{ id: {a}, value }});",
        ],
        "ret": "return value;",
        "crypto": [
            "const h = createHash(\"md5\").update(payload).digest(\"hex\");",
            "const k = generateKeyPairSync(\"rsa\", {{ modulusLength: 1024 }});",
            "const c = createCipheriv(\"des-ede3-cbc\", secret, iv);",
        ],
        "mention": ["// createHash(\"md5\") removed in {a}", "const note = \"rsa 1024 is gone ({b})\";"],
    },
    "csharp": {
        "ext": ".cs",
        "dir": "Services",
        "comment": "//",
        "header": ["using System;", "using System.Security.Cryptography;", "", "namespace Svc{s}", "{{", "    public class Handler{n}", "    {{"],
        "footer": ["    }}", "}}"],
        "open": "        public int Handle{f}(byte[] payload, byte[] secret) {{",
        "close": ["        }", ""],
        "indent": "            ",
        "plain": [
            "int value = payload.Length + {a};",
            "if (value > {b}) {{ value -= {c}; }}",
            "var items = new[] {{ {a}, {b}, {c} }};",
            "var text = $\"r{a}:{{value}}\";",
        ],
        "ret": "return value;",
        "crypto": [
            "using var sha = SHA1.Create();",
            "using var rsa = RSA.Create(2048);",
            "using var aes = Aes.Create();",
            "using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);",
            "using var md5 = MD5.Create();",
        ],
        "mention": ["// MD5.Create() was removed in {a}", "var note = \"no SHA1 for {b}\";"],
    },
    "rust": {
        "ext": ".rs",
        "dir": "src",
        "comment": "//",
        "header": ["use rsa::RsaPrivateKey;", "use sha2::{{Digest, Sha256}};", ""],
        "footer": [],
        "open": "pub fn handle_{n}_{f}(payload: &[u8], secret: &[u8]) -> usize {{",
        "close": ["}", ""],
        "indent": "    ",
        "plain": [
            "let mut value = payload.len() + {a};",
            "if value > {b} {{ value -= {c}; }}",
            "let items = [{a}usize, {b}, {c}];",
            "value += items.iter().sum::<usize>() % {c};",
            "let label = format!(\"r{a}-{{}}\", secret.len());",
        ],
        "ret": "value",
        "crypto": [
            "let digest = Sha256::digest(payload);",
            "let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048);",
            "let h = md5::compute(payload);",
            "let s = sha1::Sha1::digest(secret);",
        ],
        "mention": ["// md5::compute was removed in {a}", "let note = \"no Sha1 for {b}\";"],
    },
}

# Lines of code per language out of 100.
WEIGHTS = [("python", 20), ("java", 18), ("go", 15), ("typescript", 12), ("tsx", 3), ("javascript", 7), ("csharp", 13), ("rust", 12)]

# Files at each service's root: configuration and dependency manifests.
# The lines that configure or pull in cryptography are counted as crypto lines.
CONFIGS = {
    "nginx.conf": (
        "nginx",
        [
            "server {{",
            "    listen 443 ssl;",
            "    server_name svc{s}.example.internal;",
            "    ssl_protocols TLSv1.2 TLSv1.3;",
            "    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA;",
            "    ssl_ecdh_curve X25519:prime256v1;",
            "    location / {{ proxy_pass http://127.0.0.1:{a}; }}",
            "}}",
        ],
        {3, 4, 5},
    ),
    "sshd_config": (
        "sshd",
        [
            "Port 22",
            "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1",
            "Ciphers aes256-gcm@openssh.com,aes128-cbc",
            "MACs hmac-sha2-256,hmac-sha1",
            "HostKeyAlgorithms ssh-ed25519,ssh-rsa",
        ],
        {1, 2, 3, 4},
    ),
    "requirements.txt": ("manifest", ["requests==2.32.3", "cryptography==42.0.5", "pycryptodome==3.20.0", "pyjwt==2.8.0"], {1, 2, 3}),
    "package.json": (
        "manifest",
        [
            "{{",
            "  \"name\": \"svc{s}\",",
            "  \"version\": \"1.0.{a}\",",
            "  \"dependencies\": {{",
            "    \"jsonwebtoken\": \"9.0.2\",",
            "    \"node-forge\": \"1.3.1\"",
            "  }}",
            "}}",
        ],
        {4, 5},
    ),
    "go.mod": ("manifest", ["module example.internal/svc{s}", "", "go 1.24", "", "require golang.org/x/crypto v0.31.0"], {4}),
    "Cargo.toml": (
        "manifest",
        ["[package]", "name = \"svc{s}\"", "version = \"0.1.{a}\"", "edition = \"2021\"", "", "[dependencies]", "rsa = \"0.9\"", "sha2 = \"0.10\"", "md-5 = \"0.10\""],
        {6, 7, 8},
    ),
}

FILES_PER_SERVICE = 24
MIN_FILE_LINES = 150
MAX_FILE_LINES = 1000


def nums(rng):
    return {"a": 1 + rng.below(4096), "b": 1 + rng.below(512), "c": 2 + rng.below(97)}


def code_file(lang, rng, target, s, n):
    """Exactly `target` lines of `lang`, and how many call cryptography."""
    spec = LANGS[lang]
    fmt = {"s": s, "n": n}
    header = [h.format(**fmt) for h in spec["header"]]
    footer = [f.format(**fmt) for f in spec["footer"]]
    body, crypto, f = [], 0, 0
    room = target - len(header) - len(footer)
    while True:
        block, c = [spec["open"].format(n=n, f=f)], 0
        for _ in range(2 + rng.below(6)):
            line = rng.pick(spec["plain"])
            if line.endswith(":") and spec["ext"] == ".py":
                block.append(spec["indent"] + line.format(**nums(rng)))
                line = "    pass"
            block.append(spec["indent"] + line.format(**nums(rng)))
            if rng.chance(9):
                block.append(spec["indent"] + rng.pick(spec["crypto"]).format(**nums(rng)))
                c += 1
            elif rng.chance(60):
                block.append(spec["indent"] + rng.pick(spec["mention"]).format(**nums(rng)))
        block.append(spec["indent"] + spec["ret"].format(**nums(rng)))
        block.extend(spec["close"])
        if len(body) + len(block) > room:
            break
        body.extend(block)
        crypto += c
        f += 1
    pad = [f"{spec['comment']} padding {i}" for i in range(max(room - len(body), 0))]
    lines = header + body + pad + footer
    if len(lines) > target:
        lines = [f"{spec['comment']} line {i}" for i in range(target)]
        crypto = 0
    return lines, crypto


def plan(lines, seed):
    """Yield (relative path, kind, [lines], crypto lines) until `lines` lines."""
    rng = Rng(seed)
    left, s = lines, 0
    while left > 0:
        for name, (kind, template, hot) in CONFIGS.items():
            if len(template) > left:
                continue
            fmt = {"s": s, **nums(rng)}
            body = [t.format(**fmt) for t in template]
            left -= len(body)
            yield f"services/svc{s:04}/{name}", kind, body, len(hot)
        for n in range(FILES_PER_SERVICE):
            if left <= 0:
                break
            r = rng.below(100)
            for lang, w in WEIGHTS:
                if r < w:
                    break
                r -= w
            size = min(left, MIN_FILE_LINES + rng.below(MAX_FILE_LINES - MIN_FILE_LINES + 1))
            body, crypto = code_file(lang, rng, size, s, n)
            left -= len(body)
            spec = LANGS[lang]
            stem = f"Handler{n:02}" if lang in ("java", "csharp") else f"handler_{n:02}"
            yield f"services/svc{s:04}/{spec['dir']}/{stem}{spec['ext']}", lang, body, crypto
        s += 1


def check_lines(value):
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number: {value!r}") from None
    if not 1 <= n <= MAX_LINES:
        raise argparse.ArgumentTypeError(f"--lines must be from 1 to {MAX_LINES}, got {n}")
    return n


def generate(out, lines, seed=1):
    """Write the repository into `out` and return its summary."""
    out = pathlib.Path(out)
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise FileExistsError(f"{out} exists and is not empty")
    digest = hashlib.sha256()
    summary = {"lines": 0, "files": 0, "bytes": 0, "crypto_lines": 0, "lines_by_kind": {}, "seed": seed}
    for rel, kind, body, crypto in plan(lines, seed):
        data = ("\n".join(body) + "\n").encode()
        path = out / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        digest.update(rel.encode() + b"\0" + data + b"\0")
        summary["lines"] += len(body)
        summary["files"] += 1
        summary["bytes"] += len(data)
        summary["crypto_lines"] += crypto
        summary["lines_by_kind"][kind] = summary["lines_by_kind"].get(kind, 0) + len(body)
    summary["lines_by_kind"] = dict(sorted(summary["lines_by_kind"].items()))
    summary["sha256"] = digest.hexdigest()
    return summary


TIME_FIELDS = {
    "User time (seconds)": "user_seconds",
    "System time (seconds)": "system_seconds",
    "Elapsed (wall clock) time (h:mm:ss or m:ss)": "wall_seconds",
    "Maximum resident set size (kbytes)": "max_rss_kib",
    "Exit status": "exit_status",
}


def parse_time_v(text):
    """The fields of GNU time's -v output that a record keeps."""
    out = {}
    for line in text.splitlines():
        key, sep, value = line.strip().rpartition(": ")
        if not sep or key not in TIME_FIELDS:
            continue
        field, value = TIME_FIELDS[key], value.strip()
        if field == "wall_seconds":
            parts = [float(p) for p in value.split(":")]
            secs = 0.0
            for p in parts:
                secs = secs * 60 + p
            out[field] = round(secs, 3)
        elif field in ("max_rss_kib", "exit_status"):
            out[field] = int(value)
        else:
            out[field] = float(value)
    missing = sorted(set(TIME_FIELDS.values()) - set(out))
    if missing:
        raise ValueError(f"GNU time -v output without {', '.join(missing)}")
    return {k: out[k] for k in ["wall_seconds", "user_seconds", "system_seconds", "max_rss_kib", "exit_status"]}


def machine():
    """What the measurement ran on."""
    info = {"system": platform.system(), "machine": platform.machine(), "cpus": os.cpu_count()}
    try:
        cpu = pathlib.Path("/proc/cpuinfo").read_text()
        m = re.search(r"^model name\s*:\s*(.+)$", cpu, re.M)
        if m:
            info["cpu"] = m.group(1).strip()
        mem = re.search(r"^MemTotal:\s*(\d+) kB", pathlib.Path("/proc/meminfo").read_text(), re.M)
        if mem:
            info["memory_mib"] = int(mem.group(1)) // 1024
    except OSError:
        pass
    if os.environ.get("GITHUB_ACTIONS") == "true":
        info["runner"] = os.environ.get("RUNNER_NAME", "github-hosted")
    return info


def measure(args):
    work = pathlib.Path(args.work) if args.work else pathlib.Path(tempfile.mkdtemp(prefix="aegisq-perf-"))
    work.mkdir(parents=True, exist_ok=True)
    repo, report, log = work / "repo", work / "report.json", work / "time.txt"
    summary = generate(repo, args.lines, args.seed)
    cmd = [args.time, "-v", "-o", str(log), args.aegisq, "scan", str(repo), "--reproducible", "--format", "json", "--output", str(report)]
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=False)
    problems = []
    try:
        timing = parse_time_v(log.read_text())
    except (OSError, ValueError) as e:
        print(f"error: no timing from {args.time}: {e}\n{proc.stderr[-2000:]}", file=sys.stderr)
        return 1
    record = {"tool": "aegisq-perf", "workload": "scripts/synth_repo.py", **summary, **timing}
    record["max_rss_mib"] = round(timing["max_rss_kib"] / 1024, 1)
    if proc.returncode != 0 or timing["exit_status"] != 0:
        problems.append(f"the scan failed with exit status {timing['exit_status'] or proc.returncode}: {proc.stderr.strip()[-500:]}")
    else:
        rep = json.loads(report.read_text())
        stats = rep.get("stats", {})
        record.update(
            aegisq_version=rep.get("version"),
            findings=rep.get("summary", {}).get("total", 0),
            files_scanned=stats.get("files_scanned"),
            syntax_analysed=stats.get("syntax_analysed"),
            syntax_fallbacks=stats.get("syntax_fallbacks"),
        )
        if record["files_scanned"] != summary["files"]:
            problems.append(f"the scan read {record['files_scanned']} of {summary['files']} files")
        if not record["findings"]:
            problems.append("the scan reported no findings")
    record["bounds"] = {"max_seconds": args.max_seconds, "max_rss_mib": args.max_rss_mib}
    if args.max_seconds is not None and timing["wall_seconds"] > args.max_seconds:
        problems.append(f"wall time {timing['wall_seconds']} s is over the bound of {args.max_seconds} s")
    if args.max_rss_mib is not None and record["max_rss_mib"] > args.max_rss_mib:
        problems.append(f"peak RSS {record['max_rss_mib']} MiB is over the bound of {args.max_rss_mib} MiB")
    record["within_bounds"] = not problems
    record["machine"] = machine()
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    if args.record:
        pathlib.Path(args.record).write_text(text)
    print(text, end="")
    for p in problems:
        print(f"error: {p}", file=sys.stderr)
    return 1 if problems else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="write the repository")
    g.add_argument("--lines", type=check_lines, required=True)
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("out")
    m = sub.add_parser("measure", help="generate, scan under /usr/bin/time -v, and record")
    m.add_argument("--aegisq", required=True, help="the aegisq binary (a release build)")
    m.add_argument("--lines", type=check_lines, required=True)
    m.add_argument("--seed", type=int, default=1)
    m.add_argument("--work", help="directory for the repository and report (default: a new temporary one)")
    m.add_argument("--time", default="/usr/bin/time", help="GNU time (default: /usr/bin/time)")
    m.add_argument("--max-seconds", type=float, help="fail when the scan's wall time is longer")
    m.add_argument("--max-rss-mib", type=float, help="fail when the scan's peak RSS is larger")
    m.add_argument("--record", help="also write the JSON record here")
    args = ap.parse_args(argv)
    if args.cmd == "generate":
        try:
            summary = generate(args.out, args.lines, args.seed)
        except FileExistsError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    if args.work and pathlib.Path(args.work, "repo").exists():
        print(f"error: {args.work}/repo already exists", file=sys.stderr)
        return 2
    return measure(args)


if __name__ == "__main__":
    sys.exit(main())
