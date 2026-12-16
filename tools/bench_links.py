#!/usr/bin/env python3
"""Compare git-bolt versions on real Git commands, including v3 link histories.

    python3 -IB tools/bench_links.py prepare /path/to/fixtures
    python3 -IB tools/bench_links.py check /path/to/fixtures old=/old/git-bolt new=/new/git-bolt
    python3 -IB tools/bench_links.py measure /path/to/fixtures old=/old/git-bolt new=/new/git-bolt

Use locked release builds and a quiet machine for `measure`. `prepare` and `check`
read no clocks. Normal Git repos and Notebooks are never used. `native` gives
each generation its own wire format over the SAME canonical content, not the
same raw commits. `legacy` gives every binary identical, already stamped bytes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import zlib


CASES = ("plain-sha1-1000", "plain-sha1-5000", "plain-sha1-60000", "plain-sha256-5000",
         "legacy-sha1-5000", "legacy-sha256-5000", "native-sha1-5000", "native-sha256-5000")


def emit(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(repo, env, *args, stdin=None, **extra):
    p = subprocess.run(args, cwd=repo, env=env | extra, input=stdin, capture_output=True, timeout=180)
    if p.returncode:
        raise RuntimeError(f"{args}: exit {p.returncode}: {p.stderr[-1000:]!r}")
    return p.stdout.decode().strip()


def environment(home, git):
    (home / "empty").mkdir(parents=True)
    return dict(HOME=str(home), GIT_CONFIG_NOSYSTEM="1", GIT_TEMPLATE_DIR=str(home / "empty"),
                LC_ALL="C", PATH=os.pathsep.join((str(git.parent), os.defpath)), TMPDIR=str(home),
                GIT_AUTHOR_NAME="t", GIT_COMMITTER_NAME="t", GIT_AUTHOR_EMAIL="t@t.invalid",
                GIT_COMMITTER_EMAIL="t@t.invalid", GIT_AUTHOR_DATE="1700123456 +0000",
                GIT_COMMITTER_DATE="1700123456 +0000", GIT_BOLT_REAL_GIT=str(git),
                GIT_BOLT_NOTEBOOK=str(home / "book"))


def plain_history(n):
    # Stabilize the tree after 500 commits to vary only history depth.
    data = [b"blob\nmark :1\ndata 1\nx\n"]
    for i in range(n):
        data.append((f"commit refs/heads/main\ncommitter t <t@t.invalid> {1700000000+i} +0000\n"
                     f"data 3\nc{i % 10}\nM 100644 :1 f{i % 500}.txt\n\n").encode())
    return b"".join(data)


def stamped_history(repo, fmt, n, v3):
    # Construct both encodings independently of either binary. Stock Git
    # subsequently validates the stored objects and the full connectivity.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from blake3_ref import derive_key

    def store(kind, contents):
        raw = f"{kind} {len(contents)}\0".encode() + contents
        name = hashlib.new(fmt, raw).hexdigest()
        path = repo / "objects" / name[:2] / name[2:]
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(zlib.compress(raw, 1))
        return name

    blob = b"example\n"
    prefix = b"100644 file\0"
    tree = store("tree", prefix + bytes.fromhex(store("blob", blob)))
    td = derive_key("git-bolt 2026-11-28 directory", prefix + derive_key("git-bolt 2026-11-28 file", blob)).hex()
    parent = digest = ""
    for i in range(n):
        meta = f"author t <t@t.invalid> 1700000000 +0000\ncommitter t <t@t.invalid> {1700000000+i} +0000\n"
        canon = f"tree {td}\n" + (f"parent {digest}\n" if i else "")
        native = f"tree {tree}\n" + (f"parent {parent}\n" if i else "")
        if v3:
            record = f"bolt-links blake3-v3 {fmt} t={tree}:{td}" + (f" p={parent}:{digest}" if i else "")
        else:
            record = f"bolt-tree blake3 {tree} {td}" + (f"\nbolt-parent blake3 {digest}" if i else "")
        parent = store("commit", f"{native}{meta}{record}\n\n{i}\n".encode())
        digest = derive_key("git-bolt 2026-11-28 commit", f"{canon}{meta}\n{i}\n".encode()).hex()
    return parent, digest


def prepare(base, git):
    base.mkdir(parents=True, exist_ok=True)
    for case in CASES:
        kind, fmt, count = case.split("-")
        dest = base / (case + ".bundle")
        with tempfile.TemporaryDirectory(dir=base) as d:
            home = Path(d)
            env = environment(home, git)
            repo = home / "objects.git"
            run(home, env, git, "init", "--bare", "-q", "-b", "main", "--object-format=" + fmt, repo)
            digest = None
            if kind == "plain":
                run(repo, env, git, "fast-import", "--quiet", stdin=plain_history(int(count)))
            else:
                tip, digest = stamped_history(repo, fmt, int(count), kind == "native")
                run(repo, env, git, "update-ref", "refs/heads/main", tip)
            run(repo, env, git, "fsck", "--strict", "--no-dangling")
            run(repo, env, git, "bundle", "create", dest, "main")
            emit(case=case, bundle_sha256=sha(dest), expected_canonical=digest)


class Fixture:
    def run(self, *args, **kw):
        return run(self.repo, self.env, *args, **kw)

    def __init__(self, home, git, exe, case, base):
        self.home, self.git, self.exe = home, git, exe
        self.env = environment(home, git)
        self.repo = home / "repo"
        self.repo.mkdir()
        kind, fmt, count = case.split("-")
        self.v3 = self.run(exe, "--version").startswith("git-bolt 3.")
        source = case.replace("native", "legacy") if not self.v3 else case
        self.run(git, "init", "--quiet", "--object-format=" + fmt, "-b", "main")
        self.run(git, "config", "gc.auto", "0")
        tip = self.run(git, "bundle", "unbundle", base / (source + ".bundle")).split()[0]
        self.run(git, "reset", "-q", "--hard", tip)
        self.tip = self.head()
        if tip != self.tip or self.run(git, "rev-list", "--count", "HEAD") != count:
            raise RuntimeError("wrong history size or tip")
        if kind != "plain":
            self.run(exe, "check", "HEAD", "--no-shallow", "--strict-v3" if kind == "native" and self.v3 else "--strict")
        self.run(exe, "enable", "--local")

    def head(self):
        return self.run(self.git, "rev-parse", "HEAD")

    def digest(self):
        if self.v3:
            return self.run(self.exe, "id", "--v3", "HEAD").removeprefix("blake3-v3:")
        return self.run(self.exe, "id", "HEAD")

    def cold(self):
        for path in [self.home / "book", self.repo / ".git/bolt-frontier"]:
            if path.exists():
                shutil.rmtree(path)
        (self.repo / ".git/bolt-cache").unlink(missing_ok=True)

    def book(self):
        files = sorted((self.home / "book").glob("*.tsv"))
        if not files:
            raise RuntimeError("no Notebook recorded")
        d = hashlib.sha256()
        for f in files:
            d.update(f.name.encode())
            d.update(f.read_bytes())
        return d.hexdigest()

    def sample(self, op, i, clock):
        if op.startswith("cold"):
            self.cold()
        if op.endswith("branch"):
            cmd = [self.git, "branch", f"{op}-{i}"]
        elif op == "verify":
            cmd = [self.exe, "verify", "--read-only"]
        elif op == "check":
            cmd = [self.exe, "check", "HEAD", "--strict", "--no-shallow"]
        else:
            cmd = [self.git, "commit", "-q", "--allow-empty", "-m", f"{op}-{i}"]
        start = clock()
        self.run(*cmd)
        duration = clock() - start
        if op.endswith(("commit", "stamp")):
            if self.head() == self.tip:
                raise RuntimeError("commit did not advance")
            if op.endswith("stamp"):
                raw = self.run(self.git, "cat-file", "commit", "HEAD")
                if ("\nbolt-links blake3-v3 " if self.v3 else "\nbolt-tree blake3 ") not in raw:
                    raise RuntimeError("stamp was not issued")
            if i == 0:
                if op.endswith("stamp"):
                    self.run(self.exe, "check", "--strict-v3" if self.v3 else "--strict", "--no-shallow")
                self.measured = self.digest()
            self.run(self.git, "update-ref", "refs/heads/main", self.tip, GIT_BOLT_SKIP_HOOK="1")
        return duration


def compare(base, case, git, binaries, measure):
    clock = time.perf_counter_ns if measure else lambda: 0
    with tempfile.TemporaryDirectory(prefix="links-") as d:
        runs = {name: Fixture(Path(d) / str(i), git, path, case, base) for i, (name, path) in enumerate(binaries.items())}
        if len({r.digest() for r in runs.values()}) != 1:
            raise RuntimeError("canonical contents differ before measurement")
        native = case.startswith("native")
        if not native and len({r.tip for r in runs.values()}) != 1:
            raise RuntimeError("different input Git objects")
        emit(case=case, git={k:r.tip for k,r in runs.items()}, canonical=next(iter(runs.values())).digest())
        ops = ["cold_branch", "warm_branch", "warm_commit", "verify"]
        if not case.startswith("plain"):
            ops += ["check"]
        if case.endswith("-5000"):
            ops += ["cold_stamp", "warm_stamp"]
        for op in ops:
            if op == "cold_stamp":
                for r in runs.values():
                    r.run(r.exe, "enable", "--local", "--stamp-commits")
            trials = (4 if op.startswith("cold") else 8) if measure else 1
            samples = {name: [] for name in runs}
            for i in range(0 if op.startswith("cold") else -1, trials):
                order = list(runs)
                pos = i % len(order)
                order = order[pos:] + order[:pos]
                if (i // len(order)) % 2:
                    order.reverse()
                for name in order:
                    value = runs[name].sample(op, i, clock)
                    if i >= 0:
                        samples[name].append(value)
            if op.endswith(("commit", "stamp")) and len({r.measured for r in runs.values()}) != 1:
                raise RuntimeError(f"different canonical results: {case} {op}")
            if op == "warm_commit" and not native and len({r.book() for r in runs.values()}) != 1:
                raise RuntimeError("Notebook contents differ on identical inputs")
            if measure:
                emit(case=case, operation=op, ns=samples, median_ms={k:round(statistics.median(t)/1e6, 4) for k,t in samples.items()})


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["prepare", "check", "measure"])
    ap.add_argument("fixtures", type=Path)
    ap.add_argument("binaries", nargs="*", help="name=path pairs, two or more")
    ap.add_argument("--git", default="git")
    ap.add_argument("--case", choices=CASES, action="append")
    args = ap.parse_args()
    base = args.fixtures.resolve()
    git = Path(shutil.which(args.git)).resolve(strict=True)
    if args.mode == "prepare":
        prepare(base, git)
        return
    binaries = {name:Path(path).resolve(strict=True) for name,path in (s.split("=",1) for s in args.binaries)}
    if len(binaries) < 2 or len(binaries) != len(args.binaries):
        ap.error("supply at least two distinct name=path pairs")
    for name, path in [("git",git), *binaries.items()]:
        emit(name=name, sha256=sha(path), version=subprocess.check_output([path,"--version"], text=True).strip())
    for case in args.case or CASES:
        compare(base, case, git, binaries, args.mode == "measure")
    emit(done=args.mode)


if __name__ == "__main__":
    main()
