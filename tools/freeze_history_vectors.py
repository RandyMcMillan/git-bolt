#!/usr/bin/env python3
"""Freeze real artifacts made by git-bolt 1.0.0-2.0.0 into vectors/history.json (SPEC-v3.md section 8).

    python3 tools/freeze_history_vectors.py generate <bin-dir> <work-dir>
    python3 tools/freeze_history_vectors.py freeze <work-dir> vectors/history.json

`generate` runs each old release, `<bin-dir>/git-bolt-v<version>` built from its release tag, with its own
global hooks enabled in an isolated HOME, and makes repositories (commits, merges, rebase, amend, modes,
signed commits, submodules), tags, a workflow pin lock and a Notebook the way a user of that release would.
`freeze` reads them back and records raw objects, refs and what the old release itself reported: commit IDs,
`check --strict` results, tag and pin verification, and its verdicts on altered copies.

Expected values therefore come from the old binaries, not from this repository. Dates are fixed, but each
release signs with a fresh throwaway SSH key, so a second `generate` changes the signed objects: the JSON is
the frozen record, and `freeze` on the same work directory reproduces it byte for byte. Nothing is deleted.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# (version, release commit). The commits are the peeled tags listed in tools/check_history.py.
RELEASES = [
    ("1.0.0", "c63df5a3c90d471ff3c82943a692ee9028f8bccd"),
    ("1.1.0", "b816fe0f2187e9682f1de9ce91980fcb380531f4"),
    ("1.2.0", "a2ee78f4a29076aa317940322bae8b5fa4df97da"),
    ("1.2.1", "7f6eef28c4a4aad58b7e0742df8ca955db078b01"),
    ("1.3.0", "30c1a8c1f3dae90df9d16ea4121df3f2389acb65"),
    ("2.0.0", "7339927d6aa4951ac4494de9578dcd6cf96e8b4e"),
]
EMAIL = "corpus@example.invalid"
ACTION_SLUG = "example/act"
HEX64 = re.compile(r"\b[0-9a-f]{64}\b")


def vt(version):
    return tuple(int(x) for x in version.split("."))


class Env:
    """One release's isolated HOME and tools."""

    def __init__(self, work, version, bin_dir=None):
        self.version = version
        self.root = work / version
        self.home = self.root / "home"
        self.bin = self.root / "bin"
        self.t = 1795900000
        if bin_dir is not None:
            for d in (self.home, self.bin, self.root / "tmp"):
                d.mkdir(parents=True)
            os.symlink(Path(bin_dir).resolve() / f"git-bolt-v{version}", self.bin / "git-bolt")
        self.env = {
            "HOME": str(self.home),
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "GIT_CONFIG_NOSYSTEM": "1",
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "XDG_DATA_HOME": str(self.home / ".local" / "share"),
            "TMPDIR": str(self.root / "tmp"),
            "LC_ALL": "C",
        }

    def without_hooks(self):
        """Read back under a fresh HOME without the release's global hooks, keeping only its allowed signers."""
        home = Path(tempfile.mkdtemp(prefix="freeze-home-", dir=self.root))
        write(home / ".gitconfig", f"[gpg \"ssh\"]\n\tallowedSignersFile = {self.home / 'allowed_signers'}\n[protocol \"file\"]\n\tallow = always\n")
        self.env.update({"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"), "XDG_DATA_HOME": str(home / ".local" / "share")})
        return self

    def run(self, args, cwd, check=True, tick=False, stdin=None):
        env = dict(self.env)
        if tick:
            self.t += 60
            env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = f"@{self.t} +0000"
        p = subprocess.run(args, cwd=cwd, env=env, input=stdin, capture_output=True)
        if check and p.returncode != 0:
            raise SystemExit(f"{self.version}: {' '.join(map(str, args))} exited {p.returncode}: {p.stderr.decode(errors='replace')}")
        return p

    def git(self, cwd, *args, **kw):
        return self.run(["git", *args], cwd, **kw)

    def bolt(self, cwd, *args, **kw):
        return self.run(["git-bolt", *args], cwd, check=False, **kw)


def write(path, data):
    path.write_bytes(data if isinstance(data, bytes) else data.encode())


# ---------------------------------------------------------------- generate

def make_repo(e, d, fmt):
    v = vt(e.version)
    g = lambda *a, **kw: e.git(d, *a, **kw)
    e.git(d.parent, "init", "-q", f"--object-format={fmt}", d.name)
    write(d / "a.txt", "hello\n"); g("add", "a.txt"); g("commit", "-q", "-m", "root", tick=True)
    write(d / "a.txt", "hello\ntwo\n"); g("commit", "-q", "-am", "c2", tick=True)
    for b in ("feat", "rb", "o1", "o2"):
        g("branch", b)
    g("switch", "-q", "feat")
    write(d / "f.txt", "f\n"); g("add", "f.txt"); g("commit", "-q", "-m", "f1", tick=True)
    write(d / "f.txt", "f\nf2\n"); g("commit", "-q", "-am", "f2", tick=True)
    g("switch", "-q", "main")
    write(d / "a.txt", "hello\ntwo\nthree\n"); g("commit", "-q", "-am", "c3", tick=True)
    g("merge", "-q", "--no-ff", "feat", "-m", "merge feat", tick=True)
    for b in ("o1", "o2"):
        g("switch", "-q", b); write(d / f"{b}.txt", f"{b}\n"); g("add", f"{b}.txt"); g("commit", "-q", "-m", b, tick=True)
    g("switch", "-q", "main"); g("merge", "-q", "o1", "o2", "-m", "octopus", tick=True)
    g("switch", "-q", "rb")
    write(d / "r.txt", "r1\n"); g("add", "r.txt"); g("commit", "-q", "-m", "r1", tick=True)
    write(d / "r.txt", "r1\nr2\n"); g("commit", "-q", "-am", "r2", tick=True)
    g("rebase", "-q", "main", tick=True)
    g("switch", "-q", "main"); g("merge", "-q", "--ff-only", "rb", tick=True)
    os.symlink("a.txt", d / "link"); write(d / "run.sh", "#!/bin/sh\n"); os.chmod(d / "run.sh", 0o755)
    with open(os.fsencode(d) + b"/n\xe9.txt", "wb") as fh:
        fh.write(b"x\n")
    g("add", "-A"); g("commit", "-q", "-m", "modes", tick=True)
    write(d / "amend.txt", "amend\n"); g("add", "amend.txt"); g("commit", "-q", "-m", "pre-amend", tick=True)
    g("commit", "-q", "--amend", "-m", "amended", tick=True)
    if v >= (1, 1, 0):  # bolt.resign arrived in 1.1.0
        write(d / "s.txt", "s\n"); g("add", "s.txt"); g("commit", "-q", "-S", "-m", "signed", tick=True)
    if v >= (1, 2, 1):  # before 1.2.1 the reference-transaction hook rejects the submodule clone (#75)
        sub = d.parent / f"{d.name}-sub"
        e.git(d.parent, "init", "-q", f"--object-format={fmt}", sub.name)
        write(sub / "s", "sub\n"); e.git(sub, "add", "s"); e.git(sub, "commit", "-q", "-m", "sub-root", tick=True)
        g("submodule", "-q", "add", f"../{sub.name}", "sub", tick=True); g("commit", "-q", "-m", "add submodule", tick=True)
        write(sub / "s", "sub\nsub2\n"); e.git(sub, "commit", "-q", "-am", "sub2", tick=True)
        e.git(d / "sub", "pull", "-q", "origin", "main", tick=True); g("add", "sub"); g("commit", "-q", "-m", "bump submodule", tick=True)
    if v >= (2, 0, 0):
        for args in (("anchor-signed", "-m", "signed anchor"), ("anchor-unsigned", "HEAD~1", "--unsigned", "-m", "unsigned anchor"),
                     ("rel", "--digest-name", "-m", "digest-name anchor")):
            p = e.bolt(d, "tag", *args, tick=True)
            assert p.returncode == 0, p.stderr
    elif v >= (1, 3, 0):
        for args in (("rel13", "-m", "1.3 tag"), ("light13", "HEAD~1", "--lightweight")):
            p = e.bolt(d, "tag", *args, tick=True)
            assert p.returncode == 0, p.stderr
    else:
        digest = HEX64.findall(e.bolt(d, "id", "HEAD").stdout.decode())[-1]
        g("tag", "-a", f"rel+blake3-{digest}", "-m", "digest-bound tag", tick=True)


def generate(bin_dir, work):
    for version, _ in RELEASES:
        e = Env(work, version, bin_dir)
        h = e.home
        for k, val in (("user.name", "Corpus Tester"), ("user.email", EMAIL), ("init.defaultBranch", "main"),
                       ("protocol.file.allow", "always"), ("gpg.format", "ssh")):
            e.git(h, "config", "--global", k, val)
        e.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "corpus-test", "-f", str(h / "signing_key")], h)
        write(h / "allowed_signers", f"{EMAIL} {(h / 'signing_key.pub').read_text().strip()}\n")
        e.git(h, "config", "--global", "user.signingkey", str(h / "signing_key.pub"))
        e.git(h, "config", "--global", "gpg.ssh.allowedSignersFile", str(h / "allowed_signers"))
        p = e.bolt(h, "enable", "--global", *(["--stamp-commits"] if vt(version) >= (2, 0, 0) else []))
        assert p.returncode == 0, p.stderr
        for fmt in ("sha1", "sha256"):
            if fmt == "sha256" and vt(version) < (1, 2, 0):  # SHA-256 repositories arrived in 1.2.0
                continue
            make_repo(e, e.root / fmt, fmt)
        if vt(version) >= (2, 0, 0):
            act = e.root / "act"
            e.git(e.root, "init", "-q", "act"); write(act / "action.yml", "a\n"); e.git(act, "add", ".")
            e.git(act, "commit", "-q", "-m", "act", tick=True); e.git(act, "tag", "-a", "v1", "-m", "v1", tick=True)
            sha = e.git(act, "rev-parse", "HEAD").stdout.decode().strip()
            d = e.root / "sha1"
            (d / ".github" / "workflows").mkdir(parents=True); (d / ".bolt").mkdir()
            write(d / ".github/workflows/ci.yml", f"on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: {ACTION_SLUG}@{sha}\n")
            write(d / ".bolt/policy", f"# git-bolt-policy-v2\nunlisted = error\npin {ACTION_SLUG} tree\n")
            p = e.bolt(d, "lock", "--map", f"{ACTION_SLUG}=file://{act}", "--allow-custom-remotes")
            assert p.returncode == 0, p.stderr
            e.git(d, "add", "-A"); e.git(d, "commit", "-q", "-m", "pins", tick=True)
            p = e.bolt(d, "scan")  # records this repository in the Notebook as well
            assert p.returncode == 0, p.stderr
        print(f"generated {version}")


# ---------------------------------------------------------------- freeze

def oid_of(fmt, kind, raw):
    h = hashlib.new(fmt)
    h.update(f"{kind} {len(raw)}\0".encode() + raw)
    return h.hexdigest()


def flip(hexstr):
    return ("0" if hexstr[0] != "0" else "1") + hexstr[1:]


def read_objects(e, d):
    lines = e.git(d, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)").stdout.decode().split()
    out = {}
    for oid, kind in zip(lines[::2], lines[1::2]):
        out[oid] = (kind, e.git(d, "cat-file", kind, oid).stdout)
    return out


def scratch_clone(e, d, label):
    """A bare copy for altered objects and refs, so the corpus itself is never written to."""
    dst = Path(tempfile.mkdtemp(prefix=f"freeze-{label}-", dir=e.root)) / "repo.git"
    e.git(d.parent, "clone", "-q", "--bare", "--no-local", str(d), str(dst))
    e.git(dst, "fetch", "-q", "origin", "refs/tags/*:refs/tags/*")
    return dst


def altered_header_commit(e, d, fmt, objects, header):
    for c in e.git(d, "rev-list", "--all", "--topo-order").stdout.decode().split():
        raw = objects[c][1]
        m = re.search(rb"^" + header.encode() + rb" blake3 (?:[0-9a-f]+ )?([0-9a-f]{64})$", raw, re.M)
        if m:
            bad = raw[:m.start(1)] + flip(m.group(1).decode()).encode() + raw[m.end(1):]
            return c, bad
    raise SystemExit(f"no {header} header in {d}")


def freeze(work, out):
    doc_formats = {"sha1": {}, "sha256": {}}
    releases, negatives = [], []
    notebook = pins = None
    for version, commit in RELEASES:
        e = Env(work, version).without_hooks()
        rel = {"version": version, "release_commit": commit, "allowed_signers": (e.home / "allowed_signers").read_text(), "formats": {}}
        for fmt in ("sha1", "sha256"):
            d = e.root / fmt
            if not d.exists():
                continue
            objects = read_objects(e, d)
            for oid, (kind, raw) in objects.items():
                assert oid_of(fmt, kind, raw) == oid
                doc_formats[fmt][oid] = (kind, raw)
            refs = dict(l.split(" ", 1)[::-1] for l in e.git(d, "for-each-ref", "--format=%(objectname) %(refname)").stdout.decode().splitlines())
            commits = []
            for c in e.git(d, "rev-list", "--all", "--topo-order").stdout.decode().split():
                ids = HEX64.findall(e.bolt(d, "id", c).stdout.decode())
                p = e.bolt(d, "check", c, "--strict", "--json")
                rep = json.loads(p.stdout)
                assert p.returncode == 0 and rep["status"] == "verified" and ids and rep["blake3"] == ids[-1], (version, fmt, c)
                commits.append({"oid": c, "blake3": ids[-1], "status": rep["status"]})
            tags = []
            for ref in sorted(r for r in refs if r.startswith("refs/tags/")):
                name = ref[len("refs/tags/"):]
                checks = []
                if "+blake3-" in name:
                    checks.append(["check", ref, "--strict"])
                    if vt(version) >= (1, 3, 0):  # `tag --verify` arrived in 1.3.0, its --strict in 2.0.0
                        checks.append(["tag", "--verify", name] + (["--strict"] if vt(version) >= (2, 0, 0) else []))
                if name == "anchor-signed":
                    checks += [["verify", "tag", name, "--strict"], ["verify", "tag", name, "--tree-only"]]
                if vt(version) >= (2, 0, 0) and (name == "anchor-unsigned" or name.startswith("rel+blake3-")):
                    checks.append(["verify", "tag", name, "--allow-unsigned", "--strict"])
                for args in checks:
                    assert e.bolt(d, *args).returncode == 0, (version, fmt, args)
                tags.append({"ref": ref, "commands": checks})
            assert e.bolt(d, "fsck").returncode == 0
            # Altered copies: one bolt-parent and one bolt-tree digest flipped, judged by the old release.
            neg = scratch_clone(e, d, f"{fmt}-headers")
            for header in ("bolt-parent", "bolt-tree"):
                src, bad = altered_header_commit(e, d, fmt, objects, header)
                oid = e.git(neg, "hash-object", "--literally", "-w", "-t", "commit", "--stdin", stdin=bad).stdout.decode().strip()
                assert oid == oid_of(fmt, "commit", bad)
                p = e.bolt(neg, "check", oid, "--strict", "--json")
                old_status = json.loads(p.stdout)["status"] if p.stdout.strip() else None
                if old_status is None:
                    old_status = re.search(rb"\(status: ([a-z_]+)\)", p.stderr).group(1).decode()
                assert p.returncode != 0 and old_status == "digest_mismatch", (version, fmt, header, p.returncode, p.stderr)
                negatives.append({"id": f"{header}_digest_altered", "release": version, "format": fmt, "altered_from": src,
                                  "object": {"oid": oid, "kind": "commit", "raw_hex": bad.hex()},
                                  "command": ["check", oid, "--strict", "--json"], "status": old_status,
                                  "release_exit": p.returncode, "exit": 2})
            rel["formats"][fmt] = {"objects": sorted(objects), "refs": refs, "commits": commits, "tags": tags}
        if vt(version) >= (2, 0, 0):
            d = e.root / "sha1"
            act = read_objects(e, e.root / "act")
            for oid, (kind, raw) in act.items():
                doc_formats["sha1"][oid] = (kind, raw)
            files = {p: e.git(d, "show", f"HEAD:{p}").stdout.decode() for p in (".github/workflows/ci.yml", ".bolt/policy", ".bolt/pins.lock")}
            actrefs = dict(l.split(" ", 1)[::-1] for l in e.git(e.root / "act", "for-each-ref", "--format=%(objectname) %(refname)").stdout.decode().splitlines())
            pin_args = ["verify", "pins", ".github/workflows/ci.yml", "--policy", ".bolt/policy", "--lockfile", ".bolt/pins.lock"]
            mapping = ["--map", f"{ACTION_SLUG}=file://{e.root / 'act'}", "--allow-custom-remotes"]
            assert e.bolt(d, *pin_args, *mapping).returncode == 0
            pins = {"release": version, "format": "sha1", "slug": ACTION_SLUG, "action_objects": sorted(act), "action_refs": actrefs,
                    "files": files, "command": pin_args, "exit": 0}
            nbdir = e.home / ".local/share/git-bolt/notebook"
            shards = {p.name: p.read_text() for p in sorted(nbdir.glob("*.tsv"))}
            for fmt in ("sha1", "sha256"):
                assert e.bolt(e.root / fmt, "scan", "--read-only", "--notebook", str(nbdir)).returncode == 0
            notebook = {"release": version, "shards": shards, "command": ["scan", "--read-only"], "exit": 0}
            # Altered Notebook row, pin lock entry and anchor tag, judged by 2.0.0.
            scratch = Path(tempfile.mkdtemp(prefix="freeze-files-", dir=e.root))
            bad_nb = scratch / "notebook"
            bad_nb.mkdir()
            head_commits = set(e.git(d, "rev-list", "--all").stdout.decode().split())
            bad_shards, flipped = dict(shards), None
            for name, text in shards.items():
                rows = text.split("\n")
                for i, row in enumerate(rows):
                    parts = row.split("\t")
                    if flipped is None and len(parts) == 3 and parts[0] == "commit" and parts[1] in head_commits:
                        parts[2] = flip(parts[2]); rows[i] = "\t".join(parts); flipped = parts[1]
                bad_shards[name] = "\n".join(rows)
            for name, text in bad_shards.items():
                write(bad_nb / name, text)
            assert e.bolt(d, "scan", "--read-only", "--notebook", str(bad_nb)).returncode == 2
            changed = {k: v for k, v in bad_shards.items() if v != shards[k]}
            negatives.append({"id": "notebook_row_altered", "release": version, "format": "sha1", "altered_commit": flipped,
                              "shards": changed, "command": ["scan", "--read-only"], "release_exit": 2, "exit": 2})
            lock = files[".bolt/pins.lock"]
            m = HEX64.search(lock.split("\n", 1)[1])
            bad_lock = lock.replace(m.group(0), flip(m.group(0)), 1)
            pin_dir = scratch / "pins"
            (pin_dir / ".bolt").mkdir(parents=True)
            write(pin_dir / ".bolt/pins.lock", bad_lock)
            bad_pin_args = ["verify", "pins", ".github/workflows/ci.yml", "--policy", ".bolt/policy", "--lockfile", str(pin_dir / ".bolt/pins.lock")]
            assert e.bolt(d, *bad_pin_args, *mapping).returncode == 2
            negatives.append({"id": "pins_lock_digest_altered", "release": version, "format": "sha1", "lockfile": bad_lock,
                              "command": pin_args, "release_exit": 2, "exit": 2})
            neg = scratch_clone(e, d, "sha1-anchor")
            raw = e.git(d, "cat-file", "tag", "anchor-unsigned").stdout
            m = re.search(rb"^Bolt-Tree: blake3:([0-9a-f]{64})$", raw, re.M)
            bad = raw[:m.start(1)] + flip(m.group(1).decode()).encode() + raw[m.end(1):]
            oid = e.git(neg, "hash-object", "-w", "-t", "tag", "--stdin", stdin=bad).stdout.decode().strip()
            e.git(neg, "update-ref", "refs/tags/anchor-unsigned", oid)
            assert e.bolt(neg, "verify", "tag", "anchor-unsigned", "--allow-unsigned", "--tree-only").returncode == 2
            negatives.append({"id": "anchor_bolt_tree_altered", "release": version, "format": "sha1",
                              "object": {"oid": oid, "kind": "tag", "raw_hex": bad.hex()}, "ref": "refs/tags/anchor-unsigned",
                              "command": ["verify", "tag", "anchor-unsigned", "--allow-unsigned", "--tree-only"], "release_exit": 2, "exit": 2})
        releases.append(rel)
    git_version = subprocess.run(["git", "--version"], capture_output=True).stdout.decode().strip()
    doc = {
        "schema_version": 1,
        "description": ("Artifacts made by git-bolt 1.0.0-2.0.0 with their own hooks (SPEC-v3.md section 8), for both object formats. "
                        "Each release lists the objects and refs it produced and what it reported itself: every commit's ID and "
                        "`check --strict` status, the tag and pin commands it accepted, and how it rejected altered copies (`release_exit`; releases before 2.0.0 exit 1 on a digest mismatch, later ones 2). "
                        "A current release must give the same answers, with exit 2 for every altered copy. Generated by tools/freeze_history_vectors.py; signed objects use "
                        "throwaway keys, so the file is a frozen record rather than a regenerable one."),
        "git_version": git_version,
        "formats": {f: {"objects": [{"oid": o, "kind": k, "raw_hex": r.hex()} for o, (k, r) in sorted(objs.items())]}
                    for f, objs in doc_formats.items()},
        "releases": releases,
        "pins": pins,
        "notebook": notebook,
        "negative": negatives,
    }
    text = json.dumps(doc, indent=1, sort_keys=False) + "\n"
    assert text.isascii() and "\\u" not in text, "tests/conformance.rs reads ASCII JSON without \\u escapes"
    for marker in (str(work), os.path.expanduser("~")):
        assert marker not in text, f"local path {marker} leaked into the vectors"
    Path(out).write_text(text)
    print(f"wrote {out}: {len(releases)} releases, " + ", ".join(f"{f} {len(o)} objects" for f, o in doc_formats.items()) + f", {len(negatives)} altered cases")


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "generate":
        work = Path(sys.argv[3]).resolve()
        if work.exists():
            raise SystemExit(f"{work} exists")
        work.mkdir(parents=True)
        generate(sys.argv[2], work)
    elif len(sys.argv) == 4 and sys.argv[1] == "freeze":
        freeze(Path(sys.argv[2]).resolve(), sys.argv[3])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
