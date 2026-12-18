#!/usr/bin/env python3
"""Freeze vectors/v3-writer.json: what the v3 writer must emit for real candidate commits (SPEC-v3.md sections 3, 6 and 8).

    freeze_writer_vectors.py generate <git-bolt> <git-bolt-2.0.0> <work>
    freeze_writer_vectors.py freeze <work> <out.json>

`generate` makes candidate commits in SHA-1 and SHA-256 repositories with Git and the git-bolt hooks (`git bolt enable
--global --stamp-commits` in an isolated HOME): root, single parent, merge, octopus merge, a repeated parent, gitlinks,
plain and 2.0.0-stamped parents, amended commits that still carry an old stamp, an already stamped commit, foreign
headers, SSH-signed commits and merges (one with bolt.resign=false), an encoding header with no final newline, and a
mergetag. Each candidate is what Git wrote before the hook ran (the reflog entry before `git-bolt: add BLAKE3 v3 commit
links`); in the two cases where the writer must change nothing, it is the commit the hook left alone.

`freeze` records the candidates, their objects and each submodule's objects, and computes each expected output here:
drop the writer's own headers (`bolt-links blake3-v3`, `bolt-tree`/`bolt-parent`/`bolt-gitlink blake3`), then insert one
record after `committer`, built by tools/gen_v3_conformance_vectors.py (hashlib object IDs, pure-Python BLAKE3), not by
the Rust code; where nothing must change, the expected output is the candidate itself. It asserts that the output git-bolt wrote during `generate` matches. Signed candidates are stored
unsigned: the test signs them with its own throwaway key, and only the unsigned part of the output is compared.
"""
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys

TOOLS = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("gen_v3", TOOLS / "gen_v3_conformance_vectors.py")
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

FORMATS = ("sha1", "sha256")
SUBMODULE_PATHS = ("sub", "deps/sub2")
STAMP_MSG = "git-bolt: add BLAKE3 v3 commit links"
OWNED = re.compile(rb"bolt-links blake3-v3( |$)|bolt-(tree|parent|gitlink) blake3( |$)")
SIG = {"sha1": b"gpgsig", "sha256": b"gpgsig-sha256"}


class Env:
    def __init__(self, work: pathlib.Path, bolt: pathlib.Path):
        self.home = work / "home"
        self.home.mkdir()
        bindir = work / "bin"
        bindir.mkdir()
        (bindir / "git-bolt").symlink_to(bolt)
        self.base = {"HOME": str(self.home), "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "GIT_CONFIG_NOSYSTEM": "1",
                     "LANG": "C", "TZ": "UTC"}
        self.tick = 1800000000

    def run(self, args, cwd, env=None, inp=None, ok=True):
        self.tick += 60
        e = dict(self.base, GIT_AUTHOR_DATE=f"{self.tick} +0000", GIT_COMMITTER_DATE=f"{self.tick} +0000", **(env or {}))
        p = subprocess.run([str(a) for a in args], cwd=cwd, env=e, input=inp, capture_output=True)
        if ok and p.returncode != 0:
            raise SystemExit(f"failed: {args}\n{p.stdout.decode(errors='replace')}{p.stderr.decode(errors='replace')}")
        return p

    def git(self, cwd, *args, **kw):
        return self.run(["git", *args], cwd, **kw)

    def out(self, cwd, *args):
        return self.git(cwd, *args).stdout.decode().strip()


def generate(bolt: pathlib.Path, old: pathlib.Path, work: pathlib.Path):
    if work.exists():
        raise SystemExit(f"{work} exists")
    work.mkdir(parents=True)
    env = Env(work, bolt)
    home = env.home
    for key, value in [("user.name", "Writer Test"), ("user.email", "writer@example.org"), ("init.defaultBranch", "main"),
                       ("protocol.file.allow", "always"), ("core.logAllRefUpdates", "true"), ("gpg.format", "ssh"),
                       ("user.signingkey", str(home / "key.pub")), ("gpg.ssh.allowedSignersFile", str(home / "allowed"))]:
        env.git(home, "config", "--global", key, value)
    env.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "writer", "-f", home / "key"], home)
    (home / "allowed").write_text("writer@example.org " + (home / "key.pub").read_text())
    env.run(["git-bolt", "enable", "--global", "--stamp-commits"], home)
    (work / "git_version").write_text(env.out(home, "--version"))

    for fmt in FORMATS:
        root = work / fmt
        root.mkdir()
        sub, sup = root / "sub", root / "super"
        for repo in (sub, sup):
            env.git(root, "init", "-q", f"--object-format={fmt}", repo.name)
        cases = []

        def write(name, data):
            path = sup / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data if isinstance(data, bytes) else data.encode())
            env.git(sup, "add", name)

        def commit(repo, msg, files=(), *extra, **kw):
            for name, data in files:
                path = repo / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data if isinstance(data, bytes) else data.encode())
                env.git(repo, "add", name)
            env.git(repo, "commit", "-q", *extra, "-m", msg, **kw)
            return env.out(repo, "rev-parse", "HEAD")

        def case(name, expect="stamped", sign=False, resign=True):
            head = env.out(sup, "rev-parse", "HEAD")
            top = env.out(sup, "reflog", "-1", "--format=%gs", "HEAD")
            if expect == "stamped":
                assert top == STAMP_MSG, (fmt, name, top)
                candidate = env.out(sup, "rev-parse", "HEAD@{1}")
            else:
                candidate = head
            cases.append({"name": name, "candidate": candidate, "written": head, "expect": expect, "sign": sign, "resign": resign})

        s1 = commit(sub, "sub one", [("s.txt", "one\n")])
        commit(sub, "sub two", [("s.txt", "two\n")])
        commit(sup, "root", [("a.txt", "a\n"), ("bin/x", b"\x00\xff")])
        case("root")
        base = commit(sup, "child", [("a.txt", "a2\n")])
        case("single_parent")
        for b in ("f1", "f2", "f3", "sm"):
            env.git(sup, "checkout", "-q", "-b", b, base)
            commit(sup, b, [(f"{b}.txt", b)])
        env.git(sup, "checkout", "-q", "main")
        commit(sup, "main moves", [("m.txt", "m\n")])
        env.git(sup, "merge", "-q", "--no-ff", "-m", "merge f1", "f1")
        case("merge")
        env.git(sup, "merge", "-q", "--no-ff", "-m", "octopus", "f2", "f3")
        case("octopus_merge")
        env.git(sup, "submodule", "add", "-q", "../sub", "sub")
        commit(sup, "add submodule")
        case("gitlink")
        env.git(sup, "submodule", "add", "-q", "../sub", "deps/sub2")
        commit(sup, "same commit at a second path")
        case("same_gitlink_twice")
        # Each submodule now points at a commit that only its own store holds.
        commit(sup / "sub", "only in sub", [("own.txt", "sub\n")])
        env.git(sup / "deps/sub2", "checkout", "-q", s1)
        commit(sup / "deps/sub2", "only in deps/sub2", [("own.txt", "sub2\n")])
        env.git(sup, "add", "sub", "deps/sub2")
        commit(sup, "two distinct gitlinks")
        case("two_gitlinks")
        env.git(sup, "update-index", "--add", "--cacheinfo", f"160000,{'1' * len(s1)},ghost")
        commit(sup, "gitlink without a checkout")
        case("gitlink_not_checked_out")
        commit(sup, "plain", [("p.txt", "p\n")], env={"GIT_BOLT_SKIP_HOOK": "1"})
        commit(sup, "child of plain", [("p.txt", "p2\n")])
        case("child_of_plain")
        commit(sup, "legacy", [("l.txt", "l\n")], env={"GIT_BOLT_SKIP_HOOK": "1"})
        env.run([old, "__hook-post-commit"], sup)
        legacy = env.out(sup, "rev-parse", "HEAD")
        commit(sup, "child of 2.0.0", [("l.txt", "l2\n")])
        case("child_of_2_0_0")
        env.git(sup, "checkout", "-q", "-b", "leg", legacy)
        write("l.txt", "amended\n")
        env.git(sup, "commit", "-q", "--amend", "--no-edit")
        case("amended_2_0_0_commit")
        env.git(sup, "checkout", "-q", "main")
        write("a.txt", "amend\n")
        env.git(sup, "commit", "-q", "--amend", "--no-edit")
        case("amended_v3_commit")
        env.run(["git-bolt", "__hook-post-commit"], sup)
        case("already_stamped", expect="unchanged")
        x, y = env.out(sup, "rev-parse", "HEAD~1"), env.out(sup, "rev-parse", "HEAD")
        raw = env.git(sup, "cat-file", "commit", "HEAD").stdout
        head = [l for l in raw.split(b"\n\n")[0].split(b"\n") if not l.startswith((b"parent ", b"bolt-links "))]
        spliced = {
            "repeated_parent": b"\n".join([head[0]] + [b"parent " + p.encode() for p in (x, y, x)] + head[1:]) + b"\n\nrepeated parent\n",
            "foreign_headers": b"\n".join([head[0], b"parent " + y.encode()] + head[1:]
                                          + [b"x-custom first", b" continued", b"bolt-links other-token keep"]) + b"\n\nforeign headers\n",
        }
        for name, data in spliced.items():
            made = env.git(sup, "hash-object", "-t", "commit", "-w", "--stdin", inp=data).stdout.decode().strip()
            env.git(sup, "update-ref", "refs/heads/main", made, env={"GIT_BOLT_SKIP_HOOK": "1"})
            env.git(sup, "reset", "-q", "--hard", made)
            write(f"{name}.txt", name)
            env.git(sup, "commit", "-q", "--amend", "--no-edit")
            case(name)
        commit(sup, "signed", [("sg.txt", "s\n")], "-S")
        case("signed", sign=True)
        env.git(sup, "merge", "-q", "--no-ff", "-S", "-m", "signed merge", "sm")
        case("signed_merge", sign=True)
        commit(sup, "signed, bolt.resign=false", [("rs.txt", "rs\n")], "-S",
               env={"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "bolt.resign", "GIT_CONFIG_VALUE_0": "false"})
        case("signed_resign_false", expect="unchanged", sign=True, resign=False)
        (root / "msg").write_bytes(b"caf\xe9, no final newline")
        write("e.txt", "e\n")
        env.git(sup, "-c", "i18n.commitEncoding=ISO-8859-1", "commit", "-q", "--cleanup=verbatim", "-F", root / "msg")
        case("encoding_no_final_newline")
        env.git(sup, "tag", "-s", "-m", "release", "rel", "f3")
        env.git(sup, "checkout", "-q", "-b", "tagmerge", base)
        commit(sup, "before the tag merge", [("t.txt", "t\n")])
        env.git(sup, "merge", "-q", "--no-ff", "-m", "merge a signed tag", "rel")
        case("mergetag")
        (root / "cases.json").write_text(json.dumps(cases, indent=1))
    print("generated", work)


def objects(repo: pathlib.Path, fmt: str) -> dict:
    data = subprocess.run(["git", "cat-file", "--batch-all-objects", "--batch"], cwd=repo, capture_output=True, check=True,
                          env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1")).stdout
    out, i = {}, 0
    while i < len(data):
        nl = data.index(b"\n", i)
        oid, kind, size = data[i:nl].decode().split()
        raw = data[nl + 1:nl + 1 + int(size)]
        i = nl + 2 + int(size)
        assert hashlib.new(fmt, f"{kind} {len(raw)}\0".encode() + raw).hexdigest() == oid
        out[oid] = (kind, raw)
    return out


def oid_of(fmt: str, kind: str, raw: bytes) -> str:
    return hashlib.new(fmt, f"{kind} {len(raw)}\0".encode() + raw).hexdigest()


def header_blocks(raw: bytes):
    """(header blocks, separator + body). A block is one top-level header with its continuation lines."""
    head, sep, body = raw.partition(b"\n\n")
    blocks = []
    for line in head.split(b"\n"):
        if line.startswith(b" ") and blocks:
            blocks[-1].append(line)
        else:
            blocks.append([line])
    return blocks, sep + body


def join(blocks, rest) -> bytes:
    return b"\n".join(l for b in blocks for l in b) + rest


def unsigned(fmt: str, raw: bytes) -> bytes:
    blocks, rest = header_blocks(raw)
    return join([b for b in blocks if not b[0].startswith(SIG[fmt] + b" ")], rest)


def closure(pool: dict, starts) -> set:
    seen, todo = set(), list(starts)
    while todo:
        oid = todo.pop()
        if oid in seen or oid not in pool:
            continue
        seen.add(oid)
        kind, raw = pool[oid]
        if kind == "commit":
            head = raw.split(b"\n\n", 1)[0].split(b"\n")
            todo += [l.split(b" ")[1].decode() for l in head if l.startswith((b"tree ", b"parent "))]
        elif kind == "tree":
            i, width = 0, hashlib.new("sha1" if len(oid) == 40 else "sha256").digest_size
            while i < len(raw):
                sp, nul = raw.index(b" ", i), raw.index(b"\x00", i)
                if raw[i:sp] != b"160000":
                    todo.append(raw[nul + 1:nul + 1 + width].hex())
                i = nul + 1 + width
    return seen


def gitlink_paths(store, tree: str, prefix=b""):
    for mode, name, target in store.entries(tree):
        mode = mode.lstrip(b"0")
        if mode == b"40000":
            yield from gitlink_paths(store, target, prefix + name + b"/")
        elif mode == b"160000":
            yield (prefix + name).decode(), target


def expected(fmt: str, store, subs, candidate: bytes) -> bytes:
    """SPEC-v3 sections 3 and 6: drop the writer's own headers, then one record right after `committer`.

    `subs` maps each submodule path to the store checked out there: a gitlink's digest comes from its own path."""
    tree, parents = store.fields(oid_of(fmt, "commit", candidate))
    gmap = {oid: subs[path].h3(oid) for path, oid in gitlink_paths(store, tree)
            if path in subs and subs[path].kind(oid) == "commit"}
    blocks, rest = header_blocks(candidate)
    blocks = [b for b in blocks if not OWNED.match(b[0])]
    at = next(i for i, b in enumerate(blocks) if b[0].startswith(b"committer ")) + 1
    return join(blocks[:at] + [[store.record(tree, parents, gmap)]] + blocks[at:], rest)


def freeze(work: pathlib.Path, out: pathlib.Path):
    doc = {"schema_version": 2,
           "description": "Candidate commits and the exact v3 writer output for each (SPEC-v3.md sections 3, 6 and 8). "
                          "Frozen by tools/freeze_writer_vectors.py; expected outputs come from tools/gen_v3_conformance_vectors.py.",
           "git_version": (work / "git_version").read_text().strip(),
           "submodule_paths": list(SUBMODULE_PATHS),
           "formats": {}}
    for fmt in FORMATS:
        sup = work / fmt / "super"
        pool = objects(sup, fmt)
        sub_pools = {path: objects(sup / ".git/modules" / path, fmt) for path in SUBMODULE_PATHS}
        cases = json.loads((work / fmt / "cases.json").read_text())
        frozen, extra = [], {}
        for c in cases:
            raw = pool[c["candidate"]][1]
            cand = unsigned(fmt, raw) if c["sign"] else raw
            assert (cand != raw) == c["sign"], c["name"]
            cand_oid = oid_of(fmt, "commit", cand)
            extra[cand_oid] = ("commit", cand)
            frozen.append((c, cand_oid, cand))
        pool.update(extra)
        keep = closure(pool, [oid for _, oid, _ in frozen])
        store = gen.Store(fmt)
        for oid in keep:
            assert store.put(*pool[oid]) == oid
        tops = {path: set() for path in SUBMODULE_PATHS}
        for _, cand_oid, _ in frozen:
            for path, oid in gitlink_paths(store, store.fields(cand_oid)[0]):
                if path in tops and oid in sub_pools[path]:
                    tops[path].add(oid)
        subs, sub_keep = {}, {}
        for path in SUBMODULE_PATHS:
            subs[path], sub_keep[path] = gen.Store(fmt), closure(sub_pools[path], tops[path])
            for oid in sub_keep[path]:
                assert subs[path].put(*sub_pools[path][oid]) == oid
        out_cases = []
        for c, cand_oid, cand in frozen:
            written = pool[c["written"]][1]
            if c["expect"] == "unchanged":
                assert c["written"] == c["candidate"], c["name"]
                exp_oid = cand_oid
            else:
                exp = expected(fmt, store, subs, cand)
                exp_oid = oid_of(fmt, "commit", exp)
                got = unsigned(fmt, written) if c["sign"] else written
                assert got == exp, f"{fmt} {c['name']}: git-bolt wrote\n{got.decode(errors='replace')}\nexpected\n{exp.decode(errors='replace')}"
                assert (got != written) == c["sign"], c["name"]
            out_cases.append({"name": c["name"], "candidate": cand_oid, "sign": c["sign"], "resign": c["resign"],
                              "expect": c["expect"], "expected": exp_oid})
        by = {c["name"]: pool[c["candidate"]][1] for c, _, _ in frozen}
        assert re.search(rb"\nbolt-tree blake3 ", by["amended_2_0_0_commit"]) and b"\nbolt-gitlink blake3 " in by["amended_2_0_0_commit"]
        assert b"\nbolt-links blake3-v3 " in by["amended_v3_commit"]
        assert b"\nx-custom first\n continued\nbolt-links other-token keep\n" in by["foreign_headers"]
        assert by["repeated_parent"].count(b"\nparent ") == 3 and b"\nmergetag object " in by["mergetag"]
        assert b"\nencoding ISO-8859-1\n" in by["encoding_no_final_newline"] and not by["encoding_no_final_newline"].endswith(b"\n")
        # A writer that read every gitlink from one submodule's store must fail: each link here is in its own store only.
        own = dict(gitlink_paths(store, store.fields(oid_of(fmt, "commit", by["two_gitlinks"]))[0]))
        assert set(own) == set(SUBMODULE_PATHS) and own["sub"] != own["deps/sub2"], own
        for path, other in (SUBMODULE_PATHS, SUBMODULE_PATHS[::-1]):
            assert own[path] in sub_keep[path] and own[path] not in sub_pools[other], (path, own[path])
        # Taken after the hook ran: a writer that ignored bolt.resign=false would leave a stamped commit here.
        assert b"\nbolt-links blake3-v3 " not in by["signed_resign_false"], "signed_resign_false: the candidate is already stamped"
        doc["formats"][fmt] = {
            "objects": [{"oid": o, "kind": pool[o][0], "raw_hex": pool[o][1].hex()} for o in sorted(keep)],
            "submodule_objects": {path: [{"oid": o, "kind": sub_pools[path][o][0], "raw_hex": sub_pools[path][o][1].hex()}
                                         for o in sorted(sub_keep[path])] for path in SUBMODULE_PATHS},
            "cases": out_cases,
        }
    text = json.dumps(doc, indent=1, ensure_ascii=True) + "\n"
    for needle in (str(work), str(pathlib.Path.home())):
        assert needle not in text and needle.encode().hex() not in text, "local path in the vectors"
    out.write_text(text)
    print("wrote", out, len(text), "bytes;", {f: len(d["cases"]) for f, d in doc["formats"].items()})


if __name__ == "__main__":
    if sys.argv[1:2] == ["generate"] and len(sys.argv) == 5:
        generate(*map(lambda p: pathlib.Path(p).resolve(), sys.argv[2:]))
    elif sys.argv[1:2] == ["freeze"] and len(sys.argv) == 4:
        freeze(pathlib.Path(sys.argv[2]).resolve(), pathlib.Path(sys.argv[3]))
    else:
        raise SystemExit(__doc__)
