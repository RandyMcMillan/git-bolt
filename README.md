# git-bolt

A file can keep its name and change its contents. A SHA-1 collision lets it keep its Git object ID, too.

`git-bolt` remembers a second number: the 256-bit BLAKE3 digest of what you saw.

## Protect yourself in 30 seconds

On **Git 2.54 or later**, run these two commands once:

```sh
cargo install git-bolt --locked
git bolt enable
```

Every ordinary `git fetch`, `git pull`, and `git clone` now checks the objects that arrive. If a commit, tree, or blob changes under an object ID you've seen before, `git-bolt` aborts the reference update.

The hook is global and read-only: your commits, your signatures, and your teammates' setups stay exactly as they are. The first run in a large repository walks existing history once to seed your local Notebook and checkpoint cache. After that, the hooks behind routine `git branch`, `git commit`, and `git fetch` finish in single-digit milliseconds. To try it in one repository first, run `git bolt enable --local` there.

**On older Git**, install as above, then run this once in each repository you care about:

```sh
git bolt scan
```

That records what you have today. From then on, type `git bolt fetch` where you used to type `git fetch`. It runs ordinary `git fetch`, checks what arrived, and puts your refs back where they were if verification fails. It uses no hooks. IDEs and coding agents still call plain `git fetch`, so pair `git bolt verify` in CI with a periodic local `git bolt scan`.

No Rust toolchain? [GitHub Releases](https://github.com/servil-software-factory/git-bolt/releases) publishes reproducible builds for Linux, macOS, and Windows.

**That's enough. You can stop reading here and get back to work.** The rest of this page is for the day you publish a release, pin a GitHub Action, or want to see how it works.

## Tomorrow morning

Suppose you wake up to this headline:

> Attackers slip malware into Git repositories worldwide. New SHA-1 collisions evade SHA1DC.

Yesterday you ran `git bolt scan` and recorded every commit, tree, and blob in your repository. You also signed a release with `git bolt tag`. A thousand people took a copy.

This morning someone offers you a different blob under yesterday's SHA-1. Your Notebook says it isn't the same blob. `git bolt verify` stops you before you build a thing.

What about the thousand people? They don't need your local record. Your signed tag carries a BLAKE3 digest of the entire release tree. Even a newcomer with a shallow clone can verify every file against it.

**You can recognize a substitution because you saw the original. Your readers can recognize it because you signed the original.**

Neither of you has to wait for a list of affected repositories.

## What your machine remembers

The local record is the **Notebook**. It is append-only and divided into 256 shards, selected by the first byte of the Git object ID:

```text
~/.local/share/git-bolt/notebook/<00..ff>.tsv
```

The Notebook records BLAKE3 digests for commits, trees, and blobs, and rejects a Git object ID reused across different object kinds. Tags are never Notebook keys; tags are verified through the anchors they carry. For a read-only `$HOME` or a sandbox, set `GIT_BOLT_NOTEBOOK=<writable-dir>`, `GIT_BOLT_NO_NOTEBOOK=1`, or `bolt.notebook = false`.

`git bolt enable` installs one read-only `reference-transaction` hook. It leaves `core.hooksPath` alone and never rewrites a commit. As Git updates references, the hook checks three things:

- **Arriving objects.** It compares every commit, tree, and blob with earlier Notebook records, then records what it verified.
- **Anchored tags.** Does the release still match the BLAKE3 digests in its tag?
- **Commit headers.** Do the measurements agree with the objects they name? Are those objects still this commit's tree and parents?

To seed the Notebook for repositories already on disk, run `git bolt scan`. To check the Notebook, anchored tags, and workflow pins in one pass, run:

```sh
git bolt verify
```

The hook stays fast by reusing verified checkpoints; [How `git-bolt` works](#how-git-bolt-works) explains when it sets them aside.

The Notebook is your own memory. A signed release tag adds an independent point of comparison: the publisher's. See [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md) for how the two work together.

## Publish a release

One command per release:

```sh
git bolt tag v1.4.0
```

`git-bolt` writes two BLAKE3 trailers into the tag body and delegates signing to `git tag -s`. The tag name stays plain SemVer:

```text
Bolt-Tree: blake3:<64-hex>
Bolt-Commit: blake3:<64-hex>
```

- **`Bolt-Tree`** covers the files, names, and modes recorded in the tagged commit's Git tree (excluding unverified submodules; see [SPEC.md §2.2](SPEC.md#22-tree-canonicaltree-and-b3_tree)). A reader with a `--depth=1` clone can verify it immediately.
- **`Bolt-Commit`** covers the commit, its tree, and its history back to every reachable root commit.

Both digests live in the tag and leave commits alone, so GitHub's merge button, Squash, Rebase and merge, Merge Queues, and Dependabot all work as before.

Pass `--digest-name` to put the commit digest in the tag name as well (`v1.4.0+blake3-<64-hex>`). This is recommended for high-assurance releases and immutable release URLs; see [Advanced use](ADVANCED.md#4-digest-bound-tags-tagblake3-64-hex). Pass `--unsigned` to create an unsigned anchor tag.

### Check a release

```sh
git bolt verify tag v1.4.0               # with the full history
git bolt verify tag v1.4.0 --tree-only   # with a shallow clone
```

Both commands hand signature verification to Git's own `git verify-tag`, confirm that the signed tag name matches the ref name, and recompute the BLAKE3 digests in scope. Git decides which signers to accept from the SSH, OpenPGP, or X.509 configuration you already maintain. `--tree-only` checks the signature and `Bolt-Tree` and leaves ancestry unchecked.

For an unsigned tag, add `--allow-unsigned` to check the digests alone. That tells you whether the contents match the tag, not who made the tag.

## Protect GitHub Actions pins

You pin an action to a full Git SHA so tomorrow's build runs today's code. A SHA-1 collision defeats that precaution without changing a single line of YAML.

`git-bolt` keeps the second digest beside your workflows, in two files at the **repository worktree root**. It resolves them from there whichever subdirectory you run from.

| File | Who writes it | What it holds |
| --- | --- | --- |
| `.bolt/policy` | You | Which actions to check and how |
| `.bolt/pins.lock` | `git bolt lock` | The BLAKE3 digest for each locally pinned SHA |

`git-bolt` only reads your `.github/workflows/*.yml` files, so Dependabot's edits and yours never collide.

### 1. Write the policy

Here is a `.bolt/policy` for a project that locks `actions/checkout` and requires signed release tags for an in-house action:

```text
# git-bolt-policy-v2
unlisted = error
pin actions/checkout tree
signed-tag example/build-action tree
```

Replace `example/build-action` with your own action, or omit that line.

| Rule | Meaning |
| --- | --- |
| `unlisted = error` | Fail on any workflow action with no rule. |
| `unlisted = ignore` | Skip workflow actions with no rule. |
| `pin <owner/repo> [tree\|commit]` | Check the workflow SHA against `.bolt/pins.lock`. |
| `signed-tag <owner/repo> [tree\|commit]` | Require a signed tag (`git verify-tag`) and verify its BLAKE3 anchor. |

`tree` is the default scope. Choose `commit` to check the full history. That includes 1.x `Bolt-Commit`-only tags that have not been re-tagged with v2 `Bolt-Tree` trailers.

A `signed-tag` rule asks stock `git verify-tag` whether any key Git is configured to accept signed the tag. It does not tie a key to a repository: if your CI job accepts keys from two unrelated publishers, either publisher's key satisfies `signed-tag` for both repositories. To keep publishers separate, pin third-party actions in `.bolt/pins.lock`, or verify each publisher in its own CI job with its own Git signer config.

### 2. Record the pins

```sh
git bolt lock
```

Review and commit `.bolt/policy` and `.bolt/pins.lock`. `git bolt lock` records new workflow SHAs, prunes replaced SHAs for workflow repositories, and preserves standalone entries for other repositories. It refuses to overwrite a mismatched digest for an existing SHA (exiting `2`), and it refuses `commit` to `tree` downgrades.

### 3. Check the pins in CI

Run this with `permissions: contents: read`, before the build uses the actions:

```sh
git bolt verify pins
```

By default, `git-bolt` checks tags with `git ls-remote --tags` and fetches at `--depth=1` into an ephemeral temporary directory. It checks `Bolt-Tree` and keeps no mirror between runs.

Pass `--full-history` to check `Bolt-Commit` across all actions. Pass `--personal` to add rules from `.git/bolt/policy` and `~/.config/git-bolt/policy` (or under `$XDG_CONFIG_HOME`). Personal rules can tighten the project's policy; they cannot loosen it.

### When Dependabot opens a pull request

Dependabot's new SHA has no lock entry yet, so `git bolt verify pins` exits `1`. Review the upstream diff between the old and new SHAs, then check out the branch and record the new digest:

```sh
gh pr checkout <pr> && git bolt lock && git diff .bolt/pins.lock
```

If the upstream change looks right, commit `.bolt/pins.lock` and push.

Exit `2` is a different matter: a SHA you already locked now has different contents.

A new SHA needs a new entry. An old SHA with new contents needs an explanation.

## Exit codes

Every `git-bolt` command uses the same three exit codes:

| Exit | Meaning | What to do |
| --- | --- | --- |
| `0` | Verified | Proceed. |
| `1` | Policy, missing-pin, or usage error | Read the message. For a routine Dependabot SHA bump, run `git bolt lock`. |
| `2` | **Collision or digest mismatch** | Stop the build. Investigate before accepting the object. |

## Scope and limits

- **Both formats.** `git-bolt` works on SHA-1 and native SHA-256 Git repositories.
- **What it catches.** Substitutions in commits, trees, blobs, anchored tags, and CI workflow pins, including SHA-1 collisions that evade SHA1DC, wherever a prior Notebook record or anchor exists.
- **First sight.** The first time you see an object, the Notebook has nothing to compare it with. If that first copy already carries malware, recording it won't tell you so. Two people shown different objects from the start, who never exchange an anchor, cannot detect the difference.
- **What it leaves to you and Git.** `git-bolt` does not judge whether original code is safe, and it does not authorize signers. Git handles SSH, OpenPGP, and X.509 authentication; `git-bolt` keeps no signing keys and manages no key files.
- **Infrastructure.** There is no `git-bolt` server and no transparency log. Your Notebook stays on your machine.
- **Assurance.** Safe Rust (`#![forbid(unsafe_code)]`), Lean 4 proofs of the canonical core and the v3 copy-safe link model (`lean/`), 184 tests, 61 planted-fault controls, and pre-registered 3-family AI security audits. The audits publish unedited prompts, transcripts, timings, and USD costs in [`audits/v3.0.0/REPORT.md`](audits/v3.0.0/REPORT.md), with prior v2 rounds in [`audits/v2.0.0/REPORT.md`](audits/v2.0.0/REPORT.md) and [`audits/v2.0.0-r2/REPORT.md`](audits/v2.0.0-r2/REPORT.md). See [Quality and testing](QUALITY.md#pre-registered-and-published-ai-auditing).

[Security](SECURITY.md) lists every limit.

## Command reference

| Command | Purpose |
| --- | --- |
| `git bolt enable` | Install the global read-only hook and Notebook on Git 2.54+. |
| `git bolt disable` | Turn off automatic checks. Run this before uninstalling `git-bolt`. |
| `git bolt verify` | Check the Notebook, anchored tags, and workflow pins. Narrow with `verify pins`, `verify tag <name>`, or `verify history`. |
| `git bolt tag <name>` | Create a signed release tag with `Bolt-Tree` and `Bolt-Commit` anchors. |
| `git bolt lock` | Update `.bolt/pins.lock` at the worktree root from workflow pins. |
| `git bolt scan` | Record a repository's reachable commits, trees, and blobs in the Notebook. |
| `git bolt fetch` | Run `git fetch`, verify the result, and restore refs if verification fails. |
| `git bolt id` | Print the historical digest (`--commit` or `--tree`); `--v3` selects a labeled v3 digest. |
| `git bolt check HEAD --json` | Compare observations and inspect current coverage. `--strict-v3` requires the new stamp. |
| `git bolt status` | Show active hooks, Notebook, policy, lockfile, and repo status. |
| `git bolt doctor` | Diagnose Git version, hooks, policy, and repo compatibility. |

The 1.x aliases `check`, `fsck`, `policy`, and `coverage` still work.

## How `git-bolt` works

Every Git object already has a native ID, SHA-1 or SHA-256. `git-bolt` computes a second one: a deterministic 256-bit BLAKE3 Merkle digest over the raw Git object graph, using domain-separated BLAKE3 keys.

| Object | Its BLAKE3 digest covers |
| --- | --- |
| Blob | The raw file bytes. |
| Tree | The canonically sorted directory entries, with each file's or subdirectory's Git ID replaced by its BLAKE3 digest. |
| Commit | The tree's BLAKE3 digest; the parent commits' BLAKE3 digests, in order, recursing back to the root commits; and the retained metadata and message. |

Before hashing a commit, `git-bolt` strips its own overlay headers (`bolt-*`) and Git's signature blocks (`gpgsig`, `gpgsig-sha256`). Adding or verifying a stamp or a signature therefore leaves the commit's canonical digest unchanged.

The digest is a function of the raw Git objects alone, so every plain, unstamped commit already has one. Anyone can recompute it offline; it needs no server, registry, or new keys.

`git-bolt` records and checks these digests in five places:

1. **The local Notebook** (default) remembers `(object_kind, git_oid) -> blake3` for every object you fetch or scan, and catches substitutions against anything you saw before.
2. **Signed anchor tags** (`git bolt tag`) carry `Bolt-Tree:` and `Bolt-Commit:` digests inside ordinary Git-signed tags, so newcomers can verify a release without your Notebook.
3. **Digest-bound tag names** (`git bolt tag --digest-name`) put the BLAKE3 commit digest in the tag name itself, `<tag>+blake3-<64-hex>`, and so in the release URL. `git fetch` and `git bolt verify` check it even without a signing key, and it combines with a signed anchor tag.
4. **Workflow pin lockfiles** (`.bolt/pins.lock`) bind the commit named in each pinned `uses: owner/repo@<commit>` reference in `.github/workflows/*.yml` to its BLAKE3 digest, without editing the workflows.
5. **Per-commit headers** (`git bolt enable --stamp-commits`, opt-in) put one `bolt-links blake3-v3` line inside each new local commit, so the links travel in the Git history itself.

The first four leave your commits untouched. The rest of this section describes the fifth.

### A stamped commit

Turn stamping on with `git bolt enable --stamp-commits`, or with `git bolt enable --local --stamp-commits` for one repository. Each new local commit then carries one extra Git extension header: a single physical line, immediately after `committer`. `git cat-file -p HEAD` shows it:

```text
tree c6146aedb32e10d481ac7392b6ca5aab2d5575ed
parent f6a24a4d68979e722805026913c7aa64d9d8e370
author Alice <alice@example.org> 1765000000 +0000
committer Alice <alice@example.org> 1765000000 +0000
bolt-links blake3-v3 sha1 t=c6146aed...5575ed:5d4f524a...43153b0 p=f6a24a4d...d8e370:8b7d2c9c...aab84d

Fix parser boundary check
```

The IDs and digests are abbreviated here. On the wire they are full length: 40-hex SHA-1 or 64-hex SHA-256 Git IDs, and 64-hex BLAKE3 digests.

The line reads: *tree `c6146aed…` has BLAKE3 digest `5d4f524a…`; commit `f6a24a4d…` has BLAKE3 digest `8b7d2c9c…`.* Its grammar:

```text
bolt-links blake3-v3 <format> t=<tree_oid>:<b3> [p=<parent_oid>:<b3> ...] [g=<sub_oid>:<b3> ...]
```

| Field | Meaning |
| --- | --- |
| `blake3-v3` | Profile token (**H3** / `git-bolt-blake3-v3`), distinct from the frozen v1/v2 token (`blake3` / **H1**). |
| `<format>` | Native Git storage format of the repository that wrote the line: `sha1` or `sha256`. |
| `t=<tree_oid>:<b3>` | The commit's root tree Git ID, paired with its 256-bit BLAKE3 tree digest. |
| `p=<parent_oid>:<b3>` | One entry per parent, in Git parent order: none on a root commit, several on a merge. Each pairs the parent's native Git ID with its recursive BLAKE3 commit digest. |
| `g=<sub_oid>:<b3>` | Optional, sorted by native Git ID: checked-out submodule commits (`160000` gitlinks) whose BLAKE3 commit digests were folded into `t=`. |

### Why each digest sits beside its Git ID

In `git-bolt` 1.x and 2.x, parent headers were positional:

```text
bolt-parent blake3 8b7d2c9c...aab84d
```

The parent's Git ID (`f6a24a4d...`) is absent. The line meant "whatever my first parent is, its BLAKE3 digest is `8b7d2c9c...`." When `git rebase`, `git cherry-pick`, or a third-party tool changed the parent from `A` to `B` and copied the unknown header verbatim, a verifier hashed `B`, compared it with `A`'s digest, and reported a false collision.

In v3, every digest is paired with the exact Git object ID it describes. A `bolt-links` line is an observation about named objects: "tree `T` has digest `hT`, and commit `A` has digest `hA`." That statement is as true on the rebased commit as on the original.

Keeping `t=`, every `p=`, and every `g=` on one physical line secures two more properties, even with tools that can only copy or drop whole headers:

1. **Parent order survives** without sequence numbers or separate group IDs.
2. **Submodule context stays attached to the tree.** A tree hashed with an asserted submodule commit has a different BLAKE3 digest from the same tree hashed with only the raw submodule Git ID. Both values are valid in their own context, so `g=` must never be detached from `t=`.

### Verification asks two questions

| Check | Question | On failure |
| --- | --- | --- |
| **Truth** | Does every `(format, kind, git_oid)` named in any `bolt-links` header match that object's recomputed BLAKE3 digest, and do all records naming the same ID agree? | Exit `2`: collision. |
| **Coverage** | Does this commit carry one writer-form `bolt-links` line matching its actual `tree` and its actual ordered `parent` list? | Exit `1` under `--strict-v3`: incomplete coverage. |

A rebase shows the difference. Commit `C` has tree `T`, parent `A`, and the header `t=T:hT p=A:hA`. A rebase moves `C` onto parent `B`, keeps tree `T`, and copies the header unchanged.

- **Truth holds.** `T` still hashes to `hT`. If `A` is in scope, `A` still hashes to `hA`. Whole `bolt-links` lines can be copied, moved, duplicated, or deleted without producing a false collision. Only two different BLAKE3 digests for the same Git object ID trigger exit `2`.
- **Coverage is incomplete.** The copied line says nothing about `B`. The commit is missing a stamp for `B`; nothing has been tampered with. With `--stamp-commits` enabled, the `post-rewrite` hook immediately replaces the copied line with a fresh `t=T:hT p=B:hB`.

To enforce both checks:

```sh
git bolt check HEAD --strict-v3 --no-shallow
```

This requires complete, current `bolt-links blake3-v3` coverage. It rejects incomplete or shallow histories with exit `1` and collisions with exit `2`.

### How the stamp is written

Git writes the commit with its real `tree` and `parent` IDs. The `post-commit` hook then hashes the tree and each parent's full commit chain, inserts the `bolt-links blake3-v3` line right after `committer`, and moves the current branch to the stamped commit.

**Signed commits.** If the commit carries a Git signature (`gpgsig` / `gpgsig-sha256`) and `bolt.resign` is enabled (the default), `git-bolt` first verifies your original signature with Git. It then inserts `bolt-links` and re-signs with Git's configured signer, so the signature covers the exact `bolt-links` bytes. If re-signing is disabled or fails, your original signed commit is left untouched.

### No circular self-reference

A commit cannot contain its own final Git ID. Its `bolt-links` header vouches for its outgoing links (tree, parents, and submodules), not for its own author, timestamp, or message. Once the commit exists, the next child's `p=`, a signed anchor tag, or your Notebook vouches for the commit itself.

### Compatibility: H1 and H3

- **3.0.0 reads everything older.** `git-bolt 3.0.0` reads and verifies all historical v1/v2 `bolt-tree` / `bolt-parent` / `bolt-gitlink` commits, `+blake3-` digest-bound tags, `Bolt-Tree:` / `Bolt-Commit:` signed anchors, `.bolt/pins.lock` files, and local Notebook entries. It applies their exact original **H1** rules (`git-bolt-blake3-v1`), even in mixed v1/v2/v3 histories.
- **3.0.0 writes only v3 stamps.** Opt-in stamping writes only `bolt-links blake3-v3` (**H3**). 1.x and 2.x readers do not understand v3 headers, so upgrade every verifier that must accept stamped commits before you turn on `--stamp-commits`. The default, `git bolt enable`, remains read-only.
- **The two digests have separate names.** `git bolt id --v3 HEAD` prints the labeled v3 commit digest (`blake3-v3:<64-hex>`). Plain `git bolt id HEAD` keeps printing the frozen historical v1/v2 digest (H1).

### Speed: local checkpoints

The Notebook records what you saw, not where the next check can stop. Checkpoints supply the stopping points. The `reference-transaction` hook caches verified, link-closed checkpoints under `.git/bolt-frontier/`. It stores H1 and H3 digests separately and seals them to the repository's pack and loose object files and to the Notebook's continuity. While those seals validate, routine `git branch`, `git commit`, and `git fetch` stay near constant time.

If a copied, unresolved `bolt-links` header arrives that could name an object behind a checkpoint, the hook replays the check without checkpoints before accepting the update. The explicit audit commands (`verify`, `check`, `fsck`, `scan`, `id`) always bypass the cache and hash raw objects directly.

See the [v3 links specification](SPEC-v3.md) for the exact wire grammar and [Advanced use](ADVANCED.md) for per-commit workflows and strict policies.

## Further reading

- [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md): how the two records work together
- [Security](SECURITY.md): threat model, limits, and rejected-fetch cleanup
- [Quality and testing](QUALITY.md): tests, proofs, and the published audit
- [v3 links](SPEC-v3.md) and [permanent v1 profile and v2 artifacts](SPEC.md): the normative formats
- [Design](DESIGN.md): why it's built this way
- [Advanced use](ADVANCED.md): per-commit headers and strict policies
- [Changelog](CHANGELOG.md) and [Contributing](CONTRIBUTING.md)
- [jj-bolt for Jujutsu users](https://github.com/servil-software-factory/jj-bolt)
