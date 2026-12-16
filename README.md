# git-bolt

A file can keep its name and change its contents. Git is built to notice: it names every commit, folder, and file by a hash of its contents, the "SHA" you see in `git log`. Most repositories use SHA-1 for this, and SHA-1 can be fooled. An attacker can craft two different files with the same SHA-1 (a collision), and the changed file then keeps its Git ID, too.

`git-bolt` gives your machine a second opinion. It remembers a 256-bit BLAKE3 digest (a second, stronger hash) of everything you have seen, and it checks each fetch against that memory.

## Protect yourself in 30 seconds

On **Git 2.54 or later**, run these two commands once:

```sh
cargo install git-bolt --locked
git bolt enable
```

Every ordinary `git fetch`, `git pull`, and `git clone` now checks what arrives. If a commit, a folder, or a file shows up with different contents under a Git ID you've seen before, `git-bolt` stops the update, and your branches and tags stay where they were.

`git bolt enable` installs one Git hook for all your repositories. The hook only reads: your commits, your signatures, and your teammates' setups stay exactly as they are. The first run in a large repository reads the existing history once to fill your **Notebook** (`git-bolt`'s local record of what you have seen) and a cache of commits already verified. After that, the hooks behind routine `git branch`, `git commit`, and `git fetch` finish in single-digit milliseconds. To try it in one repository first, run `git bolt enable --local` there.

**On older Git**, install as above, then run this once in each repository you care about:

```sh
git bolt scan
```

That records what you have today. From then on, type `git bolt fetch` where you used to type `git fetch`. It runs ordinary `git fetch`, checks what arrived, and puts your branches and tags (including `origin/...` branches) back where they were if verification fails. `git bolt fetch` works without hooks, so it covers the fetches you type yourself. IDEs and coding agents call plain `git fetch`; cover those by pairing `git bolt verify` in CI with a periodic local `git bolt scan`.

If you'd like a prebuilt binary, [GitHub Releases](https://github.com/servil-software-factory/git-bolt/releases) publishes reproducible builds for Linux, macOS, and Windows.

**That's enough. You can stop reading here and get back to work.** The rest of this page is for the day you publish a release, pin a GitHub Action, or want to see how it works.

## A forgery makes no sound

Git ships a detector, SHA1DC, for the SHA-1 collision tricks already known. A new trick passes it in silence. (If SHA-256 is ever broken, the same will be true there.)

So picture an ordinary Tuesday. A server hands one CI job a backdoored file and hands everyone else the clean one. Both files carry the same Git ID, and Git accepts both without a murmur. The day ends like any other.

On that Tuesday, two things are already working for you.

**Your Notebook.** After `git bolt enable` or `git bolt scan`, it holds a BLAKE3 digest of every commit, folder, and file you have seen. When a different file arrives under an old ID, the digests disagree and `git-bolt` stops the update.

**Your release tag.** `git bolt tag` signs a release with two extra lines, `Bolt-Tree` and `Bolt-Commit`: BLAKE3 digests that cover every file and folder in it. Add `--digest-name` and a digest rides in the tag name itself, wherever the name goes. Any of a thousand readers, even a newcomer with a shallow clone (`git clone --depth=1`), can run `git bolt verify tag <name> --tree-only` and check every file against your signature.

**You can recognize a substitution because you saw the original. Your readers can recognize it because you signed the original.** Both work on the quiet day itself, with no headline required.

## What your machine remembers

Two Git words appear from here on. A **tree** is Git's record of one folder: the names, the modes (plain file, executable, and so on), and the Git IDs of what's inside. Every commit points to one tree, its top-level folder, and so to a snapshot of the whole project. A **blob** is the contents of one file.

The **Notebook** remembers, for every commit, tree, and blob you fetch or scan, its kind, its Git ID, and its BLAKE3 digest. It only grows: entries are added and then left alone. It is split into 256 files, chosen by the first byte of the Git ID:

```text
~/.local/share/git-bolt/notebook/<00..ff>.tsv
```

The Notebook rejects a Git ID that turns up as two different kinds of object, such as a commit in one place and a file in another. Tags are verified through the digests they carry (see [Publish a release](#publish-a-release)), so the Notebook holds commits, trees, and blobs only. For a read-only `$HOME` or a sandbox, set `GIT_BOLT_NOTEBOOK=<writable-dir>`, `GIT_BOLT_NO_NOTEBOOK=1`, or `bolt.notebook = false`.

The hook that `git bolt enable` installs is Git's `reference-transaction` hook: Git runs it whenever it is about to move a branch or tag. It works alongside your `core.hooksPath` setting (where Git looks for your own hooks) and leaves every commit as it is. Each time it runs, it checks three things:

- **Arriving objects.** It compares every commit, folder, and file with earlier Notebook records, then records what it verified.
- **Anchored tags.** Does the release still match the BLAKE3 digests in its tag?
- **Commit headers.** Some commits carry a `git-bolt` stamp: a header line listing BLAKE3 digests for the commit's tree and parents (see [A stamped commit](#a-stamped-commit)). Do those digests agree with the objects they name? Are those objects still this commit's tree and parents?

The hook stays fast by reusing work it has already verified; [Speed: local checkpoints](#speed-local-checkpoints) explains how.

To fill the Notebook for repositories already on disk, run `git bolt scan`. To check the Notebook, anchored tags, and workflow pins in one pass, run:

```sh
git bolt verify
```

The Notebook is your own memory. A signed release tag adds an independent point of comparison: the publisher's. [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md) explains how the two work together.

## Publish a release

One command per release:

```sh
git bolt tag v1.4.0 --digest-name              # signed with `git tag -s`
git bolt tag v1.4.0 --digest-name --unsigned   # if you don't use Git tag signing
```

Either one creates a **digest-bound tag** named `v1.4.0+blake3-<64-hex>` and writes `Bolt-Tree:` and `Bolt-Commit:` lines into the tag message. The 64 hex digits are the BLAKE3 commit digest. They cover the tagged commit, its tree, and its whole history, so if one byte changes anywhere, the name stops matching.

One tag then does three jobs: digest-bound integrity, tree verification in a shallow `--depth=1` clone, and Git signing. A safeguard protects only the people who use it, and this one is easy to use:

- **Zero key setup.** Readers verify with the name alone, without fetching or configuring anyone's signing keys.
- **The hash travels with the name.** The tag name and the release URL carry it automatically.
- **Checking is automatic.** `git fetch` and `git bolt verify` check it.

A signature answers "who signed this?", and that answer holds while the maintainer's signing key and GitHub account stay in the maintainer's hands; an attacker who takes them over signs as the maintainer. A digest-bound tag answers a second question: "is this the same thing everyone else has?" You hold the tag name before you fetch anything. It reaches you from a colleague, a release announcement, a lockfile, an audit report, or a web archive, and each source guards against different attacks. `git-bolt` checks what arrives against the digest in the name, so the very first fetch is verified. The integrity is transitive: one name vouches for every file, folder, and commit in the history. Two machines that check out the same digest-bound tag hold the same files and the same full Git history, whatever is happening to any SSH key or GitHub account, and a silent substitution aimed at one of them is caught by the comparison. Any shared BLAKE3 digest gives the same guarantee.

See [Advanced use](ADVANCED.md#4-digest-bound-tags-tagblake3-64-hex) for details.

### Signed anchor tags

Leave `--digest-name` off only when you need a plain SemVer tag name:

```sh
git bolt tag v1.4.0
```

`git-bolt` writes two BLAKE3 lines at the end of the tag message and hands the signing to `git tag -s`. Git calls such `Key: value` lines trailers; `Signed-off-by:` is a familiar one.

```text
Bolt-Tree: blake3:<64-hex>
Bolt-Commit: blake3:<64-hex>
```

- **`Bolt-Tree`** covers every file, name, and mode in the tagged commit's tree, the snapshot of the project at that commit. Submodules that were not verified are excluded; see [SPEC.md §2.2](SPEC.md#22-tree-canonicaltree-and-b3_tree). A reader with a `--depth=1` clone can verify it immediately.
- **`Bolt-Commit`** covers the commit, its tree, and its whole history, back to every first commit it descends from.

These two digests are the release's **anchors**. They live in the tag and leave commits alone, so GitHub's merge button, Squash, Rebase and merge, Merge Queues, and Dependabot all work as before. Pass `--unsigned` to create an unsigned anchor tag.

### Check a release

```sh
git bolt verify tag v1.4.0+blake3-<64-hex>   # digest-bound tag
git bolt verify tag v1.4.0                   # with the full history
git bolt verify tag v1.4.0 --tree-only       # with a shallow clone
```

Each command recomputes the BLAKE3 digests it covers. For signed tags, each also hands signature verification to Git's own `git verify-tag` and confirms that the name written inside the signed tag matches the name the tag is stored under in the repository. Git decides which signers to accept from the SSH, OpenPGP, or X.509 configuration you already maintain. `--tree-only` checks the signature and `Bolt-Tree` and leaves the history unchecked.

For an unsigned tag, add `--allow-unsigned` to check the digests alone. That confirms the contents match the tag; who made the tag is a question only a signature answers.

## Protect GitHub Actions pins

You pin an action to a full Git SHA so tomorrow's build runs today's code. A SHA-1 collision defeats that precaution without changing a single line of YAML.

`git-bolt` keeps the second digest beside your workflows, in two files at the **top folder of your checkout**: the one that holds `.github/`, which Git calls the worktree root. It finds them there whichever subdirectory you run from.

| File | Who writes it | What it holds |
| --- | --- | --- |
| `.bolt/policy` | You | Which actions to check and how |
| `.bolt/pins.lock` | `git bolt lock` | The BLAKE3 digest for each locally pinned SHA |

Each lock entry binds the commit named in a pinned `uses: owner/repo@<commit>` line to its BLAKE3 digest. `git-bolt` only reads your `.github/workflows/*.yml` files, so Dependabot goes on editing them as before.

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

The last word of a rule sets how much to check. `tree`, the default, checks the action's files and folders at the pinned commit. `commit` checks the full history. `commit` also covers tags made by `git-bolt` 1.x that carry only `Bolt-Commit` and have not been re-tagged with the v2 `Bolt-Tree` line.

A `signed-tag` rule passes when ordinary `git verify-tag` finds that any key Git is configured to accept signed the tag. The rule checks the key against your Git configuration, not against the repository: if your CI job accepts keys from two unrelated publishers, either publisher's key satisfies `signed-tag` for both repositories. To keep publishers separate, pin third-party actions in `.bolt/pins.lock`, or verify each publisher in its own CI job with its own Git signer config.

### 2. Record the pins

```sh
git bolt lock
```

Review and commit `.bolt/policy` and `.bolt/pins.lock`. `git bolt lock` records the new SHAs it finds in your workflows and, for those same repositories, removes SHAs the workflows have replaced. It keeps entries for repositories your workflows don't mention. It refuses to overwrite an existing SHA's digest with a different one (exiting `2`), and it refuses to weaken an entry from `commit` to `tree`.

### 3. Check the pins in CI

Run this with `permissions: contents: read`, before the build uses the actions:

```sh
git bolt verify pins
```

By default, `git-bolt` checks tags with `git ls-remote --tags` and fetches at `--depth=1` (the latest snapshot, without history) into a throwaway temporary directory. It checks `Bolt-Tree` and keeps no copy between runs.

Pass `--full-history` to check `Bolt-Commit` across all actions. Pass `--personal` to add rules from `.git/bolt/policy` and `~/.config/git-bolt/policy` (or under `$XDG_CONFIG_HOME`). Personal rules can only tighten the project's policy.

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

An ordinary shell script (`if git bolt ...; then ... else ... fi`) treats both `1` and `2` as failure. Exit `2` exists so that CI can alert on a collision separately from a routine Dependabot bump.

## Scope and limits

- **Both formats.** `git-bolt` works on SHA-1 repositories and on repositories created in Git's newer SHA-256 format.
- **What it catches.** Substitutions in commits, folders, files, anchored tags, digest-bound tags (`<tag>+blake3-<64-hex>`), and CI workflow pins, including SHA-1 collisions that slip past SHA1DC, Git's built-in collision detector. It catches them wherever it has something to compare against: an earlier Notebook record, an anchor, or the digest in a digest-bound tag's name.
- **First sight.** The Notebook alone is trust-on-first-use. It catches any change to an object after you have seen it once, and it takes the first copy as given: a first copy that was already poisoned is recorded as faithfully as a clean one. Two people shown different objects from the start discover the difference only when they exchange an anchor or compare a digest-bound tag.
- **What it leaves to you and Git.** Git remains the authority on who signed. It handles SSH, OpenPGP, and X.509 authentication with the keys you already maintain, and `git-bolt` holds no keys or key files of its own. Whether the original code is safe remains your judgment; `git-bolt` tells you it is the same code.
- **It runs on your machine.** `git-bolt` is a local tool, with no server and no transparency log (a public ledger to publish to or consult). Your Notebook stays on your machine.

[Security](SECURITY.md) lists every limit.

### Assurance

- Safe Rust (`#![forbid(unsafe_code)]`).
- Machine-checked Lean 4 proofs (`lean/`) of the core hashing rules and of the v3 guarantee that a copied stamp stays true.
- 184 tests.
- 61 checks that plant a deliberate fault and confirm it is caught.
- Security audits by AI models from three model families, with the audit plan fixed before the audits ran. The audits publish unedited prompts, transcripts, timings, and USD costs in [`audits/v3.0.0/REPORT.md`](audits/v3.0.0/REPORT.md), with prior v2 rounds in [`audits/v2.0.0/REPORT.md`](audits/v2.0.0/REPORT.md) and [`audits/v2.0.0-r2/REPORT.md`](audits/v2.0.0-r2/REPORT.md). See [Quality and testing](QUALITY.md#pre-registered-and-published-ai-auditing).

## Command reference

| Command | Purpose |
| --- | --- |
| `git bolt enable` | Install the global read-only hook and Notebook on Git 2.54+. |
| `git bolt disable` | Turn off automatic checks. Run this before uninstalling `git-bolt`. |
| `git bolt verify` | Check the Notebook, anchored tags, and workflow pins. Narrow with `verify pins`, `verify tag <name>`, or `verify history`. |
| `git bolt tag <name>` | Create a signed release tag with `Bolt-Tree` and `Bolt-Commit` anchors. Add `--digest-name` for a digest-bound tag name. |
| `git bolt lock` | Update `.bolt/pins.lock` at the top of the checkout from workflow pins. |
| `git bolt scan` | Record every commit, folder, and file in a repository's history in the Notebook. |
| `git bolt fetch` | Run `git fetch`, verify the result, and restore branches and tags if verification fails. |
| `git bolt id` | Print the historical digest, computed under the original v1/v2 rules (`--commit` or `--tree`); `--v3` selects a labeled v3 digest. |
| `git bolt check HEAD --json` | Cross-check the digests recorded for a commit and report how completely it is stamped. `--strict-v3` requires the new stamp. |
| `git bolt status` | Show active hooks, Notebook, policy, lockfile, and repository status. |
| `git bolt doctor` | Diagnose Git version, hooks, policy, and repository compatibility. |

The 1.x aliases `check`, `fsck`, `policy`, and `coverage` still work.

## How `git-bolt` works

Every commit, tree, and blob already has a Git ID: a SHA-1 or SHA-256 hash. `git-bolt` computes a second one, a 256-bit BLAKE3 digest, with three properties:

- **Same input, same digest.** It is computed from the raw objects as Git stores them, so everyone who holds the same objects gets the same number.
- **A hash of hashes.** A folder's digest is built from the digests of its contents, and a commit's from the digests of its tree and parents. One commit digest therefore covers every file and the whole history beneath it. Cryptographers call this a Merkle digest.
- **A separate key for each purpose.** A digest computed for one purpose stays tied to that purpose and is rejected anywhere else.

| Object | Its BLAKE3 digest covers |
| --- | --- |
| Blob (a file's contents) | The raw file bytes. |
| Tree (a folder) | The folder's entries, sorted in one fixed order, with each file's or subfolder's Git ID replaced by its BLAKE3 digest. |
| Commit | The tree's BLAKE3 digest; the parent commits' BLAKE3 digests, in order, and theirs in turn, back to the first commits; and the commit's message and the metadata that is kept (see below). |

Before hashing a commit, `git-bolt` sets aside its own header lines (those beginning `bolt-`) and Git's signature blocks (`gpgsig`, `gpgsig-sha256`). Adding or verifying a stamp or a signature therefore leaves the commit's digest unchanged.

The digest depends on the raw Git objects alone, so every plain, unstamped commit already has one, and anyone can recompute it offline from the repository alone.

These digests are recorded and checked in five places. Four you have met, and they leave your commits untouched: the Notebook, signed anchor tags, digest-bound tag names, and `.bolt/pins.lock`. The fifth is opt-in: a header line inside each new local commit, so the digests travel in the Git history itself.

### A stamped commit

Turn stamping on with `git bolt enable --stamp-commits`, or with `git bolt enable --local --stamp-commits` for one repository. Each new local commit then carries one extra header line. Git lets a commit carry headers beyond the usual `tree`, `parent`, `author`, and `committer`. This one is a single line, never wrapped, immediately after `committer`. `git cat-file -p HEAD`, which prints a commit as Git stores it, shows the line:

```text
tree c6146aedb32e10d481ac7392b6ca5aab2d5575ed
parent f6a24a4d68979e722805026913c7aa64d9d8e370
author Alice <alice@example.org> 1765000000 +0000
committer Alice <alice@example.org> 1765000000 +0000
bolt-links blake3-v3 sha1 t=c6146aed...5575ed:5d4f524a...43153b0 p=f6a24a4d...d8e370:8b7d2c9c...aab84d

Fix parser boundary check
```

The IDs and digests are abbreviated here. In a real commit they are full length: 40-hex SHA-1 or 64-hex SHA-256 Git IDs, and 64-hex BLAKE3 digests.

The line reads: *tree `c6146aed…` has BLAKE3 digest `5d4f524a…`; commit `f6a24a4d…` has BLAKE3 digest `8b7d2c9c…`.* Its grammar:

```text
bolt-links blake3-v3 <format> t=<tree_oid>:<b3> [p=<parent_oid>:<b3> ...] [g=<sub_oid>:<b3> ...]
```

Here `oid` is short for object ID, Git's ID for the object, and `b3` is its BLAKE3 digest.

| Field | Meaning |
| --- | --- |
| `blake3-v3` | Version label. It says the digests on this line follow the v3 hashing rules, named `git-bolt-blake3-v3`. The older v1/v2 rules, which are frozen, use the label `blake3`. |
| `<format>` | Which hash the repository that wrote the line uses for its Git IDs: `sha1` or `sha256`. |
| `t=<tree_oid>:<b3>` | The Git ID of the commit's tree (its top-level folder), paired with its 256-bit BLAKE3 tree digest. |
| `p=<parent_oid>:<b3>` | One entry per parent, in Git parent order: none on a repository's first commit, several on a merge. Each pairs the parent's Git ID with its BLAKE3 commit digest, which covers that parent's whole history. |
| `g=<sub_oid>:<b3>` | Optional, sorted by Git ID: the commits of checked-out submodules whose BLAKE3 commit digests were folded into `t=`. (A tree records a submodule as a pointer to a commit, with file mode `160000`; Git calls the entry a gitlink.) |

### Why each digest sits beside its Git ID

A shipping label that says "the crate on my left weighs 40 kg" goes wrong the moment the crates are rearranged. A label that says "crate A weighs 40 kg" stays true wherever it is carried.

In `git-bolt` 1.x and 2.x, a parent header was the first kind of label. It identified its parent by position alone:

```text
bolt-parent blake3 8b7d2c9c...aab84d
```

The parent's Git ID (`f6a24a4d...`) is absent. The line meant "whatever my first parent is, its BLAKE3 digest is `8b7d2c9c...`." When `git rebase`, `git cherry-pick`, or a third-party tool changed the parent from `A` to `B` and copied the unfamiliar header word for word, a verifier hashed `B`, compared it with `A`'s digest, and reported a false collision.

In v3, every digest is paired with the exact Git ID it describes. A `bolt-links` line is a statement about named objects: "tree `T` has digest `hT`, and commit `A` has digest `hA`." That statement is as true on the rebased commit as on the original.

Keeping `t=`, every `p=`, and every `g=` on one line secures two more properties, even with tools that can only copy or drop whole headers:

1. **Parent order survives** without sequence numbers or separate group IDs.
2. **Submodule context stays attached to the tree.** A tree hashed with a submodule commit's BLAKE3 digest folded in has a different digest from the same tree hashed with only the submodule's Git ID. Both values are valid in their own context, so `g=` always travels with `t=`.

### Verification asks two questions

| Check | Question | On failure |
| --- | --- | --- |
| **Truth** | Take every object named in any `bolt-links` line, identified by its format, its kind, and its Git ID. Does its recomputed BLAKE3 digest match the one recorded, and do all lines naming the same ID agree? | Exit `2`: collision. |
| **Coverage** | Does this commit carry one `bolt-links` line, in exactly the form `git-bolt` itself writes, matching its actual `tree` and its actual ordered `parent` list? | Exit `1` under `--strict-v3`: incomplete coverage. |

A rebase shows the difference. Commit `C` has tree `T`, parent `A`, and the header `t=T:hT p=A:hA`. A rebase moves `C` onto parent `B`, keeps tree `T`, and copies the header unchanged.

- **Truth holds.** `T` still hashes to `hT`. If `A` is within the history being checked, `A` still hashes to `hA`. Whole `bolt-links` lines can be copied, moved, duplicated, or deleted and truth still holds. Only two different BLAKE3 digests for the same Git ID trigger exit `2`.
- **Coverage is incomplete.** The copied line says nothing about `B`. That is a gap to fill; every object is intact. With `--stamp-commits` enabled, the `post-rewrite` hook (Git runs it after a rebase or an amend) immediately replaces the copied line with a fresh `t=T:hT p=B:hB`.

To enforce both checks:

```sh
git bolt check HEAD --strict-v3 --no-shallow
```

This requires complete, current `bolt-links blake3-v3` coverage. It rejects incomplete histories, and histories cut short by a shallow clone, with exit `1`. It rejects collisions with exit `2`.

### How the stamp is written

Git writes the commit with its real `tree` and `parent` IDs. The `post-commit` hook, which Git runs after each commit, then hashes the tree and each parent with its full history. It inserts the `bolt-links blake3-v3` line right after `committer` and moves the current branch to the stamped commit.

**Signed commits.** If the commit carries a Git signature (`gpgsig` / `gpgsig-sha256`) and `bolt.resign` is enabled (the default), `git-bolt` first verifies your original signature with Git. It then inserts `bolt-links` and re-signs with Git's configured signer, so the signature covers the exact `bolt-links` bytes. If re-signing is disabled or fails, your original signed commit is left untouched.

### Who vouches for the commit itself

A commit's Git ID is computed from its contents, so the header inside it vouches for what the commit points to: its tree, parents, and submodules. The commit itself (its author, timestamp, and message) is vouched for once it exists, by the next child's `p=`, a signed anchor tag, or your Notebook.

### Compatibility: older stamps and v3

`git-bolt` has two sets of hashing rules, two recipes for turning a commit into a BLAKE3 digest:

- **The original rules**, named `git-bolt-blake3-v1`, used by every 1.x and 2.x release. They are frozen, so every digest already published in a tag, a lockfile, or a Notebook keeps verifying.
- **The v3 rules**, named `git-bolt-blake3-v3`, used by `bolt-links blake3-v3` stamps.

(The specifications abbreviate these as H1 and H3.)

On a plain, unstamped commit the two recipes give the same digest, and they go on agreeing through any history that holds only v1/v2 commits. They part once a commit, or any commit in its history, carries a `bolt-links blake3-v3` line. The original rules were written before `bolt-links` existed, so they hash that line like any other header. The v3 rules set it aside before hashing, so stamping a commit leaves its v3 digest unchanged. The difference is deliberate: when v3 changed how stamps are written, it took a new recipe under its own name and left the old one intact. `git-bolt` labels the two kinds of digest and stores them apart, so each is compared only with its own kind. The [v3 links specification](SPEC-v3.md) gives the exact differences.

- **3.0.0 reads everything older.** `git-bolt 3.0.0` reads and verifies all historical v1/v2 `bolt-tree` / `bolt-parent` / `bolt-gitlink` commits, `+blake3-` digest-bound tags, `Bolt-Tree:` / `Bolt-Commit:` signed anchors, `.bolt/pins.lock` files, and local Notebook entries. It applies their exact original rules (`git-bolt-blake3-v1`), even in histories that mix v1, v2, and v3.
- **3.0.0 writes only v3 stamps.** Opt-in stamping writes only `bolt-links blake3-v3`. v3 headers are new to 1.x and 2.x readers, so upgrade every verifier that must accept stamped commits before you turn on `--stamp-commits`. The default, `git bolt enable`, remains read-only.
- **The two digests have separate names.** `git bolt id --v3 HEAD` prints the labeled v3 commit digest (`blake3-v3:<64-hex>`). Plain `git bolt id HEAD` keeps printing the frozen historical v1/v2 digest.

### Speed: local checkpoints

The Notebook records what you saw. **Checkpoints** record where the next check can stop: commits the hook has already verified, along with everything they link to. The hook caches them under `.git/bolt-frontier/`, keeping digests under the original rules and digests under the v3 rules separately.

Each checkpoint is tied to two things. One is the exact state of the files in which Git stores its objects; Git packs most objects into pack files and keeps the rest as individual "loose" files. The other is an unbroken Notebook. While both ties hold, routine `git branch`, `git commit`, and `git fetch` stay near constant time.

Sometimes a copied `bolt-links` line arrives naming an object the hook cannot yet account for, one that could lie behind a checkpoint. The hook then repeats the check without checkpoints before accepting the update. The explicit audit commands (`verify`, `check`, `fsck`, `scan`, `id`) always bypass the cache and hash raw objects directly.

See the [v3 links specification](SPEC-v3.md) for the exact line format and [Advanced use](ADVANCED.md) for per-commit workflows and strict policies.

## Further reading

- [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md): how the two records work together
- [Security](SECURITY.md): what `git-bolt` defends against, its limits, and cleanup after a rejected fetch
- [Quality and testing](QUALITY.md): tests, proofs, and the published audit
- [v3 links](SPEC-v3.md) and [the permanent v1 rules and v2 formats](SPEC.md): the exact, authoritative formats
- [Design](DESIGN.md): why it's built this way
- [Advanced use](ADVANCED.md): per-commit headers and strict policies
- [Changelog](CHANGELOG.md) and [Contributing](CONTRIBUTING.md)
- [jj-bolt for Jujutsu users](https://github.com/servil-software-factory/jj-bolt)
