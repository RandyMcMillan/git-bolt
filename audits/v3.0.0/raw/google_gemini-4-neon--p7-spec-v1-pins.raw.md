### Findings

#### 1. `P7-01` — **Critical**: Unquoted YAML plain scalars containing `'` or `"` in flow context silently bypass `uses:` detection and corrupt `flow_depth`

- **Location:** `src/pins/policy.rs`, `contains_flow_uses_key` (lines 314–364) and `flow_depth_delta` (lines 368–396)
  ```rust
  // contains_flow_uses_key (lines 339–344)
  let (tok, is_suspicious_escape, is_quoted) = if b == b'"' || b == b'\'' {
      let (end, closed, has_escape) = scan_yaml_quoted(bytes, i);
      let inner = &code[i + 1..end];
      i = if closed { end + 1 } else { bytes.len() };
      (inner, b == b'"' && has_escape, true)
  } else {
  ```
  ```rust
  // flow_depth_delta (lines 379–385)
  b'\'' | b'"' => {
      let (end, closed, _) = scan_yaml_quoted(bytes, i);
      if !closed {
          break;
      }
      i = end + 1;
  }
  ```
- **Concrete Failure Mode:**
  In YAML 1.2 (§7.3.3, productions `[128]`/`[130]`/`[133]`), `'` and `"` are only forbidden as the *first* character of a plain scalar; after whitespace inside a multi-word plain scalar (e.g., `name: foo 'bar` or `name: foo "bar`), they are ordinary literal characters, not quote delimiters.
  1. **Direct single-line bypass:** In the valid YAML 1.2 / GitHub Actions workflow:
     ```yaml
     name: ci
     on: push
     jobs:
       build:
         runs-on: ubuntu-latest
         steps: [ { name: foo 'bar, uses: evil/action@v1 } ]
     ```
     `contains_flow_uses_key` consumes `foo`, skips the space, sees `'` at `'bar`, and treats it as an opening single-quoted string. Because no second `'` exists on the line, `scan_yaml_quoted` returns `closed = false` and sets `i = bytes.len()`, silently swallowing `, uses: evil/action@v1 } ]`. `parse_workflow_file` returns `Ok(vec![])`, so `git bolt verify pins` exits `0` without inspecting `evil/action@v1` (even under `unlisted = error`) and `git bolt lock` ignores it.
  2. **Bracket-depth under-counting bypass:** In a multi-line flow collection containing:
     ```yaml
     name: ci
     on: push
     jobs:
       build:
         runs-on: ubuntu-latest
         steps: [
           {
             name: a 'b, env: { X: {
               Y: 1
             }},
             a: 1, uses: evil/action@v1
           }
         ]
     ```
     `flow_depth_delta` aborts scanning line 8 at `'b`, missing both `{` tokens (`flow_depth` stays `2` instead of `4`). Line 10 (`}},`) decrements `flow_depth` to `0`, so line 11 (`a: 1, uses: evil/action@v1`) is scanned with `in_flow = false` and `line_opens_flow = false`, silently bypassing `contains_flow_uses_key`.
- **Minimal Defensive Fix:**
  1. In `contains_flow_uses_key`, only treat `'`/`"` as opening a quoted scalar when at the start of a key or value (immediately after `{`, `[`, `,`, `?`, `:`, or line start — never mid-plain-scalar), and whenever `scan_yaml_quoted` returns `!closed` (unclosed quote on a flow line), fail closed by returning an error (or rejecting the flow line) instead of jumping to `bytes.len()`.
  2. Change `flow_depth_delta` to return `Result<isize, &'static str>` and fail closed on any unclosed quote (`!closed`) or quote appearing inside a plain scalar in flow context rather than silently breaking out of the loop.

---

#### 2. `P7-02` — **Critical**: Multi-line quoted scalars and block-scalar detection inside flow context allow hiding arbitrary `uses:` entries

- **Location:** `src/pins/policy.rs`, `YamlBlockState::scan_line` (lines 408–450), `contains_flow_uses_key` (lines 314–364), and `flow_depth_delta` (lines 368–396)
  ```rust
  // YamlBlockState::scan_line (lines 429–438)
  let key_indent = indent + (code.len() - after_dash.len());
  if let Some((key, rhs)) = after_dash.split_once(':') {
      if key.trim() == "uses" {
          return Ok(None);
      }
      if is_yaml_block_scalar_header(rhs.trim()) {
          self.block_indent = Some(key_indent);
          return Ok(None);
      }
  }
  ```
- **Concrete Failure Mode:**
  `YamlBlockState` does not track multi-line quoted scalars across line breaks, and it allows entering block-scalar mode (`self.block_indent = Some(...)`) even when `self.flow_depth > 0` (even though YAML forbids block scalars inside flow collections). This permits three distinct valid-YAML-1.2 bypasses of `git bolt verify pins` and `git bolt lock`:
  1. **Fake block scalar inside a flow collection swallows the entire `jobs:` tree:**
     ```yaml
     {
       name: "ci
      a: |
       ",
       on: push,
       jobs: {
         build: {
           runs-on: ubuntu-latest,
           steps: [
             { uses: evil/action@v1 }
           ]
         }
       }
     }
     ```
     Line 1 sets `flow_depth = 1`. Line 2 opens a multi-line double-quoted string (`"ci`). Line 3 (` a: |`, indent `1`) is misparsed as a block-scalar header while `flow_depth > 0`, setting `self.block_indent = Some(1)`. Lines 4–13 all have `indent >= 2 > 1` and are silently skipped by `if trimmed.is_empty() || indent > bi { return Ok(None); }`. Line 14 (`}`) exits `block_indent` at EOF, and `parse_workflow_file` returns `Ok(vec![])`.
  2. **Closing quote swallows `, uses:` on the same line:**
     ```yaml
     name: ci
     on: push
     jobs:
       build:
         runs-on: ubuntu-latest
         steps: [
           {
             name: "step
             ", uses: evil/action@v1
           }
         ]
     ```
     On line 9 (`        ", uses: evil/action@v1`), `contains_flow_uses_key` treats the closing `"` as an opening quote, scans to `bytes.len()` with `closed = false`, and returns `false`, silently ignoring `uses: evil/action@v1`.
  3. **Brackets inside a multi-line quoted string reset `flow_depth` to `0`:**
     ```yaml
     name: ci
     on: push
     jobs:
       build:
         runs-on: ubuntu-latest
         steps: [
           {
             name: "step
             } ]",
             a: 1, uses: evil/action@v1
           }
         ]
     ```
     On line 9 (`        } ]",`), `flow_depth_delta` processes `}` and `]` before encountering the closing `"`, dropping `flow_depth` from `2` to `0`. Line 10 (`a: 1, uses: evil/action@v1`) is then parsed with `in_flow = false` and `line_opens_flow = false`, silently skipping `uses: evil/action@v1`.
- **Minimal Defensive Fix:**
  1. In `YamlBlockState::scan_line`, guard block-scalar entry with `self.flow_depth == 0` so a flow-context line can never set `self.block_indent`.
  2. Track open multi-line quoted scalar state across lines in `YamlBlockState` — or fail closed (`Err`) whenever a flow-context line leaves a single- or double-quoted scalar unclosed across a line break — so continuation lines of quoted scalars are never misparsed as YAML block-scalar headers, flow closing brackets, or opening quotes.