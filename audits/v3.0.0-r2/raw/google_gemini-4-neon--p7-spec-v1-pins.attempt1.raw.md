### Findings for Partition `p7-spec-v1-pins`

---

#### P7-1 — High: Naive `split_once(':')` in YAML flow and block-scalar detection enables `uses:` verification bypass and block-scalar misclassification
- **Location:** `src/pins/policy.rs` — `line_opens_flow` (lines 358–370) and `YamlBlockState::scan_line` (lines 491–510):
  ```rust
  fn line_opens_flow(after_dash: &str) -> bool {
      let stripped = strip_yaml_doc_and_properties(after_dash);
      if stripped.starts_with('{') || stripped.starts_with('[') {
          return true;
      }
      if let Some((_, v)) = stripped.split_once(':') {
          let val = strip_yaml_doc_and_properties(v);
          if val.starts_with('{') || val.starts_with('[') {
              return true;
          }
      }
      false
  }
  ```
  ```rust
  if let Some((key, rhs)) = after_dash.split_once(':') {
      if key.trim() == "uses" {
          return Ok(None);
      }
      let val = strip_yaml_doc_and_properties(rhs);
      if is_yaml_block_scalar_header(val.trim()) {
          self.block_indent = Some(key_indent);
          return Ok(None);
      }
  ```
- **Concrete Failure Mode:**
  1. **Fail-open workflow `uses:` verification bypass:** In YAML 1.2, `:` is valid inside a plain key (whenever not followed by whitespace, e.g., `a:b:`) or inside a quoted key (e.g., `"a:b":`). Because `line_opens_flow` splits at the *first* raw `:` instead of the YAML mapping separator (`is_yaml_colon_sep` outside quotes), a flow collection value on that line is not detected and `scan_flow_line` is never invoked. Combined with `detect_unsupported_uses_syntax` only rejecting alias *keys* (`stripped.starts_with('*')`) rather than alias *values* (`steps: *evil`) or merge keys (`- <<: *evil`), a valid YAML 1.2 workflow such as:
     ```yaml
     on: push
     jobs:
       build:
         runs-on: ubuntu-latest
         strategy:
           matrix:
             include:
               - a:b: &evil [{ uses: evil/action@v1 }]
         steps: *evil
     ```
     causes `line_opens_flow("a:b: &evil [{ uses: evil/action@v1 }]")` to split into `("a", "b: &evil [{ uses: evil/action@v1 }]")`, return `false`, and skip `scan_flow_line`. `steps: *evil` is also ignored. `parse_workflow_file` returns `Ok(vec![])`, and `verify_pins` exits `0` even under `unlisted = error`.
  2. **Block-scalar misclassification:** In `YamlBlockState::scan_line`, `after_dash.split_once(':')` fails to recognize `"foo:bar": |` as a block scalar (causing literal `uses:` text inside the block scalar to be falsely parsed as a workflow pin) and falsely recognizes plain-scalar continuation lines like `  a:|` as block scalar headers (setting `block_indent` and skipping subsequent more-indented lines).
- **Minimal Defensive Fix:** Add a quote-aware helper `split_yaml_mapping_kv(s: &str) -> Option<(&str, &str)>` that skips leading quoted scalars and splits only at the real YAML mapping separator (`is_yaml_colon_sep(bytes, i)` for unquoted keys, or `:` immediately following the closing quote of a quoted key), and use it in both `line_opens_flow` and `YamlBlockState::scan_line`.

---

#### P7-2 — Medium: `strip_yaml_comment_outside_quotes` fails to reset `at_node_start` after sequence indicator `- `, corrupting quoted sequence items containing ` #`
- **Location:** `src/pins/policy.rs` — `strip_yaml_comment_outside_quotes` (lines 269–310):
  ```rust
  if matches!(b, b'{' | b'[' | b',' | b'?') || is_yaml_colon_sep(bytes, i) {
      at_node_start = true;
      i += 1;
      continue;
  }
  ...
  if b == b'#' && (i == 0 || bytes[i - 1].is_ascii