### Finding `P7-01` — `Low`: Sequence-item dash `- ` resets `at_node_start` in `strip_yaml_comment_outside_quotes`, breaking quoted scalars containing `#`

- **Location:** `src/pins/policy.rs`, `strip_yaml_comment_outside_quotes` (lines 369–407):
  ```rust
  fn strip_yaml_comment_outside_quotes(line: &str) -> &str {
      let bytes = line.as_bytes();
      let mut i = 0usize;
      let mut at_node_start = true;
      while i < bytes.len() {
          let b = bytes[i];
          if b.is_ascii_whitespace() {
              i += 1;
              continue;
          }
          if matches!(b, b'{' | b'[' | b',' | b'?') || is_yaml_colon_sep(bytes, i) {
              at_node_start = true;
              i += 1;
              continue;
          }
          ...
          if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
              return &line[..i];
          }
          if at_node_start && matches!(b, b'\'' | b'"') {
              let (end, closed, _) = scan_yaml_quoted(bytes, i);
  ```
- **Concrete Failure Mode:**
  1. `YamlBlockState::scan_line` passes the leading-whitespace-trimmed line directly to `strip_yaml_comment_outside_quotes(trimmed)` before calling `strip_yaml_dash(code)`.
  2. On any valid YAML block-sequence item whose value is a quoted string containing ` # ` (for example, a GitHub Actions `strategy.matrix` entry `- "echo \"hi\" # note"`), the leading `'-'` is not handled as a node-start delimiter, so `at_node_start` transitions to `false`.
  3. When the loop reaches the opening `"` after `- `, `at_node_start && matches!(b, b'\'' | b'"')` is `false`, so `scan_yaml_quoted` is skipped and ` # note"` is stripped as a comment, leaving `after_dash = "\"echo \\\"hi\\\" "` (an unclosed double-quoted string with `has_escape = true`).
  4. `detect_unsupported_uses_syntax` then rejects the valid workflow with `escaped or multi-line quoted YAML mapping key is not supported; use plain uses: owner/repo@<sha>`, causing `git bolt verify pins` and `git bolt lock` to fail on valid workflows.
- **Minimal Defensive Fix:**
  Preserve `at_node_start = true` when scanning a YAML block-sequence `-` indicator in `strip_yaml_comment_outside_quotes`:
  ```rust
  if matches!(b, b'{' | b'[' | b',' | b'?')
      || is_yaml_colon_sep(bytes, i)
      || (at_node_start && b == b'-' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()))
  {
      at_node_start = true;
      i += 1;
      continue;
  }
  ```

---

No other concrete defects were found in `SPEC.md`, `src/pins/policy.rs`, or `src/pins/mod.rs` (policy/lockfile parsing, additive `--personal` layer composition, parallel pin prefetch determinism, collision vs. policy error precedence, scope upgrade/downgrade enforcement, and `SPEC.md` conformance all check out).