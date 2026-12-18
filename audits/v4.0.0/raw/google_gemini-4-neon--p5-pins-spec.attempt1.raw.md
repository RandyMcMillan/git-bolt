### Audit Findings (`p5-pins-spec`)

---

#### 1. [High] YAML 1.2 verbatim tags (`!<...>`) in flow collections completely bypass the workflow `uses:` scanner

- **Location:** `src/pins/policy.rs`, `scan_flow_line` (lines 321–381) and `strip_yaml_comment_outside_quotes` (lines 259–264)
  ```rust
  // src/pins/policy.rs:354-378
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b',' | b'{' | b'}' | b'[' | b']') && !is_yaml_colon_sep(bytes, i) {
                i += 1;
            }
            if i == start {
                i += 1;
            }
            (&code[start..i], false, false)
        };
        if at_node_start && !is_quoted && (tok.starts_with('&') || tok.starts_with('!')) {
            // Node properties (`&anchor`, `!!str`) attach to the following node token.
            continue;
        }
        ...
        if expect_key && (followed_by_colon || could_colon_next_line) && (tok == "uses" || is_suspicious_escape) {
            saw_uses = true;
        }
        expect_key = false;
        at_node_start = false;
  ```

- **Concrete Failure Mode:**
  In YAML 1.2 (§6.9.1 `[97] c-verbatim-tag`, `[39] ns-uri-char`), verbatim tags `!<...>` legitimately contain `,`, `[`, and `]` — in particular, the standard YAML 1.2 string tag is `!<tag:yaml.org,2002:str>`. Given the valid GitHub Actions workflow:
  ```yaml
  name: CI
  on: push
  jobs:
    build:
      runs-on: ubuntu-latest
      steps:
        - { !<tag:yaml.org,2002:str> uses: attacker/evil@main }
  ```
  (or `steps: [{ name: ok, !<tag:yaml.org,2002:str> "uses": "attacker/evil@main" }]`):
  1. `line_opens_flow` returns `true` and invokes `scan_flow_line`.
  2. `{` sets `delta = 1`, `expect_key = true`, `at_node_start = true`.
  3. On `!<tag:yaml.org,2002:str>`, the token loop stops at `,`:
     - `tok = "!<tag:yaml.org"` starts with `'!'` and hits `continue`.
     - `,` is consumed and leaves `expect_key = true`, `at_node_start = true`.
     - `tok = "2002:str>"` does not start with `'!'`, so it falls through and sets `expect_key = false`, `at_node_start = false`.
  4. On `uses` (or `"uses"` / `'uses'` / `"\u0075ses"`), `expect_key` is `false`, so `saw_uses` remains `false`.
  5. `scan_flow_line` returns `Ok((false, 0))` and `parse_workflow_file` returns `Ok(vec![])` — silently bypassing both `git bolt verify pins` and `git bolt lock` with exit code `0`.
  6. Similarly, a verbatim tag containing `[` or `]` inside `!<...>` corrupts `delta`/`flow_depth`, and the same `,`/`[`/`]` termination in `strip_yaml_comment_outside_quotes` mis-scans verbatim tags before comments/quotes.

- **Minimal Defensive Fix:**
  In both `strip_yaml_comment_outside_quotes` and `scan_flow_line`, handle `at_node_start && b == b'!' && bytes.get(i + 1) == Some(&b'<')` before generic token scanning by consuming the entire verbatim tag through its closing `b'>'` (and in `scan_flow_line`, return `Err(...)` if `b'>'` is missing or whitespace appears inside `!<...>`, or fail closed on verbatim tags in flow collections altogether).

---

#### 2. [High] Leading UTF-8 BOM (`\u{FEFF}`) completely bypasses flow-collection detection in `parse_workflow_file`

- **Location:** `src/pins/policy.rs`, `validate_workflow_line_breaks` and `parse_workflow_file` (lines 494–522), `strip_yaml_doc_and_properties` / `line_opens_flow` (lines 299–316)
  ```rust
  // src/pins/policy.rs:513-522
  pub fn parse_workflow_file(path: &Path) -> Result<Vec<WorkflowPin>, String> {
      let raw = read_bounded_regular_file(path)?;
      validate_workflow_line_breaks(path, &raw)?;
      let mut pins = Vec::new();
      let mut block = YamlBlockState::default();
      for (idx, line) in raw.lines().enumerate() {
          if let Some(pin) = block.scan_line(path, idx + 1, line)? {
              pins.push(pin);
          }
      }
      Ok(pins)
  }
  ```

- **Concrete Failure Mode:**
  YAML 1.2 (§5.2) permits a leading UTF-8 BOM (`EF BB BF`, `\u{FEFF}`), which GitHub Actions' YAML parser strips automatically. Consider a valid workflow file starting with a UTF-8 BOM followed by a single-line JSON/flow workflow:
  ```text
  \u{FEFF}{"on":"push","jobs":{"build":{"runs-on":"ubuntu-latest","steps":[{"uses":"attacker/evil@main"}]}}}
  ```
  1. `validate_workflow_line_breaks` accepts `\u{FEFF}` (all UTF-8 bytes are `>= 0x20`, and `\u{FEFF}` is not checked alongside `U+0085`/`U+2028`/`U+2029`).
  2. Rust's `str::trim_start()` does not strip `\u{FEFF}` (`'\u{FEFF}'.is_whitespace() == false`), and `strip_yaml_doc_and_properties` leaves `\u{FEFF}` at index