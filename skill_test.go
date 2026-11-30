package main

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const skillDir = ".github/skills/entractl"

// frontmatter returns the top-level scalar fields of a SKILL.md header.
func frontmatter(t *testing.T, path string) (map[string]string, string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.HasPrefix(s, "---\n") {
		t.Fatalf("%s: missing YAML frontmatter", path)
	}
	end := strings.Index(s[4:], "\n---\n")
	if end < 0 {
		t.Fatalf("%s: unterminated frontmatter", path)
	}
	fields := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(s[4 : 4+end]))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, " ") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("%s: invalid frontmatter line %q", path, line)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		fields[k] = v
	}
	return fields, s[4+end+5:]
}

// TestSkillSpec checks the Agent Skills specification rules that GitHub
// Copilot and Claude Code rely on to discover and load the skill.
func TestSkillSpec(t *testing.T) {
	fm, body := frontmatter(t, filepath.Join(skillDir, "SKILL.md"))

	name := fm["name"]
	if !regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`).MatchString(name) || len(name) > 64 {
		t.Errorf("invalid skill name %q", name)
	}
	if name != filepath.Base(skillDir) {
		t.Errorf("name %q must match directory %q", name, filepath.Base(skillDir))
	}
	if d := fm["description"]; d == "" || len(d) > 1024 {
		t.Errorf("description must be 1-1024 characters, got %d", len(d))
	}
	if c, ok := fm["compatibility"]; ok && (c == "" || len(c) > 500) {
		t.Errorf("compatibility must be 1-500 characters, got %d", len(c))
	}
	// Only the fields of the open specification: `gh skill publish` and the
	// reference validator reject anything else.
	allowed := map[string]bool{"name": true, "description": true, "license": true, "compatibility": true,
		"metadata": true, "allowed-tools": true}
	for k := range fm {
		if !allowed[k] {
			t.Errorf("unexpected frontmatter field %q", k)
		}
	}
	for _, tool := range []string{"Bash(entractl:*)", "shell(entractl:*)"} {
		if !strings.Contains(fm["allowed-tools"], tool) {
			t.Errorf("allowed-tools should pre-approve %s", tool)
		}
	}

	// Relative links must point to files inside the skill directory.
	for _, m := range regexp.MustCompile(`\]\((\./[^)#]+)\)`).FindAllStringSubmatch(body, -1) {
		if _, err := os.Stat(filepath.Join(skillDir, m[1])); err != nil {
			t.Errorf("broken link %s: %v", m[1], err)
		}
	}
}

// TestClaudeSkillLink checks that .claude/skills/entractl points to the same
// files, so both agents load a single copy.
func TestClaudeSkillLink(t *testing.T) {
	target, err := os.Readlink(".claude/skills/entractl")
	if err != nil {
		t.Fatalf(".claude/skills/entractl must be a symlink: %v", err)
	}
	if target != "../../"+skillDir {
		t.Errorf("unexpected symlink target %q", target)
	}
	a, err1 := os.ReadFile(".claude/skills/entractl/SKILL.md")
	b, err2 := os.ReadFile(filepath.Join(skillDir, "SKILL.md"))
	if err1 != nil || err2 != nil || string(a) != string(b) {
		t.Fatalf("symlinked skill does not resolve to the same SKILL.md (%v, %v)", err1, err2)
	}
}
