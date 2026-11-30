BINARY  := entractl
PREFIX  ?= $(HOME)/.local
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOFLAGS := -trimpath

.PHONY: build install uninstall test vet clean completion skill

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o bin/$(BINARY) .

install: build
	install -d $(PREFIX)/bin
	install -m 0755 bin/$(BINARY) $(PREFIX)/bin/$(BINARY)
	@echo "Installed $(PREFIX)/bin/$(BINARY)"

completion: build
	install -d $(HOME)/.local/share/bash-completion/completions
	bin/$(BINARY) completion bash > $(HOME)/.local/share/bash-completion/completions/$(BINARY)
	@echo "Bash completion installed (open a new shell)"

SKILL_DIR ?= $(HOME)/.claude/skills/$(BINARY)

skill:
	install -d $(SKILL_DIR)/references
	install -m 0644 .claude/skills/$(BINARY)/SKILL.md $(SKILL_DIR)/SKILL.md
	install -m 0644 .claude/skills/$(BINARY)/references/*.md $(SKILL_DIR)/references/
	@echo "AI skill installed in $(SKILL_DIR)"

uninstall:
	rm -f $(PREFIX)/bin/$(BINARY) $(HOME)/.local/share/bash-completion/completions/$(BINARY)
	rm -rf $(SKILL_DIR)

test:
	go test ./...

vet:
	go vet ./...

clean:
	rm -rf bin
