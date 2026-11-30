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

SKILL_SRC  := .github/skills/$(BINARY)
SKILL_DIRS ?= $(HOME)/.copilot/skills/$(BINARY) $(HOME)/.claude/skills/$(BINARY)

# Install the AI agent skill for GitHub Copilot and Claude Code.
skill:
	@for d in $(SKILL_DIRS); do \
		rm -rf "$$d" && install -d "$$d/references" && \
		install -m 0644 $(SKILL_SRC)/SKILL.md "$$d/SKILL.md" && \
		install -m 0644 $(SKILL_SRC)/references/*.md "$$d/references/" && \
		echo "AI skill installed in $$d"; \
	done

uninstall:
	rm -f $(PREFIX)/bin/$(BINARY) $(HOME)/.local/share/bash-completion/completions/$(BINARY)
	rm -rf $(SKILL_DIRS)

test:
	go test ./...

vet:
	go vet ./...

clean:
	rm -rf bin
