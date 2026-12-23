PYTHON ?= python3
VERSION := $(shell $(PYTHON) -c 'import keepassbro; print(keepassbro.__version__)')

# Not "?=": these are removed, so they must not come from the environment.
BUILD := build
DIST := dist
$(if $(strip $(BUILD)),,$(error BUILD is empty))
$(if $(strip $(DIST)),,$(error DIST is empty))

.PHONY: test probe build clean publish

test:
	$(PYTHON) tests/run_parallel.py

probe:
	$(PYTHON) tests/probe_holes.py

# Single-file executable: dist/keepassbro.pyz (needs python3-pykeepass at runtime).
build:
	rm -rf "$(BUILD)" "$(DIST)"
	mkdir -p "$(BUILD)/app/keepassbro" "$(DIST)"
	cp keepassbro/*.py "$(BUILD)/app/keepassbro/"
	$(PYTHON) -m zipapp "$(BUILD)/app" -m keepassbro.cli:entry_point -p '/usr/bin/env python3' -o "$(DIST)/keepassbro.pyz"
	@echo "built $(DIST)/keepassbro.pyz $(VERSION)"

clean:
	rm -rf "$(BUILD)" "$(DIST)"

# Squash everything new on the local dev branch into one commit on main and
# push main. Usage: make publish M="Short English summary"
publish:
	@test -n "$(M)" || { echo 'usage: make publish M="message"'; exit 1; }
	@test "$$(git branch --show-current)" = dev || { echo "run from the dev branch"; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "commit or stash changes on dev first"; exit 1; }
	@! git diff --quiet main dev || { echo "nothing new on dev to publish"; exit 1; }
	$(MAKE) test
	git checkout main
	git merge --squash dev
	git commit -m "$(M)"
	git push origin main
	git checkout dev
	git merge --no-edit main
