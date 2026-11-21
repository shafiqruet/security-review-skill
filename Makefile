# Developer tasks. `make` with no target lists them.

PYTHON ?= python3
SRC := src
PYTHONPATH := $(CURDIR)/$(SRC)

.PHONY: help install test lint selftest contracts build wheel docker scan clean

help:
	@echo "make install    install the package in editable mode"
	@echo "make test       run the unit, contract, and pipeline suite"
	@echo "make lint       byte-compile the package"
	@echo "make contracts  verify the plan-derived contracts are current"
	@echo "make selftest   run the bundled rule fixtures"
	@echo "make build      build wheel and sdist (bundles the skill)"
	@echo "make docker     build the container image"
	@echo "make scan       scan the fixture repository with recorded output"

install:
	$(PYTHON) -m pip install -e '.[cvss]'

test:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m unittest discover -s tests -p 'test_*.py'

lint:
	$(PYTHON) -m compileall -q $(SRC)

contracts:
	$(PYTHON) tools/extract_plan_contracts.py --check
	$(PYTHON) tools/extract_plan_rules.py --check
	$(PYTHON) tools/extract_plan_mappings.py --check
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) plugins/security-review/skills/security-review/scripts/verify_mappings.py --check

selftest:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m security_review selftest

build:
	$(PYTHON) -m build

wheel:
	$(PYTHON) -m build --wheel

docker:
	docker build -t security-review .

scan:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m security_review scan \
		--repo tests/fixtures/repos/vulnerable-service \
		--from tests/contract \
		--output-dir .security-review

clean:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m security_review clean \
		--output-dir .security-review --older-than 0 --yes
