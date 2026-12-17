.PHONY: install serve demo test lint clean reset-demo

PYTHON ?= python3

install:
	$(PYTHON) -m pip install -e ".[dev]"

serve:
	$(PYTHON) -m comply serve

demo:
	$(PYTHON) -m comply demo

test:
	$(PYTHON) -m pytest

clean:
	rm -rf .pytest_cache build dist *.egg-info comply_iam.egg-info
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +

reset-demo:
	$(PYTHON) -m comply reset --demo --yes
