.PHONY: install serve demo test lint doctor backup restore clean reset-demo

PYTHON ?= python3

install:
	$(PYTHON) -m pip install -e ".[dev]"

serve:
	$(PYTHON) -m comply serve

demo:
	$(PYTHON) -m comply demo

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m pyflakes comply tests examples
	$(PYTHON) -m compileall -q comply tests examples
	@for f in $$(find comply/server/static/js -name '*.js' | sort); do node --input-type=module --check < "$$f"; done

doctor:
	$(PYTHON) -m comply doctor

backup:
	$(PYTHON) -m comply backup

restore:
	@test -n "$(FILE)" || (echo "Usage: make restore FILE=path/to/backup.tar.gz" && exit 2)
	$(PYTHON) -m comply restore --from "$(FILE)" --yes

clean:
	rm -rf .pytest_cache build dist *.egg-info comply_iam.egg-info
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +

reset-demo:
	$(PYTHON) -m comply reset --demo --yes
