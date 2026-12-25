.PHONY: install test demo evaluate clean

install:
	pip install -r requirements-dev.txt

test:
	python -m pytest -q

demo:
	python -m soc_triage generate --out datasets/sample --seed 7
	python -m soc_triage run --input datasets/sample --out reports --year 2026
	python -m soc_triage evaluate --data datasets/sample --out evaluation_results.md

evaluate:
	python -m soc_triage evaluate --data datasets/sample --out evaluation_results.md

clean:
	rm -rf reports/*.md reports/*.html reports/*.json .pytest_cache
	find . -name __pycache__ -type d -exec rm -rf {} +
