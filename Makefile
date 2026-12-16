.PHONY: demo demo-md demo-json enrich-demo test eval help

help:
	@echo "Available commands:"
	@echo "  make demo         Run the analyzer on all sample emails"
	@echo "  make demo-md      Generate a sample SOC triage ticket in Markdown"
	@echo "  make demo-json    Print JSON output for the sample phishing email"
	@echo "  make enrich-demo  Run with optional threat-intel lookups (--enrich)"
	@echo "  make test         Run automated unit tests"
	@echo "  make eval         Run benchmark across the labeled sample emails"

demo:
	python3 -m phish_analyzer samples/

demo-md:
	python3 -m phish_analyzer samples/sample_phish.eml --format md

demo-json:
	python3 -m phish_analyzer samples/sample_phish.eml --format json

enrich-demo:
	python3 -m phish_analyzer samples/sample_phish.eml --enrich

test:
	python3 -m unittest discover -s tests -v

eval:
	python3 scripts/benchmark.py
