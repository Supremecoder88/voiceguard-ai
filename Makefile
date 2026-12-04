.PHONY: install run test benchmark clean
install:
	python -m pip install -r requirements.txt
run:
	PYTHONPATH=src uvicorn voiceguard.main:app --host 0.0.0.0 --port 8000
test:
	PYTHONPATH=src pytest -q
benchmark:
	PYTHONPATH=src python benchmarks/benchmark_engine.py 1000
clean:
	rm -f data/voiceguard.db
