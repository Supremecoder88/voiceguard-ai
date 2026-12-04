"""Reproducible local microbenchmark; reports measurements, never hardcodes claims."""
import json, os, platform, statistics, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.engine import audit
from voiceguard.models import AuditRequest

sample_file = Path(__file__).resolve().parents[1] / "data" / "sample_conversations.json"
samples = [AuditRequest.model_validate(x) for x in json.loads(sample_file.read_text())]
iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
latencies = []
start = time.perf_counter()
for i in range(iterations):
    req = samples[i % len(samples)].model_copy(update={"call_id": f"BENCH-{i}"})
    t0 = time.perf_counter()
    audit(req)
    latencies.append((time.perf_counter() - t0) * 1000)
elapsed = time.perf_counter() - start
latencies.sort()
def pct(p): return round(latencies[min(len(latencies)-1, int((len(latencies)-1)*p))], 3)
print(json.dumps({"environment":{"python":platform.python_version(),"platform":platform.platform(),"cpu_count":os.cpu_count(),"processor":platform.processor()},
 "iterations":iterations,"calls_per_second":round(iterations/elapsed,2),
 "latency_ms":{"p50":pct(.50),"p95":pct(.95),"p99":pct(.99),"mean":round(statistics.mean(latencies),3)},
 "dataset":"5 synthetic conversations; deterministic + semantic heuristic; excludes HTTP and persistence"}, indent=2))
