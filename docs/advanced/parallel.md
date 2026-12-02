# Parallel Execution

The **recon_runner.py** module enables parallel execution of recon modules using `ThreadPoolExecutor`.

## How It Works

```python
from bbt.recon_runner import run_modules_parallel

results = run_modules_parallel(
    ctx=ctx,
    target=target,
    modules=["endpoint_discovery", "ssrf", "whois"],
    max_workers=4,
    timeout=300
)
```

## Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `ctx` | `ScanContext` | Execution context with Lock |
| `target` | `Target` | Target object with URL info |
| `modules` | `List[str]` | Module names to run |
| `max_workers` | `int` | Max concurrent threads (default: 4) |
| `timeout` | `float` | Timeout per module (seconds) |

## Thread Safety

All finding accumulation uses `threading.Lock` to prevent race conditions when multiple modules write results concurrently.

## Example Output

```
🚀 Starting parallel recon with 4 workers
▶ endpoint_discovery: 42 endpoints found ✓
▶ ssrf: 8 SSRF vectors found ✓
▶ whois: 1 domain info found ✓

📊 Summary: 3 modules, 50 findings, 4 workers, 12.5s total
```
