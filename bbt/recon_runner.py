"""Parallel recon runner for BBT modules.

Runs applicable modules concurrently using a thread pool, then merges their
findings back into the scan context in a thread-safe manner. Falls back to
sequential execution if threading fails for any reason.
"""
from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Type

from .config import Config
from .context import ScanContext
from .findings import FindingsStore
from .modules.base import BaseModule
from .target import Target
from .ui import UI


def run_modules_parallel(
    ctx: ScanContext,
    target: Target,
    module_classes: List[Type[BaseModule]],
    max_workers: int = 4,
) -> Dict[str, object]:
    """Run a list of modules concurrently across threads.

    Each module runs in its own thread; results are collected and merged into
    ctx.findings via a lock so the store stays consistent. Progress is
    reported per-module so the user sees something happening even when scans
    overlap.

    If any exception is raised during execution the run falls back to
    sequential order for the remaining modules.
    """
    ui: UI = ctx.ui
    log: logging.Logger = ctx.logger
    findings_lock = threading.Lock()
    ran: List[str] = []
    skipped: List[Dict[str, str]] = []
    failed: List[Dict[str, str]] = []

    def _run_one(module_cls: Type[BaseModule]) -> Dict[str, object]:
        name = module_cls.name
        if not module_cls(ctx).applies(target):
            return {"module": name, "status": "skipped", "reason": "not applicable"}
        if not module_cls(ctx).enabled():
            missing = ", ".join(module_cls(ctx).missing_tools())
            return {"module": name, "status": "skipped", "reason": f"missing tools: {missing}"}
        ui.info(f"Launching module: {name} - {module_cls.description}")
        try:
            module = module_cls(ctx)
            produced = module.run(target) or []
            with findings_lock:
                for finding in produced:
                    ctx.add_finding(finding)
            ui.ok(f"Module {name} complete ({len(produced)} finding(s))")
            return {"module": name, "status": "ran", "count": len(produced)}
        except Exception as exc:  # noqa: BLE001
            log.exception("module %s crashed in parallel run", name)
            ui.error(f"Module {name} failed: {exc}")
            return {"module": name, "status": "failed", "reason": str(exc)}

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(_run_one, cls): cls for cls in module_classes}
            for future in as_completed(futures):
                result = future.result()
                name = result["module"]
                status = result["status"]
                if status == "ran":
                    ran.append(name)
                elif status == "skipped":
                    skipped.append({"module": name, "reason": result.get("reason", "")})
                else:
                    failed.append({"module": name, "reason": result.get("reason", "")})
    except Exception as exc:  # noqa: BLE001
        log.warning("thread pool failed (%s); falling back to sequential", exc)
        ui.warn(f"Parallel execution failed ({exc}); running sequentially")
        return _run_modules_sequential(ctx, target, module_classes, ran, skipped, failed)

    return {"ran": ran, "skipped": skipped, "failed": failed}


def _run_modules_sequential(
    ctx: ScanContext,
    target: Target,
    module_classes: List[Type[BaseModule]],
    ran: List[str],
    skipped: List[Dict[str, str]],
    failed: List[Dict[str, str]],
) -> Dict[str, object]:
    """Fallback sequential runner."""
    ui = ctx.ui
    for module_cls in module_classes:
        name = module_cls.name
        inst = module_cls(ctx)
        if not inst.applies(target):
            skipped.append({"module": name, "reason": "not applicable to this target"})
            continue
        if not inst.enabled():
            missing = ", ".join(inst.missing_tools())
            skipped.append({"module": name, "reason": f"missing tools: {missing}"})
            continue
        ui.info(f"Running module: {name} - {inst.description}")
        try:
            produced = inst.run(target) or []
            for finding in produced:
                ctx.add_finding(finding)
            ran.append(name)
        except Exception as exc:  # noqa: BLE001
            ctx.logger.exception("module %s crashed", name)
            ui.error(f"Module {name} failed: {exc}")
            failed.append({"module": name, "reason": str(exc)})
    return {"ran": ran, "skipped": skipped, "failed": failed}
