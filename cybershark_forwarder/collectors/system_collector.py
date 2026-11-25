import os
import psutil
from typing import Dict, Any


class SystemCollector:
    """
    Gathers endpoint resource utilization and diagnostic metrics for health reporting.
    Never fabricates metrics on failure — returns status='unavailable' with error details.
    """
    @staticmethod
    def get_metrics() -> Dict[str, Any]:
        try:
            cpu_percent = psutil.cpu_percent(interval=0.1)
            mem = psutil.virtual_memory()
            disk = psutil.disk_usage(os.path.abspath("."))
            return {
                "status": "available",
                "cpuPercent": cpu_percent,
                "memoryPercent": mem.percent,
                "diskPercent": disk.percent,
            }
        except Exception as exc:
            return {
                "status": "unavailable",
                "error": f"Metric collection failed: {exc}",
                "cpuPercent": None,
                "memoryPercent": None,
                "diskPercent": None,
            }
