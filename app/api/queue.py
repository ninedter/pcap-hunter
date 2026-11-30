"""Compatibility import for callers of the former API-owned job worker."""

import sys

from app.services import job_worker

# Keep the old import path and its patch targets on the same module object.
sys.modules[__name__] = job_worker
