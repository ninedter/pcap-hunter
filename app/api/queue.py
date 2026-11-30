"""Compatibility import for callers of the former API-owned job worker."""

import sys
from typing import TYPE_CHECKING

from app.services import job_worker

if TYPE_CHECKING:
    from app.services.job_worker import JobSubmission as JobSubmission
    from app.services.job_worker import QueueFullError as QueueFullError
    from app.services.job_worker import cancel_queued_job as cancel_queued_job

# Keep the old import path and its patch targets on the same module object.
sys.modules[__name__] = job_worker
