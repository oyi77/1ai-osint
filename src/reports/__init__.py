"""Intelligence product rendering (IA / IB / IIR) and QA gate integration.

Sprint 4 deliverable. Public API: `render_case`, `ReportError`.
"""

from .render import ReportError, render_case

__all__ = ["ReportError", "render_case"]
