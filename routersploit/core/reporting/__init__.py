"""Scan reporting: self-contained HTML / JSON reports.

Public API::

    from routersploit.core.reporting import (
        render_html_report, render_json_report, write_report,
    )

RouterSploit is Copyright Threat9, BSD-3-Clause. See LICENSE.
"""

from routersploit.core.reporting.report import (
    DEFAULT_REMEDIATION,
    render_html_report,
    render_json_report,
    write_report,
)

__all__ = [
    "DEFAULT_REMEDIATION",
    "render_html_report",
    "render_json_report",
    "write_report",
]
