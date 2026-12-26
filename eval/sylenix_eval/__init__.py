# SPDX-License-Identifier: Apache-2.0

"""Zero-dependency, stdlib-only evaluation harness for Sylenix Guard v0.3.

This package is deliberately separate from the production enforcement code in
``cmd/`` and ``internal/``. It never changes Guard decisions; it only drives the
real binary (or runs an unguarded baseline) against synthetic local business
environments and records reproducible evidence.
"""

HARNESS_VERSION = "0.3.0-eval.1"
SCHEMA_VERSION = 1
