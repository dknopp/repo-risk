"""SPDX license identifiers of the open-source tools repo-risk runs."""

from __future__ import annotations

from enum import StrEnum


class License(StrEnum):
    """An SPDX license id (https://spdx.org/licenses/).

    Add a member when a new tool needs one, using the exact SPDX id as the value.
    """

    MIT = "MIT"
    APACHE_2_0 = "Apache-2.0"
    BSD_2_CLAUSE = "BSD-2-Clause"
    BSD_3_CLAUSE = "BSD-3-Clause"
    ISC = "ISC"
    MPL_2_0 = "MPL-2.0"
    LGPL_2_1_ONLY = "LGPL-2.1-only"
    GPL_2_0_ONLY = "GPL-2.0-only"
    GPL_3_0_ONLY = "GPL-3.0-only"
    AGPL_3_0_ONLY = "AGPL-3.0-only"
    CC_BY_4_0 = "CC-BY-4.0"
    POLYFORM_NONCOMMERCIAL_1_0_0 = "PolyForm-Noncommercial-1.0.0"
