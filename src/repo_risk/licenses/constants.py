"""License families, the SPDX id patterns, license-file signs, limits and API addresses."""

from __future__ import annotations

import re

OSV_TO_SYS = {
    "npm": "NPM",
    "PyPI": "PYPI",
    "crates.io": "CARGO",
    "Go": "GO",
    "Maven": "MAVEN",
    "NuGet": "NUGET",
    "RubyGems": "RUBYGEMS",
}

RANK = {
    "permissive": 0,
    "weak_copyleft": 1,
    "strong_copyleft": 2,
    "network_copyleft": 3,
    "source_available": 4,
    "non_commercial": 5,
    "unknown": 6,
}

COMMERCIAL = {
    "permissive": "Commercial-friendly: keep notices/attribution.",
    "weak_copyleft": (
        "Generally commercial-friendly: modifications to the licensed files/library must be shared; "
        "linking is usually fine."
    ),
    "strong_copyleft": (
        "Restrictive if you distribute: combined works must be released under the same license. "
        "Internal/SaaS use is usually fine."
    ),
    "network_copyleft": (
        "Restrictive including SaaS: offering modified versions over a network requires releasing source."
    ),
    "source_available": (
        "Not open source: production or competing commercial use is restricted; read the terms or buy a license."
    ),
    "non_commercial": "Commercial use is not permitted without a separate license.",
    "unknown": "License unknown or non-standard: needs human/legal review before commercial use.",
}

TABLE = [
    (r"^(AGPL|AGPL-\d)", "network_copyleft"),
    (
        (
            r"^(SSPL|BUSL|BSL-1\.1$|Elastic|ELv2|Confluent|RSAL|FSL|Fair|Commons-Clause"
            r"|LicenseRef-.*(BUSL|Elastic|SSPL|Commons))"
        ),
        "source_available",
    ),
    (
        r"(PolyForm-Noncommercial|PolyForm-Small-Business|PolyForm-Strict|CC-BY-NC|NonCommercial|Prosperity|JSON$)",
        "non_commercial",
    ),
    (r"^(GPL|EUPL|OSL|CC-BY-SA|Sleepycat|QPL|RPL|CECILL-2|CECILL$|SimPL|ODbL|CPAL|Watcom|Ms-RL$)", "strong_copyleft"),
    (
        r"^(LGPL|MPL|EPL|CDDL|CPL|Ms-RL|LPL|SPL|APSL|IPL|CECILL-C|ErlPL|NPL|Motosoto|Nokia|MS-RL|OCLC|CC-BY-SA-\d.*WITH)",
        "weak_copyleft",
    ),
    (
        (
            r"^(MIT|MIT-0|X11|BSD|0BSD|Apache|ISC|Zlib|zlib|BSL-1\.0|Unlicense|CC0|PSF|Python|BlueOak|UPL|Artistic-2"
            r"|WTFPL|PostgreSQL|NCSA|OpenSSL|"
            r"Unicode|CC-BY-\d|CC-BY-4|AFL|Ruby|PHP|Zope|W3C|HPND|ICU|bzip2|curl|Beerware|MulanPSL|ECL|EFL|Fair$"
            r"|Libpng|libtiff|BSD-Source|OFL|Vim|ImageMagick)"
        ),
        "permissive",
    ),
]
COMPILED = [(re.compile(pattern, re.I), category) for pattern, category in TABLE]
DEPSDEV_BATCH = 1000
# license files this many directories deep or less count as the project's
LICENSE_FILE_DEPTH = 2

FILE_SIGNS = [
    (r"GNU AFFERO GENERAL PUBLIC LICENSE", "AGPL-3.0"),
    (r"GNU LESSER GENERAL PUBLIC LICENSE", "LGPL"),
    (r"GNU GENERAL PUBLIC LICENSE\s+Version 3", "GPL-3.0"),
    (r"GNU GENERAL PUBLIC LICENSE\s+Version 2", "GPL-2.0"),
    (r"Server Side Public License", "SSPL-1.0"),
    (r"Business Source License", "BUSL-1.1"),
    (r"Elastic License", "Elastic-2.0"),
    (r"PolyForm Noncommercial", "PolyForm-Noncommercial-1.0.0"),
    (r"PolyForm", "PolyForm"),
    (r"Commons Clause", "Commons-Clause"),
    (r"Functional Source License", "FSL-1.1"),
    (r"Mozilla Public License,?\s+(v\.|Version)\s*2\.0", "MPL-2.0"),
    (r"Eclipse Public License", "EPL"),
    (r"Apache License\s+Version 2\.0", "Apache-2.0"),
    (r"Permission is hereby granted, free of charge", "MIT"),
    (r"Redistribution and use in source and binary forms", "BSD"),
    (r"Permission to use, copy, modify, and(/or)? distribute this software for any purpose", "ISC"),
    (r"This is free and unencumbered software released into the public domain", "Unlicense"),
    (r"CC0 1\.0 Universal", "CC0-1.0"),
    (r"The Software shall be used for Good, not Evil", "JSON"),
]
LICENSE_FILE = re.compile(
    r"(^|/)(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|PATENTS)([.\-_][A-Za-z0-9.\-]+)?$", re.I
)

UNKNOWN_IDS = ("NOASSERTION", "NONE", "UNKNOWN", "NON-STANDARD", "SEE LICENSE IN LICENSE")
LINKING_EXCEPTION = re.compile(r"WITH\s+(Classpath|GCC|LLVM|Autoconf|Bison|Font|Libtool|Universal-FOSS|OpenJDK)", re.I)
DEPSDEV_BATCH_URL = "https://api.deps.dev/v3alpha/versionbatch"
DEPSDEV_VERSION_URL = "https://api.deps.dev/v3/systems/{system}/packages/{name}/versions/{version}"
MAX_LICENSE_FILES = 40
MAX_ATTENTION = 400
MAX_DEPENDENCY_ROWS = 3000
MAX_DETECTED = 4
LICENSE_READ_LIMIT = 200_000
NOTES = (
    "Classification is a deterministic first pass over SPDX ids, not legal advice. OR picks the least "
    "restrictive option, AND the most."
)
