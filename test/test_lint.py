# SPDX-License-Identifier: MPL-2.0
"""The coding style, from checkstyle.xml."""
import os

from conftest import copy_source, run


def test_lint(tmp_path):
    copy_source(tmp_path)
    jar = os.environ.get("CHECKSTYLE_JAR")
    run("ant", *([f"-Dcheckstyle.jar={jar}"] if jar else []), "lint",
        cwd=tmp_path)
