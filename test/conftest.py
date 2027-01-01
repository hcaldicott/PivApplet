# SPDX-License-Identifier: MPL-2.0
"""
Build each profile in build.rb, and run every test on the builds it's for.
Everything happens in temporary copies.
"""
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import re
import shutil
import subprocess

import pytest
from yubikit.piv import KEY_TYPE, PivSession

pytest.register_assert_rewrite("piv", "simulator")

from simulator import Applet, Card  # noqa: E402

TOP = Path(__file__).resolve().parent.parent
BUILD_RB = (TOP / "build.rb").read_text()
PROFILES = re.findall(r"^\t'(jc\d+-\w+)'", BUILD_RB, re.M)
VERSION = re.search(r'^VER = "([^"]+)"', BUILD_RB, re.M)[1]

# The applet as it is, on a card with plenty of memory
FULL = "full"
# Without native full-point key agreement, like a card which can't derive the
# public key of an imported EC key
NO_XY = "no-xy"
# With as little transient memory as an A40CR, and as a JC30M48CR
LIMITED = ("ram1493", "ram997")
VARIANTS = (FULL, NO_XY, *LIMITED)

# What uses transient memory, and its stand-in in Ram.java
COUNTED = (
    (r"JCSystem\.makeTransient", "Ram.makeTransient"),
    (r"JCSystem\.getAvailableMemory", "Ram.getAvailableMemory"),
    (r" Cipher\.getInstance", " Ram.cipher"),
    (r" Signature\.getInstance", " Ram.signature"),
    (r" KeyAgreement\.getInstance", " Ram.keyAgreement"),
    (r" MessageDigest\.getInstance", " Ram.messageDigest"),
)


@dataclass(frozen=True)
class Build:
    profile: str
    variant: str

    def __str__(self):
        return f"{self.profile}-{self.variant}"

    @property
    def flags(self):
        return self.profile.split("-")[1]

    @property
    def ram(self):
        return int(self.variant[3:]) if self.variant in LIMITED else None

    @property
    def no_xy(self):
        return self.variant != FULL

    @property
    def algs(self):
        return [alg for flag, alg in (("E", KEY_TYPE.ECCP256),
                                      ("e", KEY_TYPE.ECCP384),
                                      ("R", KEY_TYPE.RSA2048))
                if flag in self.flags]

    @property
    def exists(self):
        if self.variant == NO_XY:
            return "E" in self.flags
        if self.variant in LIMITED:
            # Every build can be installed on a card like the A40CR, but
            # the JC30M48CR needs low transient mode, and has no P-384.
            return self.ram > 997 or ("L" in self.flags and
                                      "e" not in self.flags)
        return True


def run(*command, cwd, **env):
    """Run a build command, and fail with its output if it doesn't work."""
    result = subprocess.run(
        [str(part) for part in command], cwd=cwd, env={**os.environ, **env},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, errors="replace")
    if result.returncode:
        pytest.fail(f"$ {' '.join(map(str, command))}\n{result.stdout}",
                    pytrace=False)


def copy_source(tree):
    for name in ("build.rb", "build.xml", "checkstyle.xml", "src", "ext"):
        if (TOP / name).is_dir():
            shutil.copytree(TOP / name, tree / name)
        else:
            shutil.copy(TOP / name, tree / name)


def javac(classes, *files, classpath):
    home = Path(os.environ["SIMULATOR_JAVA_HOME"])
    run(home / "bin/javac", "-nowarn", "-Xlint:-deprecation", "-d", classes,
        "-cp", os.pathsep.join(map(str, (*classpath,
                                         os.environ["JCARDSIM_JAR"]))),
        *files, cwd=classes)


def compile_variant(tree, variant, work):
    """Change the preprocessed source, and say where its classes are."""
    source = tree / "src-gen/net/cooperi/pivapplet"
    if variant == FULL:
        return [tree / "bin"]
    work.mkdir()
    if variant == NO_XY:
        text, count = re.subn(
            r"(?=if \(importXY == null && ecdh != null)",
            "if (importXY == null) CryptoException.throwIt("
            "CryptoException.NO_SUCH_ALGORITHM);\n",
            (source / "PivApplet.java").read_text())
        assert count == 1, "Can't find where to turn off XY support"
        (work / "PivApplet.java").write_text(text)
        javac(work, work / "PivApplet.java", classpath=[tree / "bin"])
        return [work, tree / "bin"]
    for path in source.glob("*.java"):
        text = path.read_text()
        for pattern, replacement in COUNTED:
            text = re.sub(pattern, replacement, text)
        missed = [line for line in text.splitlines() if re.search(
            r"JCSystem\.(makeTransient|getAvail)|getInstance\(", line)
            and "RandomData" not in line]
        assert not missed, "This would use transient memory without counting it"
        (work / path.name).write_text(text)
    javac(work, *work.glob("*.java"), TOP / "test/Ram.java", classpath=[])
    return [work]


@pytest.fixture(scope="session")
def shared_tmp(tmp_path_factory):
    """A temporary directory which every pytest-xdist worker shares."""
    base = tmp_path_factory.getbasetemp()
    return base.parent if "PYTEST_XDIST_WORKER" in os.environ else base


@pytest.fixture(scope="session")
def applets(shared_tmp):
    """Compile builds as they're needed, and keep them."""
    done = {}

    def applet(build):
        if build not in done:
            tree = shared_tmp / build.profile
            with open(shared_tmp / f"{build.profile}.lock", "w") as lock:
                # Another worker may need the same profile.
                fcntl.flock(lock, fcntl.LOCK_EX)
                if not (tree / "built").exists():
                    shutil.rmtree(tree, ignore_errors=True)
                    tree.mkdir()
                    copy_source(tree)
                    jar = os.environ.get("ANT_JAVACARD_JAR")
                    run("ruby", "build.rb", build.profile, cwd=tree,
                        **{"ANT_ARGS": f"-Dant-javacard.jar={jar}"} if jar
                        else {})
                    (tree / "built").touch()
            # Each variant is only ever used by one worker.
            work = tree / f"classes-{build.variant}"
            shutil.rmtree(work, ignore_errors=True)
            done[build] = Applet(*compile_variant(tree, build.variant, work))
        return done[build]

    return applet


@pytest.fixture
def applet(applets, build):
    return applets(build)


@pytest.fixture
def card(applet, build):
    return Card(applet, build.ram)


@pytest.fixture
def session(card):
    return PivSession(card)


def pytest_addoption(parser):
    parser.addoption(
        "--profile", action="append", choices=PROFILES, metavar="PROFILE",
        help="test only this profile from build.rb, such as jc304-EexLaDC "
             "(can be given more than once)")


def pytest_generate_tests(metafunc):
    """
    Run a test on each build, and with each algorithm if it asks for one. The
    "builds" marker limits which.
    """
    if "build" not in metafunc.fixturenames:
        return
    only = {}
    for marker in reversed(list(metafunc.definition.iter_markers("builds"))):
        only.update(marker.kwargs)
    builds = [Build(profile, variant)
              for profile in metafunc.config.getoption("profile") or PROFILES
              if profile in only.get("profiles", PROFILES)
              for variant in only.get("variants", VARIANTS)]
    builds = [build for build in builds if build.exists and
              set(only.get("needs", "")) <= set(build.flags)]
    if "alg" in metafunc.fixturenames:
        params = [(build, alg) for build in builds for alg in build.algs
                  if alg in only.get("algs", KEY_TYPE)]
        ids = [f"{build}-{alg.name}" for build, alg in params]
        names = "build, alg"
    else:
        params, ids, names = builds, list(map(str, builds)), "build"
    metafunc.parametrize(names, params, ids=ids, scope="session")


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items):
    """With pytest-xdist, one worker does all the tests of a build."""
    for item in items:
        build = getattr(item, "callspec", None) and \
            item.callspec.params.get("build")
        if build and not item.get_closest_marker("xdist_group"):
            item.add_marker(pytest.mark.xdist_group(str(build)))
