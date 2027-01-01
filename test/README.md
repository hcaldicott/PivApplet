# Tests

```sh
sh test/run.sh
```

This checks the coding style, then builds and tests all the profiles in
`build.rb`, which takes a minute or two. It needs only Docker. The first run also
downloads the tools, and takes a few minutes longer.

The tests use [pytest](https://docs.pytest.org), and `run.sh` takes its options.
To test some of the profiles, or run some of the tests:

```sh
sh test/run.sh --profile jc304-EexLaDC --profile jc304-EeAxLaDC
sh test/run.sh --profile jc304-EexLaDC -k "metadata and ECCP384"
sh test/run.sh test_lint.py
```

Each test gets a new in-memory card, and can't access a real one. Your `bin` and
`dist` folders aren't touched. Passing here doesn't show that a build works on a
particular card, so test that separately.

Each `test_*.py` file says at the top what it covers.

## Variants

The name of each test ends with the profile and variant which it ran on, such as
`jc304-EexLaDC-ram1493`. Most tests run on all the variants of a build:

- `full`: the applet as it is, on a card with plenty of memory.
- `no-xy`, for builds with EC support: without native full-point key agreement,
  like a card which can't derive the public key of an imported EC key. For a `C`
  build this also checks wrong keys and curves, malformed and compressed
  certificates, renewal and deletion.
- `ram1493`, for builds with `APPLET_LOW_TRANSIENT`: counts transient memory as a
  FEITIAN A40CR does, using
  [sizes measured on one](../docs/feitian-a40cr.md#transient-memory), and stops at
  the same 1,493 bytes. It's without full-point key agreement too.
- `ram997`, for those without P-384: the same with 997 bytes. That's as little as
  the JC30M48CR has, but still with the signer sizes of the A40CR.

With limited memory, `test_flash_wear.py` checks that signing, attestation and
ordinary certificates don't write to buffers in flash, which wears out.
Importing RSA keys does, and so does generating them in a build with EC support.

If a change uses a new algorithm, those variants fail until its size is added to
`Ram.java`. Measure it on a card.

## How it works

[JPype](https://jpype.readthedocs.io) runs the applet and jCardSim in Java inside
the Python process, so tests can use Yubico's Python library, or call the
applet's own classes and look at their private fields. `simulator.py` has the
card, and `conftest.py` builds the applet and decides which builds each test runs
on.

`virtual_reader.py` puts one of these cards in a virtual card reader from
[vsmartcard](https://frankmorgner.github.io/vsmartcard/), for `test_tools.py`.
Those tests only run in the container, so they can't use a real reader.

## Without Docker

You need Ant, Ruby, JDK 8 in `JAVA_HOME`, JDK 17 in `SIMULATOR_JAVA_HOME`, and
Python 3.12 with the packages in the `Dockerfile`. Set `JC_SDKS` and
`JCARDSIM_JAR` as it does, then run `pytest` in this directory. This skips
`test_tools.py`.
