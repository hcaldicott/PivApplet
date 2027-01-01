# Everything which the tests need. Build and run it with test/run.sh.
FROM eclipse-temurin:8-jdk-noble AS jdk8

FROM eclipse-temurin:17-jdk-noble

ARG ANT_VERSION=1.10.18
ARG ANT_SHA256=e03e4f4047b51ea0164dfdfa7827dce267b6e033bac1387241731ca037bda7b9
# The same version as .github/workflows/ci.yml
ARG SDKS_COMMIT=b8a59c0e76454a0c8542dc49cd8b442fa6fd100c
ARG JCARDSIM_VERSION=3.0.6.0
ARG JCARDSIM_SHA256=db6de7ffde71651c45d00df7e160771685cec3e14e444bf36b796658d289942f
ARG YUBIKEY_MANAGER_VERSION=5.9.2
# The same as in build.xml, which checks that they're the right files
ARG ANT_JAVACARD_VERSION=26.11.25
ARG CHECKSTYLE_VERSION=9.3

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl gcc git libc6-dev libpcsclite-dev pkg-config \
        python3-dev python3-venv ruby swig xz-utils && \
    rm -rf /var/lib/apt/lists/*
RUN curl -fsSL --retry 5 -o /tmp/ant.tar.xz \
        "https://archive.apache.org/dist/ant/binaries/apache-ant-$ANT_VERSION-bin.tar.xz" && \
    echo "$ANT_SHA256  /tmp/ant.tar.xz" | sha256sum -c && \
    mkdir /opt/ant && tar -xf /tmp/ant.tar.xz -C /opt/ant --strip-components=1 && \
    rm /tmp/ant.tar.xz
RUN python3 -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir \
        "yubikey-manager==$YUBIKEY_MANAGER_VERSION"
RUN git init -q /opt/sdks && cd /opt/sdks && \
    git remote add origin https://github.com/martinpaljak/oracle_javacard_sdks && \
    git sparse-checkout set jc221_kit jc222_kit jc304_kit && \
    git fetch -q --depth 1 --filter=blob:none origin "$SDKS_COMMIT" && \
    git checkout -q FETCH_HEAD && rm -rf .git
RUN curl -fsSL --retry 5 -o /opt/jcardsim.jar \
        "https://repo.maven.apache.org/maven2/com/klinec/jcardsim/$JCARDSIM_VERSION/jcardsim-$JCARDSIM_VERSION.jar" && \
    echo "$JCARDSIM_SHA256  /opt/jcardsim.jar" | sha256sum -c && \
    curl -fsSL --retry 5 -o /opt/ant-javacard.jar \
        "https://github.com/martinpaljak/ant-javacard/releases/download/v$ANT_JAVACARD_VERSION/ant-javacard.jar" && \
    curl -fsSL --retry 5 -o /opt/checkstyle.jar \
        "https://github.com/checkstyle/checkstyle/releases/download/checkstyle-$CHECKSTYLE_VERSION/checkstyle-$CHECKSTYLE_VERSION-all.jar"
COPY --from=jdk8 /opt/java/openjdk /opt/jdk8

ARG PYTEST_VERSION=9.2.0
ARG PYTEST_XDIST_VERSION=3.9.0
ARG JPYPE_VERSION=1.8.1
RUN /opt/venv/bin/pip install --no-cache-dir "pytest==$PYTEST_VERSION" \
        "pytest-xdist==$PYTEST_XDIST_VERSION" "jpype1==$JPYPE_VERSION"

# A virtual card reader for test_tools.py, and the tools. Ubuntu's own
# yubico-piv-tool is too old to sign certificates, and it doesn't have pivy.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libbsd0 libssl3t64 pcscd vsmartcard-vpcd zlib1g && \
    rm -rf /var/lib/apt/lists/*
ARG YUBICO_PIV_TOOL_VERSION=2.7.3
ARG YUBICO_PIV_TOOL_SHA256=fcb25c42f54298ece8b20684fb3c581ed9195a162cbc55180a4161501be93181
ARG PIVY_VERSION=0.12.1
ARG PIVY_SHA256=89c9a118cc9e448f448810c77141bb5f86f53e039bc922b07f06e64581a11aaa
RUN build="check cmake g++ gengetopt help2man libbsd-dev libedit-dev libssl-dev make zlib1g-dev" && \
    apt-get update && apt-get install -y --no-install-recommends $build && \
    mkdir /tmp/yubico /tmp/pivy && cd /tmp && \
    curl -fsSL --retry 5 -o yubico.tar.gz \
        "https://developers.yubico.com/yubico-piv-tool/Releases/yubico-piv-tool-$YUBICO_PIV_TOOL_VERSION.tar.gz" && \
    curl -fsSL --retry 5 -o pivy.tar.gz \
        "https://github.com/arekinath/pivy/releases/download/v$PIVY_VERSION/pivy-$PIVY_VERSION.tar.gz" && \
    echo "$YUBICO_PIV_TOOL_SHA256  yubico.tar.gz" | sha256sum -c && \
    echo "$PIVY_SHA256  pivy.tar.gz" | sha256sum -c && \
    tar -xf yubico.tar.gz -C yubico --strip-components=1 && \
    tar -xf pivy.tar.gz -C pivy --strip-components=1 && \
    cmake -S yubico -B yubico/build -DCMAKE_BUILD_TYPE=Release && \
    make -C yubico/build -j"$(nproc)" install && ldconfig && \
    make -C pivy -j"$(nproc)" pivy-tool && \
    install -s pivy/pivy-tool /usr/local/bin/ && \
    rm -rf /tmp/* && apt-get purge -y --auto-remove $build && \
    rm -rf /var/lib/apt/lists/* && \
    yubico-piv-tool --version && ! ldd /usr/local/bin/pivy-tool | grep "not found"

# Ant builds with JDK 8, and the simulator runs on JDK 17. Changing directory
# lets pytest find its configuration.
ENV PATH=/opt/ant/bin:$PATH JAVA_HOME=/opt/jdk8 SIMULATOR_JAVA_HOME=/opt/java/openjdk \
    JC_SDKS=/opt/sdks JCARDSIM_JAR=/opt/jcardsim.jar ANT_JAVACARD_JAR=/opt/ant-javacard.jar \
    CHECKSTYLE_JAR=/opt/checkstyle.jar PYTHONDONTWRITEBYTECODE=1 PIVAPPLET_TEST_CONTAINER=1
WORKDIR /src/test
ENTRYPOINT ["/opt/venv/bin/python", "-m", "pytest"]
