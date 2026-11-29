# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Development and CI image for tessera-fw.
#
# Holds the tools only. The nRF Connect SDK sources stay in the west workspace (deps/), so the
# image does not change when west.yml changes. Built from the repository root:
#
#   docker build -f .devcontainer/Dockerfile -t ghcr.io/antoniomr/tessera-fw-dev:local .
#
# Tag scheme: <NCS version>-<image revision>, for example v3.4.1-1. Bump IMAGE_REVISION on every
# change to this directory and reset it to 1 when NCS is updated.
#
# See docs/dev_environment_setup.md.

# Official NCS toolchain image (Ubuntu 24.04, toolchain bundle, J-Link package), pinned by digest.
# Its bash sessions load the toolchain environment through BASH_ENV.
FROM ghcr.io/nrfconnect/sdk-nrf-toolchain:v3.4.1@sha256:45b97cad97a9967c52d77d1d1a0f7dd8fe027edd17c05c3eda2eeadc23729418

ARG NCS_VERSION=v3.4.1
ARG IMAGE_REVISION=8
ARG RENODE_VERSION=1.17.0
ARG RENODE_SHA256=4ba7c68b59e2447f188ef4b4b112fcccd2802582c460beedceb63b84e5605a5f
ARG DOXYGEN_VERSION=1.15.0
ARG DOXYGEN_SHA256=0ec2e5b2c3cd82b7106d19cb42d8466450730b8cb7a9e85af712be38bf4523a1

LABEL org.opencontainers.image.source=https://github.com/AntonioMR/tessera-fw
LABEL org.opencontainers.image.description="tessera-fw development and CI image"
LABEL org.opencontainers.image.version=${NCS_VERSION}-${IMAGE_REVISION}

# System steps run without the toolchain environment: its Perl and libraries break the package
# maintainer scripts.
SHELL ["/usr/bin/env", "-u", "BASH_ENV", "/bin/bash", "-c"]

# System packages:
# - g++-multilib: native_sim C++ builds (the base image only has gcc-multilib)
# - make: native_sim builds its native simulator runner with make (not in the toolchain bundle)
# - pcscd, libccid, pcsc-tools: host smart-card stack for the USB/IP CCID tests
# - fido2-tools: the command-line FIDO2 client of libfido2 (fido2-token, fido2-cred,
#   fido2-assert), for the USB/IP security key tests
# - python3-venv, python3-dev: system Python for the test tools virtual environment
# - swig, libpcsclite-dev: build dependencies of pyscard, which has no Linux wheel
# - linux-tools-generic: usbip user-space tool
# - iproute2: the TAP interface of the native_sim network for the USB/IP tests
# - kmod: CI loads the vhci-hcd module of the runner kernel for the USB/IP tests
# - sudo: the developer user starts pcscd and attaches USB/IP devices
# - clang, clang-tidy, cppcheck: analyzers run by CodeChecker for the static analysis
# - graphviz: dot, which draws the diagrams of the API documentation for Doxygen
RUN apt-get update \
    && apt-get install --no-install-recommends -y \
        g++-multilib \
        make \
        pcscd libccid pcsc-tools \
        fido2-tools \
        python3-venv python3-dev \
        swig libpcsclite-dev \
        linux-tools-generic \
        iproute2 \
        kmod \
        sudo \
        clang clang-tidy cppcheck \
        graphviz \
    && rm -rf /var/lib/apt/lists/*

# libccid binds only the readers listed by USB vendor and product ID in its Info.plist. The badge
# uses the pid.codes test IDs 1209:0001, which no libccid release lists: they are added here, as
# on a development host, until a libccid release carries the product ID of the badge.
COPY .devcontainer/add_libccid_reader.py /tmp/
RUN /usr/bin/python3 /tmp/add_libccid_reader.py \
        /usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist 0x1209 0x0001 "Tessera Badge" \
    && rm /tmp/add_libccid_reader.py

# The usbip wrapper in /usr/bin selects the tools of the running kernel, which is the host kernel
# inside a container. The user-space tool does not depend on the kernel version, so link it directly.
RUN usbip_binary="$(find /usr/lib -path '/usr/lib/linux-tools-*/usbip' -type f | head -n 1)" \
    && test -n "${usbip_binary}" \
    && ln -sf "${usbip_binary}" /usr/local/bin/usbip \
    && usbip version

# J-Link, accepting the SEGGER license at build time (the base image would otherwise ask at the
# first interactive shell, and install it as root at run time). Its post-installation script
# reloads the udev rules, which fails without a udev daemon, so udevadm is replaced by a no-op
# during the installation. The rules are still installed; inside a container the host udev
# controls access to the probe anyway.
RUN udevadm_binary="$(command -v udevadm)" \
    && mv "${udevadm_binary}" "${udevadm_binary}.real" \
    && ln -s /bin/true "${udevadm_binary}" \
    && ACCEPT_JLINK_LICENSE=1 /jlink/install.sh \
    && rm "${udevadm_binary}" \
    && mv "${udevadm_binary}.real" "${udevadm_binary}" \
    && rm -f /jlink/JLink_Linux.deb \
    && touch /jlink/license_processed \
    && test -x /usr/bin/JLinkExe

# Renode, portable package (bundles its .NET runtime).
RUN wget -q -O /tmp/renode.tar.gz \
        "https://github.com/renode/renode/releases/download/v${RENODE_VERSION}/renode-${RENODE_VERSION}.linux-portable.tar.gz" \
    && echo "${RENODE_SHA256}  /tmp/renode.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/renode \
    && tar -xzf /tmp/renode.tar.gz -C /opt/renode --strip-components=1 \
    && rm /tmp/renode.tar.gz \
    && ln -s /opt/renode/renode /usr/local/bin/renode

# Test tools virtual environment (/opt/venvs/test), built on the system Python. The toolchain
# Python is left untouched: Renode and smpmgr pin versions that conflict with the packages NCS
# ships (cbor2, pyelftools, psutil, pytest). The environment is not put on the PATH, because CMake
# would then pick its python3 for the firmware build. Only these commands are exposed:
# - test-python: its interpreter, for the tessera-fw scripts and host tests
# - robot, smpmgr: its entry points (pre-commit below)
# - renode-test: Renode's launcher, which runs the python3 found on the PATH
COPY scripts/requirements-coverage.txt scripts/requirements-traceability.txt /tmp/requirements/
COPY .devcontainer/requirements-image.txt .devcontainer/requirements-static-analysis.txt \
    /tmp/requirements/
RUN /usr/bin/python3 -m venv /opt/venvs/test \
    && /opt/venvs/test/bin/pip install --no-cache-dir \
        -r /opt/renode/tests/requirements.txt \
        -r /tmp/requirements/requirements-coverage.txt \
        -r /tmp/requirements/requirements-traceability.txt \
        -r /tmp/requirements/requirements-image.txt \
    && /opt/venvs/test/bin/pip check \
    && printf '#!/bin/sh\nunset PYTHONPATH PYTHONHOME\nexec /opt/venvs/test/bin/python "$@"\n' \
        > /usr/local/bin/test-python \
    && for command in robot smpmgr; do \
        printf '#!/bin/sh\nunset PYTHONPATH PYTHONHOME\nexec /opt/venvs/test/bin/%s "$@"\n' "${command}" \
            > "/usr/local/bin/${command}"; \
    done \
    && printf '#!/bin/sh\nunset PYTHONPATH PYTHONHOME\nPATH=/opt/venvs/test/bin:$PATH exec /opt/renode/renode-test "$@"\n' \
        > /usr/local/bin/renode-test \
    && chmod 0755 /usr/local/bin/test-python /usr/local/bin/robot /usr/local/bin/smpmgr \
        /usr/local/bin/renode-test

# without-toolchain-environment runs a command with the system tools first on the PATH and without
# the variables of the toolchain environment, which break the system Python (sqlite3 against the
# toolchain libraries), Perl and git. Used by tools that run system programs: pre-commit (its hooks
# use git and perl), CodeChecker (clang, clang-tidy, cppcheck) and Doxygen (dot).
RUN printf '%s\n' '#!/bin/sh' \
        'exec env -u LD_LIBRARY_PATH -u PYTHONPATH -u PYTHONHOME -u PERL5LIB -u PERLLIB \' \
        '    -u GIT_EXEC_PATH -u GIT_TEMPLATE_DIR -u TCL_LIBRARY -u TK_LIBRARY \' \
        '    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}" "$@"' \
        > /usr/local/bin/without-toolchain-environment \
    && printf '#!/bin/sh\nexec without-toolchain-environment /opt/venvs/test/bin/pre-commit "$@"\n' \
        > /usr/local/bin/pre-commit \
    && chmod 0755 /usr/local/bin/without-toolchain-environment /usr/local/bin/pre-commit

# Static analysis environment (/opt/venvs/static-analysis): CodeChecker, which the Zephyr SCA
# integration finds on the PATH as CodeChecker. It has its own environment because its pinned
# dependencies are unrelated to the test tools. It runs the clang, clang-tidy and cppcheck above.
RUN /usr/bin/python3 -m venv /opt/venvs/static-analysis \
    && /opt/venvs/static-analysis/bin/pip install --no-cache-dir \
        -r /tmp/requirements/requirements-static-analysis.txt \
    && /opt/venvs/static-analysis/bin/pip check \
    && rm -rf /tmp/requirements \
    && printf '#!/bin/sh\nexec without-toolchain-environment /opt/venvs/static-analysis/bin/CodeChecker "$@"\n' \
        > /usr/local/bin/CodeChecker \
    && chmod 0755 /usr/local/bin/CodeChecker

# Doxygen for the API documentation, official binary release: the version the Zephyr
# documentation of this NCS release uses. The Ubuntu package is older and gives other warnings.
# Only the binary and its license are kept. It runs without the toolchain environment, otherwise
# the dot it starts loads libraries of the toolchain bundle (expat, X11) instead of the system ones.
RUN wget -q -O /tmp/doxygen.tar.gz \
        "https://github.com/doxygen/doxygen/releases/download/Release_${DOXYGEN_VERSION//./_}/doxygen-${DOXYGEN_VERSION}.linux.bin.tar.gz" \
    && echo "${DOXYGEN_SHA256}  /tmp/doxygen.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/doxygen \
    && tar -xzf /tmp/doxygen.tar.gz -C /opt/doxygen --strip-components=1 \
        "doxygen-${DOXYGEN_VERSION}/bin/doxygen" "doxygen-${DOXYGEN_VERSION}/LICENSE" \
    && rm /tmp/doxygen.tar.gz \
    && printf '#!/bin/sh\nexec without-toolchain-environment /opt/doxygen/bin/doxygen "$@"\n' \
        > /usr/local/bin/doxygen \
    && chmod 0755 /usr/local/bin/doxygen

# Load the toolchain environment in interactive shells too. The base image only does it for
# non-interactive shells (BASH_ENV) and for its own entry point.
RUN sed -i '1i [ -f "${BASH_ENV}" ] && . "${BASH_ENV}"' /etc/bash.bashrc

# Non-root user for the dev container. VS Code remaps its UID and GID to the host user's.
# CI jobs keep running as root (the default user of the image).
RUN userdel --remove ubuntu \
    && useradd --create-home --shell /bin/bash --uid 1000 --user-group developer \
    && echo 'developer ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/developer \
    && chmod 0440 /etc/sudoers.d/developer

# The remaining steps run with the toolchain environment (git) on the PATH.
SHELL ["/bin/bash", "-c"]

# Repositories are bind-mounted from the host or checked out by CI with another owner. Applied to
# every git on the PATH (the system one and the toolchain one, if the bundle ships its own).
RUN for git_binary in $(type -ap git | sort -u); do \
        "${git_binary}" config --system --add safe.directory '*'; \
    done
