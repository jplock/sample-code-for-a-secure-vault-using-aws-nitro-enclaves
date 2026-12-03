# Copyright 2020-2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

# Reproducible builds: everything that ends up in the enclave image (and
# therefore in PCR0) is pinned — base images by digest, source checkouts by
# commit, Alpine packages and cargo tools by exact version, and Rust crates
# by lockfile. Changing any pin changes PCR0.
#
# Alpine only keeps the latest build of each package in a release branch,
# so an exact `apk add pkg=version` pin stops resolving once Alpine ships an
# update. That build failure is intentional: re-pin deliberately (and
# accept the new PCR0) rather than silently drifting.
ARG RUST_IMAGE=public.ecr.aws/docker/library/rust:1.100.1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915
# Must be the same Alpine release as RUST_IMAGE: the enclave binary is
# dynamically linked against that image's musl (ld-musl) and libgcc_s.
ARG ALPINE_IMAGE=public.ecr.aws/docker/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

####################################################################################################
## kmstool-enclave-cli image
##
## based on https://github.com/aws/aws-nitro-enclaves-acm/blob/main/env/enclave/Dockerfile
####################################################################################################
FROM ${RUST_IMAGE} AS kmstool

ARG TARGETPLATFORM
ARG SOURCE_DATE_EPOCH
ENV RUSTFLAGS="-C target-feature=-crt-static"
ENV CMAKE_POLICY_VERSION_MINIMUM=3.5

# Install system dependencies / packages.
# Versions match the Alpine release inside RUST_IMAGE (see header note).
# The toolchain packages (gcc/g++/binutils/libstdc++-dev/cmake/perl/go/
# make/linux-headers) determine the bytes of the statically linked C
# libraries below.
RUN apk --no-cache add \
    p11-kit-server=0.26.2-r0 \
    ca-certificates=20261020-r0 \
    cmake=4.2.3-r0 \
    binutils=2.45.1-r1 \
    g++=15.2.0-r5 \
    gcc=15.2.0-r5 \
    libstdc++-dev=15.2.0-r5 \
    git=2.54.1-r0 \
    go=1.26.11-r0 \
    perl=5.42.3-r0 \
    curl=8.23.0-r0 \
    make=4.4.1-r4 \
    linux-headers=7.0.0-r1 \
    shadow=4.20.4-r0 \
    sudo=1.9.17_p2-r2

RUN ln -s /usr/lib /usr/lib64

WORKDIR /tmp/crt-builder

# Sources are fetched by commit (release tag noted above each). Note that
# aws-nitro-enclaves-sdk-c embeds `git describe` output as VERSION; its tags
# are lightweight, so this resolves to "v0.2.1-unknown" either way (same as
# the previous `git clone -b <tag>`), keeping the build deterministic.

# Build AWS libcrypto
# v1.41.1
RUN git init -q aws-lc \
    && git -C aws-lc fetch -q --depth 1 https://github.com/awslabs/aws-lc.git 1be42a3e16a53c229690ae8215f0de8e2a1a54e7 \
    && git -C aws-lc checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S aws-lc \
    -B aws-lc/build
RUN cmake --build aws-lc/build --parallel $(nproc) --target install

# AWS-S2N
# v1.3.46
RUN git init -q s2n-tls \
    && git -C s2n-tls fetch -q --depth 1 https://github.com/aws/s2n-tls.git e954ee5dc878c5c343d35574e7d07246a1e59314 \
    && git -C s2n-tls checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S s2n-tls \
    -B s2n-tls/build
RUN cmake --build s2n-tls/build --parallel $(nproc) --target install

# AWS-C-COMMON
# v0.8.0
RUN git init -q aws-c-common \
    && git -C aws-c-common fetch -q --depth 1 https://github.com/awslabs/aws-c-common.git be35e65a6c67ae2ffd126516c9783ac1dd2e8910 \
    && git -C aws-c-common checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S aws-c-common \
    -B aws-c-common/build
RUN cmake --build aws-c-common/build --parallel $(nproc) --target install

# AWS-C-SDKUTILS
# v0.1.2
RUN git init -q aws-c-sdkutils \
    && git -C aws-c-sdkutils fetch -q --depth 1 https://github.com/awslabs/aws-c-sdkutils e3c23f4aca31d9e66df25827645f72cbcbfb657a \
    && git -C aws-c-sdkutils checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S aws-c-sdkutils \
    -B aws-c-sdkutils/build
RUN cmake --build aws-c-sdkutils/build --parallel $(nproc) --target install

# AWS-C-CAL
# v0.5.18
RUN git init -q aws-c-cal \
    && git -C aws-c-cal fetch -q --depth 1 https://github.com/awslabs/aws-c-cal.git 1458c70a26877345ca28e333a092096afd410774 \
    && git -C aws-c-cal checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S aws-c-cal \
    -B aws-c-cal/build
RUN cmake --build aws-c-cal/build --parallel $(nproc) --target install

# AWS-C-IO
# v0.11.0
RUN git init -q aws-c-io \
    && git -C aws-c-io fetch -q --depth 1 https://github.com/awslabs/aws-c-io.git 8f4508f5ec7d2949d5545e2b1ddcd1beb47a76a8 \
    && git -C aws-c-io checkout -q FETCH_HEAD
RUN cmake \
    -DUSE_VSOCK=1 \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S aws-c-io \
    -B aws-c-io/build
RUN cmake --build aws-c-io/build --parallel $(nproc) --target install

# AWS-C-COMPRESSION
# v0.2.14
RUN git init -q aws-c-compression \
    && git -C aws-c-compression fetch -q --depth 1 https://github.com/awslabs/aws-c-compression.git 5fab8bc5ab5321d86f6d153b06062419080820ec \
    && git -C aws-c-compression checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S aws-c-compression \
    -B aws-c-compression/build
RUN cmake --build aws-c-compression/build --parallel $(nproc) --target install

# AWS-C-HTTP
# v0.6.19
RUN git init -q aws-c-http \
    && git -C aws-c-http fetch -q --depth 1 https://github.com/awslabs/aws-c-http.git 30230bede737dda19dc5ed2b15bb37b70aeb71e1 \
    && git -C aws-c-http checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S aws-c-http \
    -B aws-c-http/build
RUN cmake --build aws-c-http/build --parallel $(nproc) --target install

# AWS-C-AUTH
# v0.6.15
RUN git init -q aws-c-auth \
    && git -C aws-c-auth fetch -q --depth 1 https://github.com/awslabs/aws-c-auth.git 831fa583b83574db29cbae139b42e0d7a1d1ebb8 \
    && git -C aws-c-auth checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S aws-c-auth \
    -B aws-c-auth/build
RUN cmake --build aws-c-auth/build --parallel $(nproc) --target install

# JSON-C library
# json-c-0.18-20240915
RUN git init -q json-c \
    && git -C json-c fetch -q --depth 1 https://github.com/json-c/json-c.git 41a55cfcedb54d9c1874f2f0eb07b504091d7e37 \
    && git -C json-c checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S json-c \
    -B json-c/build
RUN cmake --build json-c/build --parallel $(nproc) --target install

# NSM LIB
# v0.4.0
RUN git init -q aws-nitro-enclaves-nsm-api \
    && git -C aws-nitro-enclaves-nsm-api fetch -q --depth 1 https://github.com/aws/aws-nitro-enclaves-nsm-api 4b851f3006c6fa98f23dcffb2cba03b39de9b8af \
    && git -C aws-nitro-enclaves-nsm-api checkout -q FETCH_HEAD
RUN rustup target add $TARGETPLATFORM
# nsm-lib's build.rs writes nsm.h to OUT_DIR's 3rd ancestor, which no
# longer resolves to target/<triple>/release under cargo's newer build-dir
# layout. Locate it instead of hard-coding the path; fail if it's missing.
# The upstream repo does not commit a Cargo.lock, so pin its transitive
# crates with one vendored here (regenerate with `cargo generate-lockfile`
# in a checkout of the pinned commit when bumping nsm-api).
COPY enclave/nsm-api.Cargo.lock aws-nitro-enclaves-nsm-api/Cargo.lock
RUN cd aws-nitro-enclaves-nsm-api \
    && PATH="$PATH:/root/.cargo/bin" cargo build --locked --release --target $TARGETPLATFORM --jobs $(nproc) -p nsm-lib \
    && mv target/$TARGETPLATFORM/release/libnsm.so /usr/lib/ \
    && NSM_H="$(find target -name nsm.h -type f -print -quit)" \
    && test -n "$NSM_H" \
    && mv "$NSM_H" /usr/include/

# AWS Nitro Enclaves SDK
# v0.4.3
RUN git init -q aws-nitro-enclaves-sdk-c \
    && git -C aws-nitro-enclaves-sdk-c fetch -q --depth 1 https://github.com/aws/aws-nitro-enclaves-sdk-c 43cf4ad9b39b30eda352567d6151a5f79c60044e \
    && git -C aws-nitro-enclaves-sdk-c checkout -q FETCH_HEAD
RUN cmake \
    -DCMAKE_PREFIX_PATH=/usr \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DBUILD_TESTING=0 \
    -S aws-nitro-enclaves-sdk-c \
    -B aws-nitro-enclaves-sdk-c/build
RUN cmake --build aws-nitro-enclaves-sdk-c/build --parallel $(nproc) --target install

####################################################################################################
## Chef image - based on kmstool to have all libraries available
####################################################################################################
FROM kmstool AS chef
ARG TARGETPLATFORM
ARG SOURCE_DATE_EPOCH

WORKDIR /app
RUN cargo install cargo-chef --version 0.1.78 --locked

####################################################################################################
## Planner image
####################################################################################################
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

####################################################################################################
## Builder image
####################################################################################################
FROM chef AS builder
ARG TARGETPLATFORM

COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --target $TARGETPLATFORM --recipe-path recipe.json -p enclave-vault
COPY . .
RUN cargo build --target $TARGETPLATFORM --release --color never -p enclave-vault

####################################################################################################
## Runtime deps - files copied into the final image, taken from a pinned image (no RUN)
####################################################################################################
# Taken straight from the digest-pinned builder image (no `apk add`) so the
# exact files are fixed by RUST_IMAGE. libgcc_s must come from the same
# toolchain that linked the binary.
FROM ${RUST_IMAGE} AS runtime-deps

####################################################################################################
## Final image - ONLY deterministic COPY and ENV, no RUN commands
####################################################################################################
FROM ${ALPINE_IMAGE} AS runtime
ARG TARGETPLATFORM

COPY --from=runtime-deps /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=runtime-deps /usr/lib/libgcc_s.so.1 /usr/lib/libgcc_s.so.1

# Copy our build
COPY --from=builder /app/target/${TARGETPLATFORM}/release/enclave-vault /app/enclave-vault

# Copy NSM library for attestation
COPY --from=kmstool /usr/lib/libnsm.so /usr/lib/libnsm.so

ENV LD_LIBRARY_PATH="/usr/lib"

CMD ["/app/enclave-vault"]
