# Reproducible multi-stage artifact builder for stepvm (Guest Kernel, Firecracker, envd, Workspace)
FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf automake build-essential ca-certificates cmake curl git gperf \
    libclang-dev libtool pkg-config flex bison libelf-dev libssl-dev bc cpio \
    xz-utils dwarves musl-tools e2fsprogs iproute2 nftables python3 python3-pip \
    && git clone --depth 1 --branch v2.6.2 https://github.com/seccomp/libseccomp /tmp/libseccomp \
    && cd /tmp/libseccomp && ./autogen.sh \
    && ./configure --prefix=/usr --libdir="/usr/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)" \
    && make -j"$(nproc)" && make install && ldconfig \
    && rm -rf /tmp/libseccomp /var/lib/apt/lists/*

# Install Rust stable + musl target
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
ENV PATH="/root/.cargo/bin:${PATH}"
RUN rustup target add x86_64-unknown-linux-musl

# Install Go (GOTOOLCHAIN=auto handles exact go.mod version)
RUN curl -fL https://go.dev/dl/go1.23.6.linux-amd64.tar.gz | tar -C /usr/local -xz
ENV PATH="/usr/local/go/bin:${PATH}"
ENV GOTOOLCHAIN=auto

WORKDIR /workspace
COPY . /workspace

CMD ["make", "all"]
