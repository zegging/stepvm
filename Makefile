SHELL := /bin/bash
CARGO ?= $(shell command -v cargo 2>/dev/null || echo $(HOME)/.cargo/bin/cargo)

.PHONY: all build-all check test test-unit clippy upstreams kernel firecracker envd artifacts fuzz bench clean-net

all: check artifacts

build-all: all

upstreams:
	chmod +x build/scripts/*.sh
	./build/scripts/fetch_upstreams.sh

check:
	$(CARGO) check --workspace --all-targets

clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

test:
	$(CARGO) test --workspace

test-unit: test

kernel: upstreams
	./build/scripts/build_kernel.sh

envd: upstreams
	./build/scripts/build_envd.sh

firecracker: upstreams
	./build/scripts/build_firecracker.sh

artifacts: kernel envd firecracker
	$(CARGO) build --workspace --release
	mkdir -p dist
	gcc -static -O2 -Wall -Wextra build/scripts/guest_init.c -o dist/stepvm-init
	cp -f target/release/step-daemon target/release/stepvm target/release/step-fuzz dist/

fuzz: artifacts
	./target/release/step-fuzz

bench: artifacts
	python3 bench/run_v1_v4.py
	python3 bench/plot_results.py

clean-net:
	chmod +x build/scripts/clean_net.sh
	./build/scripts/clean_net.sh
