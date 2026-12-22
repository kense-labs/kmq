K ?= k
JAVA_BIN ?= /opt/homebrew/opt/openjdk/bin
export TLA2TOOLS_JAR ?= $(firstword $(wildcard .tools/tla2tools.jar ../kact/build/tla2tools.jar))
TLA_SKILL ?= $(HOME)/.gemini/config/plugins/dmoka-skills/skills/model-check-design

.PHONY: lock audit audit-architecture test build bench bench-live e2e e2e-cluster e2e-coverage verify verify-recovery verify-ci all clean

lock:
	$(K) lock

audit:
	$(K) audit

audit-architecture:
	$(K) test tests/test_architecture.k --offline --locked --require-tests -v

test:
	$(K) test --offline --locked --require-tests

build:
	@mkdir -p build
	$(K) build --offline --locked main.k -O2 -o build/kmq
	$(K) build --offline --locked bench_tcp.k -O2 -o build/kmq-bench

bench: build
	bash tests/bench_vs_iggy.sh

bench-live: build
	python3 -B tests/run_benchmark_e2e.py

e2e: build bench-live
	bash tests/run_live_kmq_e2e.sh
	bash tests/run_cluster_e2e.sh
	bash tests/run_full_coverage_e2e.sh
	python3 tests/run_recovery_e2e.py
	python3 tests/run_transport_e2e.py

e2e-cluster: build
	bash tests/run_cluster_e2e.sh

e2e-coverage: build
	bash tests/run_full_coverage_e2e.sh

verify-recovery:
	PATH="$(JAVA_BIN):$$PATH" python3 tests/verify_recovery.py

verify-ci: verify-recovery
	PATH="$(JAVA_BIN):$$PATH" PYTHONDONTWRITEBYTECODE=1 bash tests/verify_tla.sh ci

verify: verify-recovery
	PATH="$(JAVA_BIN):$$PATH" DMOKA_TLA_SCRIPTS="$(TLA_SKILL)/scripts" bash tests/verify_tla.sh

all: audit test build e2e verify

clean:
	rm -rf build
