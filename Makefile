K ?= $(if $(wildcard /Volumes/GXF-Q-8T/kense/kcl/build/k),/Volumes/GXF-Q-8T/kense/kcl/build/k,k)
JAVA_BIN ?= /opt/homebrew/opt/openjdk/bin
TLA_SKILL ?= /Users/roylin/.gemini/config/plugins/dmoka-skills/skills/model-check-design

.PHONY: lock audit test build bench e2e e2e-cluster e2e-coverage verify all clean

lock:
	$(K) lock

audit:
	$(K) audit

test:
	$(K) test --locked

build:
	@mkdir -p build
	$(K) build main.k -O2 -o build/kmq
	$(K) build bench_tcp.k -O2 -o build/kmq-bench

bench: build
	bash tests/bench_vs_iggy.sh

e2e: build
	bash tests/run_live_kmq_e2e.sh
	bash tests/run_cluster_e2e.sh
	bash tests/run_full_coverage_e2e.sh

e2e-cluster: build
	bash tests/run_cluster_e2e.sh

e2e-coverage: build
	bash tests/run_full_coverage_e2e.sh

verify:
	PATH="$(JAVA_BIN):$$PATH" DMOKA_TLA_SCRIPTS="$(TLA_SKILL)/scripts" bash tests/verify_tla.sh

all: lock audit test build e2e verify

clean:
	rm -rf build local_data kmq-data *.db *.db-wal *.db-shm
