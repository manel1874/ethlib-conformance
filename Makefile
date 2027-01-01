PYTHON ?= python3
GRADLE ?= gradle
REPEAT ?= 1
PEERS ?= go rust
REPORT ?= report.json

SCRIPT_PEERS := python zig dotnet cpp elixir needlefish leanp2p kotlin asm-libp2p sidewinder libp2p-rs blood
SCRIPT_BUILDS := $(addprefix build-,$(SCRIPT_PEERS))

.PHONY: $(SCRIPT_BUILDS)
.PHONY: test transport build check-proof oracle build-go build-rust build-c build-nim build-jvm build-js build-swift build-swift-legacy

test: build check-proof
	$(PYTHON) -m unittest -v
	$(PYTHON) run.py --peers $(PEERS) --repeat $(REPEAT)

transport: build check-proof
	$(PYTHON) transport.py --peers $(PEERS) --repeat $(REPEAT) --report $(REPORT)

build: oracle $(addprefix build-,$(PEERS))

.PHONY: build-all
build-all:
	$(MAKE) build PEERS="$$($(PYTHON) -c 'import run; print(*run.ALL_PEERS)')"

oracle:
	$(PYTHON) prepare.py
	lake build --wfail

check-proof: oracle
	lake env lean Check.lean

build-go:
	$(PYTHON) go/build.py

build-rust:
	$(PYTHON) rust/build.py

build-c:
	./c/build.sh

build-nim:
	$(PYTHON) nim/build.py

build-jvm:
	$(GRADLE) -p jvm installDist

build-js:
	cd js && npm ci --no-fund --no-audit --ignore-scripts

$(SCRIPT_BUILDS):
	./$(@:build-%=%)/build.sh

build-swift build-swift-legacy:
	./swift/build.sh $(@:build-%=%)

.PHONY: build-direct build-observers direct-summary

build-observers: build-dotnet build-zig
	$(PYTHON) direct/build.py

build-direct: build-observers build-go build-rust build-nim build-jvm build-js build-python build-swift

direct-summary:
	@echo "Before the .NET and Zig low-s fixes"
	$(PYTHON) direct.py --summarize results/noise-direct.csv
	@echo "After the .NET and Zig low-s fixes"
	$(PYTHON) direct.py --summarize results/low-s/noise-direct.csv
