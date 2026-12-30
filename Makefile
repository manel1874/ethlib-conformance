PYTHON ?= python3
REPEAT ?= 1

.PHONY: test build check-proof

test: build check-proof
	$(PYTHON) -m unittest -v
	$(PYTHON) run.py --repeat $(REPEAT)

build:
	$(PYTHON) prepare.py
	lake build --wfail
	cd go && go build -mod=readonly -o go-peer .
	cargo build --locked --manifest-path rust/Cargo.toml

check-proof: build
	lake env lean Check.lean
