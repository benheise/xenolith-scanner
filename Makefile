# xenolith-scan build helpers. The binary embeds pinned copies of three files:
#   internal/fingerprint/pack.yaml           copy of catalog/fingerprints.yaml (this repo; `make sync`)
#   internal/watchlist/watchlist.min.json    from Xenolith's catalog/components.yaml (`make snapshots`)
#   internal/registry/products.min.json      from Xenolith's docs/data/products.json (`make snapshots`)
# `make snapshots` needs a checkout of benheise/Xenolith (XENOLITH, default ../xenolith);
# building and testing do not.

BIN      ?= xenolith-scan
VERSION  ?= $(shell git describe --tags --match 'v*' --always 2>/dev/null)
LDFLAGS   = -s -w -X main.Version=$(VERSION)
XENOLITH ?= ../xenolith

.PHONY: build sync snapshots test vet release-snapshot clean

build: sync
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/xenolith-scan

sync:
	cp catalog/fingerprints.yaml internal/fingerprint/pack.yaml

snapshots:
	python3 tools/export_watchlist.py --xenolith $(XENOLITH)
	@if [ -f $(XENOLITH)/docs/data/products.json ]; then python3 tools/export_registry.py --xenolith $(XENOLITH); \
	  else echo "skipping the product registry: $(XENOLITH)/docs/data/products.json not found (run python -m xenolith build there)"; fi

test: sync
	go test ./...

vet:
	go vet ./...

release-snapshot:
	goreleaser release --snapshot --clean --skip=publish,sign

clean:
	rm -f $(BIN)
	rm -rf dist
