.PHONY: build build-armv6 test race vet fmt fmt-check cover bench fuzz check install install-prebuilt clean

BINARY := build/trufflerr

build:
	mkdir -p build
	go build -trimpath -o $(BINARY) ./cmd/trufflerr

build-armv6:
	mkdir -p build
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=6 go build -trimpath -ldflags="-s -w" -o build/trufflerr ./cmd/trufflerr

test:
	go test ./...

vet:
	go vet ./...

race:
	go test -race -count=1 ./...

fmt:
	gofmt -w ./cmd ./internal ./tools

fmt-check:
	@test -z "$$(gofmt -l ./cmd ./internal ./tools)" || (gofmt -l ./cmd ./internal ./tools; exit 1)

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

bench:
	go test ./internal/app -run '^$$' -bench . -benchmem

# FUZZTIME=30s make fuzz
FUZZTIME ?= 15s
fuzz:
	for t in FuzzPcapngReader FuzzDecodeEthernet FuzzDecodeWiFi FuzzBeaconIEs FuzzRadiotap; do \
		go test ./internal/app -run '^$$' -fuzz "^$$t$$" -fuzztime $(FUZZTIME) || exit 1; \
	done

# Everything CI runs, locally.
check: fmt-check vet race build-armv6

install: build
	sudo sh ./deploy/install-service.sh

# Install an already-built binary (for example, an ARMv6 cross-build).
install-prebuilt:
	sudo sh ./deploy/install-service.sh

clean:
	rm -rf build
