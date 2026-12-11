.PHONY: build build-armv6 test vet install install-prebuilt clean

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

install: build
	sudo ./deploy/install-service.sh

# Install an already-built binary (for example, an ARMv6 cross-build).
install-prebuilt:
	sudo ./deploy/install-service.sh

clean:
	rm -rf build
