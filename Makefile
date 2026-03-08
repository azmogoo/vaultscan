.PHONY: build test lint clean

build:
	go build -o bin/vaultscan ./cmd/vaultscan

test:
	go test ./...

lint:
	go vet ./...

clean:
	rm -rf bin/
