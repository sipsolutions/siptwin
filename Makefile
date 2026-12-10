BIN := cmd/bin/siptwin

.PHONY: build test check golden examples clean

build:
	go build -o $(BIN) ./cmd/siptwin

test:
	go test ./...

check:
	go vet ./...
	gofmt -l . | (! grep .)
	gosec -quiet ./...
	go test -race -count=1 ./...

golden:
	go test ./internal/gen -run TestGolden -update

examples: build
	$(BIN) run examples/*.lua

clean:
	rm -rf cmd/bin
