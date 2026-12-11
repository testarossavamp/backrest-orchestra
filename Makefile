.PHONY: test build dev linux

test:
	go test -race ./...
	go vet ./...

build:
	go build -trimpath -o bin/orchestra-portal ./cmd/portal
	go build -trimpath -o bin/orchestra-agent ./cmd/agent

linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/orchestra-agent-linux-amd64 ./cmd/agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/orchestra-agent-linux-arm64 ./cmd/agent

dev:
	DEV_MODE=true LISTEN_ADDR=127.0.0.1:8080 PUBLIC_URL=http://127.0.0.1:8080 go run ./cmd/portal
