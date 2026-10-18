VERSION=0.0.10
LDFLAGS=-ldflags "-w -s -X main.version=${VERSION} "

all: isius

.PHONY: isius

isius:
	go build $(LDFLAGS) -o isius .

.PHONY: linux

linux:
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o isius .

check:
	go test ./...

fmt:
	go fmt ./...

lint:
	go vet ./...
	golangci-lint run ./...

tag:
	git tag v${VERSION}
	git push origin v${VERSION}
	git push origin main

clean:
	rm -f isius
