PREFIX ?= /usr
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin

.PHONY: all wireguard-go install test clean

all: wireguard-go

wireguard-go:
	go build -o "$@" .

install: wireguard-go
	@install -v -d "$(DESTDIR)$(BINDIR)" && install -v -m 0755 "$<" "$(DESTDIR)$(BINDIR)/wireguard-go"

test:
	go test ./...

clean:
	rm -f wireguard-go
