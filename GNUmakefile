VERSION ?= 0.1.0
COMMIT := $(shell git rev-parse HEAD)

all: package package-diald stage-diald-freebsd-riscv64

freebsd: stage-diald-freebsd-riscv64

.PHONY: package package-diald freebsd

package:
	rm -rf dist
	mkdir -p dist/linux-amd64

	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build -trimpath \
		-ldflags "-s -w -X main.version=$(VERSION) -X main.gitCommit=$(COMMIT)" \
		-o dist/linux-amd64/longsocksd ./cmd/longsocksd

	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build -trimpath \
		-ldflags "-s -w -X main.version=$(VERSION) -X main.gitCommit=$(COMMIT)" \
		-o dist/linux-amd64/longsocks ./cmd/longsocks

	VERSION=$(VERSION) nfpm pkg \
		--packager deb \
		--config packaging/nfpm-longsocksd.yaml \
		--target dist/linux-amd64/

package-diald:
	mkdir -p dist/linux-amd64
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
		-trimpath \
		-ldflags "-s -w -X main.version=$(VERSION) -X main.gitCommit=$(COMMIT)" \
		-o dist/linux-amd64/diald ./cmd/diald
	VERSION=$(VERSION) nfpm pkg \
		--packager deb \
		--config packaging/nfpm-diald.yaml \
		--target dist/linux-amd64/

FREEBSD_STAGE := dist/freebsd-riscv64/stage

diald-freebsd-riscv64:
	rm -rf dist/freebsd-riscv64
	mkdir -p dist/freebsd-riscv64
	CGO_ENABLED=0 GOOS=freebsd GOARCH=riscv64 go build \
		-trimpath \
		-ldflags "-s -w -X main.version=$(VERSION) -X main.gitCommit=$(COMMIT)" \
		-o dist/freebsd-riscv64/diald \
		./cmd/diald

stage-diald-freebsd-riscv64: diald-freebsd-riscv64
	rm -rf $(FREEBSD_STAGE)
	mkdir -p $(FREEBSD_STAGE)/fs/usr/local/sbin
	mkdir -p $(FREEBSD_STAGE)/fs/usr/local/etc/rc.d

	install -m 0555 dist/freebsd-riscv64/diald \
		$(FREEBSD_STAGE)/fs/usr/local/sbin/diald
	install -m 0555 packaging/freebsd/diald.rc \
		$(FREEBSD_STAGE)/fs/usr/local/etc/rc.d/diald

	mkdir -p $(FREEBSD_STAGE)/meta
	mkdir -p $(FREEBSD_STAGE)/meta.in

	sed -e "s/@VERSION@/${VERSION}/g" packaging/freebsd/meta/+MANIFEST.in > $(FREEBSD_STAGE)/meta.in/+MANIFEST.in
	install -m 0644 packaging/freebsd/meta/pkg-post-install $(FREEBSD_STAGE)/meta
	install -m 0644 packaging/freebsd/pkg-plist $(FREEBSD_STAGE)
	install -m 0555 packaging/freebsd/build-package.sh $(FREEBSD_STAGE)

	COPYFILE_DISABLE=1 tar --no-xattrs -czf \
		dist/freebsd-riscv64/stage.tar.gz \
		-C $(FREEBSD_STAGE) .
