# repo-risk Go image: the Go toolchain plus govulncheck, installed through the Go module
# proxy and verified against the Go checksum database (sum.golang.org).
FROM docker.io/library/golang:1.27-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34
ARG GOVULNCHECK_VERSION=v1.10.0
ENV GOTOOLCHAIN=local GOFLAGS=-mod=mod CGO_ENABLED=0
RUN GOBIN=/usr/local/bin go install golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION} \
 && rm -rf /root/go /root/.cache \
 && useradd -u 65532 -m -d /home/scanner scanner
USER 65532:65532
ENV HOME=/home/scanner GOPATH=/home/scanner/go GOMODCACHE=/gomod GOCACHE=/tmp/gocache
LABEL org.opencontainers.image.title="repo-risk-go" org.opencontainers.image.version="0.2.0"
