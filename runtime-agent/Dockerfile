ARG GO_IMAGE=golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd
FROM ${GO_IMAGE} AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -buildvcs=false \
    -ldflags="-s -w" \
    -o /out/agent \
    ./cmd/agent

FROM scratch AS runtime
ARG GO_IMAGE
LABEL org.opencontainers.image.base.name="scratch" \
      org.opencontainers.image.build.base.name="${GO_IMAGE}"
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/agent /agent
USER 65532:65532
EXPOSE 8400 8401
ENTRYPOINT ["/agent"]
