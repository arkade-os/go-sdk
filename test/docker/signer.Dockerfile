# First stage: build the arkd-signer binary
FROM golang:1.27.4 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG ARKD_VERSION=master

WORKDIR /app

RUN git clone --branch ${ARKD_VERSION} --single-branch https://github.com/arkade-os/arkd.git

RUN cd arkd && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -o /app/bin/arkd-signer ./cmd/arkd-signer

# Second stage: minimal runtime image
FROM alpine:3.20

RUN apk update && apk upgrade

WORKDIR /app

COPY --from=builder /app/bin/arkd-signer /app/

ENV PATH="/app:${PATH}"

EXPOSE 6061

ENTRYPOINT [ "arkd-signer" ]
