# Build covclaimd from master so the regtest stack matches the VHTLC
# claim packet the e2e test seals.
FROM golang:1.27.4 AS builder

ARG TARGETOS
ARG TARGETARCH
ARG COVCLAIMD_VERSION=master

ENV GOTOOLCHAIN=local

WORKDIR /app

RUN git clone --branch ${COVCLAIMD_VERSION} --single-branch https://github.com/arkade-os/covclaimd.git

RUN cd covclaimd && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -o /app/bin/covclaimd ./cmd/covclaimd

FROM alpine:3.20

RUN apk update && apk upgrade

WORKDIR /app

COPY --from=builder /app/bin/covclaimd /app/

ENV PATH="/app:${PATH}"

EXPOSE 7070 7071

ENTRYPOINT ["covclaimd"]
