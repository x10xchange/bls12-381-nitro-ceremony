# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# Reproducible AWS Nitro Enclave image for the x10 BLS12-381 Groth16 or KZG ceremony.
# Anyone can rebuild this image from public source and reproduce the exact PCR0
# measurement reported in AWS Nitro attestation documents.

FROM golang@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS builder

WORKDIR /src

# Pin deterministic environment.
ENV GOTOOLCHAIN=local CGO_ENABLED=0 \
    GOOS=linux \
    GOARCH=amd64 \
    GOFLAGS="-trimpath -buildvcs=false" \
    SOURCE_DATE_EPOCH=0

COPY go.mod go.sum ./
RUN go mod download

COPY protocol ./protocol
COPY kzgchain ./kzgchain
COPY *.go ./

# Production Nitro build: NO `devmode` tag, static binary, stripped & reproducible.
RUN go build -mod=readonly \
    -trimpath \
    -buildvcs=false \
    -ldflags="-s -w -buildid=" \
    -o /out/enclave-contributor \
    .

# Normalize binary mtime for deterministic OCI layer & EIF hashing.
RUN touch -d '@0' /out/enclave-contributor && chmod 0555 /out/enclave-contributor

FROM scratch

COPY --from=builder /out/enclave-contributor /enclave-contributor

ENTRYPOINT ["/enclave-contributor", "-port=5000", "-oneshot=true"]
