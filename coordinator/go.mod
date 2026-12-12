module github.com/x10xchange/bls12-381-nitro-ceremony/coordinator

go 1.26.8

require (
	github.com/consensys/gnark v0.16.5
	github.com/consensys/gnark-crypto v0.22.1-0.20261109214502-1b28c4e97311
	github.com/mdlayher/vsock v1.2.1
	github.com/x10xchange/bls12-381-nitro-ceremony/enclave v0.0.0
	golang.org/x/crypto v0.57.0
)

require (
	github.com/bits-and-blooms/bitset v1.25.0 // indirect
	github.com/blang/semver/v4 v4.0.0 // indirect
	github.com/fxamacker/cbor/v2 v2.9.2 // indirect
	github.com/google/pprof v0.0.0-20260802141513-ef3492d7dac3 // indirect
	github.com/hf/nitrite v0.0.0-20241225144000-c2d5d3c4f303 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/mdlayher/socket v0.4.1 // indirect
	github.com/ronanh/intcomp v1.1.1 // indirect
	github.com/rs/zerolog v1.35.1 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)

replace github.com/x10xchange/bls12-381-nitro-ceremony/enclave => ../enclave
