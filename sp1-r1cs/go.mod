module github.com/x10xchange/bls12-381-nitro-ceremony/sp1-r1cs

go 1.26

require (
	github.com/consensys/gnark v0.16.5
	github.com/consensys/gnark-crypto v0.22.1-0.20261109214502-1b28c4e97311
	github.com/succinctlabs/sp1-recursion-gnark v0.0.0
)

replace github.com/succinctlabs/sp1-recursion-gnark => ../sp1/crates/recursion/gnark-ffi/go
