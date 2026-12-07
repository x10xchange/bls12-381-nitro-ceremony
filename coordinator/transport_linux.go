//go:build linux

package main

import (
	"fmt"
	"net"

	"github.com/mdlayher/vsock"
)

func dialEnclave(tcpAddr string, cid, port uint32) (net.Conn, error) {
	if tcpAddr != "" {
		return net.Dial("tcp", tcpAddr)
	}
	if cid == 0 {
		return nil, fmt.Errorf("either --cid (Nitro Enclave CID) or --tcp (devmode only) must be specified")
	}
	return vsock.Dial(cid, port, nil)
}
