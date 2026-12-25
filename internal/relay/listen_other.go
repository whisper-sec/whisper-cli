// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

//go:build !linux

package relay

import (
	"context"
	"fmt"
	"net"
)

// listenV6 opens the site's IPv6 socket. Only Linux has IPV6_FREEBIND; elsewhere the /96 must already be
// routed to the host, which is how a relay is installed anyway.
func listenV6(ctx context.Context, port uint16) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, "udp6", fmt.Sprintf("[::]:%d", port))
}
