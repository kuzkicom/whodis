// Package privacy classifies endpoints for display in previews and exports.
package privacy

import (
	"net/netip"
	"strings"
)

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// PrivateOrLocalHost includes single-label hosts, local suffixes and shared IPv4 space.
func PrivateOrLocalHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if withoutZone, _, found := strings.Cut(host, "%"); found {
		host = withoutZone
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return privateIP(address.Unmap())
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{"localhost", "local", "lan", "home", "internal", "intranet", "corp", "home.arpa"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func privateIP(address netip.Addr) bool {
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return true
	}
	return sharedAddressSpace.Contains(address)
}
