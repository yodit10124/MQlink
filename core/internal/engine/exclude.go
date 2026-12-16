package engine

import (
	"net"
	"net/netip"
	"strings"
)

// Exclusions is a split-tunnel bypass list: IP addresses, CIDR subnets
// and domain names (a domain also matches its subdomains). Matching
// destinations go direct instead of through the tunnel.
type Exclusions struct {
	prefixes []netip.Prefix
	domains  []string
}

// ParseExclusions parses one entry per line; blank lines and lines
// starting with # are ignored. Unparseable entries are returned so the
// caller can warn about them.
func ParseExclusions(text string) (*Exclusions, []string) {
	ex := &Exclusions{}
	var bad []string
	for _, line := range strings.Split(text, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			ex.prefixes = append(ex.prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			ex.prefixes = append(ex.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		domain := strings.ToLower(strings.TrimPrefix(entry, "*."))
		if strings.Contains(domain, ".") && !strings.ContainsAny(domain, " /\\") {
			ex.domains = append(ex.domains, domain)
			continue
		}
		bad = append(bad, entry)
	}
	return ex, bad
}

func (e *Exclusions) Empty() bool {
	return e == nil || (len(e.prefixes) == 0 && len(e.domains) == 0)
}

// Prefixes returns the IP/CIDR entries.
func (e *Exclusions) Prefixes() []netip.Prefix { return e.prefixes }

// Domains returns the domain entries.
func (e *Exclusions) Domains() []string { return e.domains }

// MatchIP reports whether the address is inside an excluded subnet.
func (e *Exclusions) MatchIP(ip netip.Addr) bool {
	if e == nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range e.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// MatchDomain reports whether host equals an excluded domain or is a
// subdomain of one.
func (e *Exclusions) MatchDomain(host string) bool {
	if e == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range e.domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// MatchHost matches a hostname or IP literal against both lists.
func (e *Exclusions) MatchHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return e.MatchIP(ip)
	}
	if parsed := net.ParseIP(host); parsed != nil {
		if ip, ok := netip.AddrFromSlice(parsed); ok {
			return e.MatchIP(ip)
		}
	}
	return e.MatchDomain(host)
}
