// Package preview describes the possible effects of an operation using only
// resolved, in-memory options. It never opens an engine, store or connection.
package preview

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/audit"
	"github.com/Alex9001/whodis/v2/internal/privacy"
)

// Storage describes the output intents specific to the calling application.
type Storage struct {
	Snapshot, Bundle, Output, Resume, Redact, Desktop bool
}

// Plan is deliberately separate from the report schema. In particular, it
// never serializes a Request, a target list, a file path or a credential.
type Plan struct {
	DryRun           bool             `json:"dry_run" yaml:"dry_run"`
	Operation        whodis.Operation `json:"operation" yaml:"operation"`
	TargetCount      int              `json:"target_count,omitempty" yaml:"target_count,omitempty"`
	Configured       []string         `json:"configured" yaml:"configured"`
	Conditional      []string         `json:"conditional" yaml:"conditional"`
	ThirdParty       []string         `json:"third_party" yaml:"third_party"`
	Local            []string         `json:"local" yaml:"local"`
	SnapshotEligible bool             `json:"snapshot_eligible" yaml:"snapshot_eligible"`
	SnapshotReason   string           `json:"snapshot_reason,omitempty" yaml:"snapshot_reason,omitempty"`
}

// Only show the public hostname of an explicit endpoint. A resolver stamp,
// userinfo, local name, private IP, URL path or query can itself be sensitive.
func destination(label, endpoint string, hide bool) string {
	if endpoint == "" || hide {
		return label
	}
	host := endpoint
	if strings.Contains(endpoint, "://") {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme == "sdns" || u.Scheme == "dnscrypt" {
			return label
		}
		host = u.Hostname()
	} else if name, _, err := net.SplitHostPort(endpoint); err == nil {
		host = name
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if len(host) > 253 || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-:") != "" {
		return label
	}
	if privacy.PrivateOrLocalHost(host) || host == "" {
		return label
	}
	return label + " (" + host + ")"
}

func Describe(r whodis.Request, policy whodis.NetworkPolicy, storage Storage) Plan {
	p := Plan{DryRun: true, Operation: r.Operation, Configured: []string{}, Conditional: []string{}, ThirdParty: []string{}, Local: []string{}}
	permissions := r.Permissions()
	if permissions.Registration {
		if r.Registration.Server != "" {
			p.Configured = append(p.Configured, destination("Registration server", r.Registration.Server, storage.Redact))
		} else {
			p.Conditional = append(p.Conditional, "Registration services selected at run time")
		}
		protocol := r.Registration.Protocol
		automatic := r.Registration.Server == "" && (protocol == "" || protocol == whodis.ProtocolAuto || protocol == whodis.ProtocolRDAP)
		if automatic && r.Registration.RefreshBootstrap {
			p.Configured = append(p.Configured, "IANA bootstrap refresh")
			p.Local = append(p.Local, "Update bootstrap cache")
		} else if automatic || r.Operation == whodis.OperationInvestigate {
			p.Conditional = append(p.Conditional, "IANA bootstrap if needed")
			p.Local = append(p.Local, "Bootstrap cache may be read or updated")
		}
		p.Conditional = append(p.Conditional, "Registry referrals")
	}
	if permissions.DNS {
		r = r.WithDNSDefaults()
		switch r.Operation {
		case whodis.OperationDNSTrace:
			p.Configured = append(p.Configured, "Root DNS servers")
		case whodis.OperationDiagnose, whodis.OperationInvestigate:
			p.addResolvers(r.Diagnose.DNS, storage.Redact)
			if r.Operation == whodis.OperationInvestigate {
				p.addResolvers(r.Investigation.DNS, storage.Redact)
			}
		default:
			p.addResolvers(r.DNS, storage.Redact)
		}
		p.Conditional = append(p.Conditional, "Authoritative DNS services")
	}
	if permissions.Services {
		p.Conditional = append(p.Conditional, "Target services and redirects")
		if r.Diagnose.Trace {
			p.Conditional = append(p.Conditional, "Network path checks")
		}
	}
	if policy.AllowPrivate {
		p.Configured = append(p.Configured, "Private network access enabled")
	}
	if policy.AllowInsecureHTTP {
		p.Configured = append(p.Configured, "Unencrypted HTTP for automatic RDAP enabled")
	}
	if permissions.Globalping {
		p.ThirdParty = append(p.ThirdParty, "Globalping (target and locations)")
	}
	for _, name := range permissions.Enrichments {
		switch name {
		case "otx":
			p.ThirdParty = append(p.ThirdParty, destination("AlienVault OTX (domain)", r.Investigation.OTXEndpoint, storage.Redact))
		case "ct":
			p.ThirdParty = append(p.ThirdParty, destination("Certificate Transparency (domain)", r.Investigation.CTEndpoint, storage.Redact))
		case "rpki":
			p.ThirdParty = append(p.ThirdParty, destination("RIPEstat RPKI (network details)", r.Investigation.RPKIEndpoint, storage.Redact))
		}
	}
	if permissions.CloudRanges {
		p.Local = append(p.Local, "Read cached cloud ranges")
	}
	if permissions.RefreshCloudRanges {
		p.ThirdParty = append(p.ThirdParty, "Cloud range feeds if stale")
		p.Local = append(p.Local, "Update cloud range cache")
	}
	if r.Operation == whodis.OperationInvestigate {
		p.Local = append(p.Local, "Research links stay local until opened")
	}
	if err := audit.ValidateSnapshotRequest(r); err != nil {
		p.SnapshotReason = err.Error()
	} else {
		p.SnapshotEligible = true
	}
	if storage.Desktop {
		p.Local = append(p.Local, "Temporary in-memory results")
	}
	if storage.Output {
		p.Local = append(p.Local, "Write output file")
	}
	if storage.Resume {
		p.Local = append(p.Local, "Read and append resume file")
	}
	if storage.Bundle {
		if storage.Redact {
			p.Local = append(p.Local, "Write redacted bundle without raw sources")
		} else {
			p.Local = append(p.Local, "Write evidence bundle with available raw sources")
		}
	}
	if storage.Snapshot {
		p.Local = append(p.Local, "Save snapshot")
	}
	if storage.Redact {
		p.Local = append(p.Local, "Redact new output")
	}
	return p
}

func (p *Plan) addResolvers(dns whodis.DNSOptions, hide bool) {
	if dns.EDNS.ECS != "" {
		p.addConfigured("EDNS client subnet included")
	}
	if dns.EDNS.Cookie != "" {
		p.addConfigured("DNS cookie included")
	}
	resolvers := dns.Resolvers
	if len(resolvers) == 0 {
		resolvers = []string{"system"}
	}
	for _, resolver := range resolvers {
		name := destination("DNS resolver", resolver, hide)
		if resolver == "system" || resolver == "system://" {
			name = "System DNS resolver"
		}
		p.addConfigured(name)
	}
}

func (p *Plan) addConfigured(name string) {
	if !slices.Contains(p.Configured, name) {
		p.Configured = append(p.Configured, name)
	}
}

func list(values []string) string {
	if len(values) == 0 {
		return "None"
	}
	return strings.Join(values, ", ")
}

// Summary is also used by the desktop to keep both explanations consistent.
func (p Plan) Summary() string {
	text := "Configured · " + list(p.Configured) + "\nMay contact · " + list(p.Conditional) + "\nOptional services · " + list(p.ThirdParty) + "\nLocal · " + list(p.Local)
	if !p.SnapshotEligible {
		text += "\nSnapshot unavailable · " + p.SnapshotReason
	}
	return text
}

func (p Plan) Text() string {
	unit := "targets"
	if p.TargetCount == 1 {
		unit = "target"
	}
	return fmt.Sprintf("Privacy preview · %s · %d %s\nConfigured       %s\nMay contact      %s\nOptional         %s\nLocal            %s\nSnapshot         %s\n\nNo network requests sent or files written.",
		p.Operation, p.TargetCount, unit, list(p.Configured), list(p.Conditional), list(p.ThirdParty), list(p.Local), p.snapshotStatus())
}

func (p Plan) snapshotStatus() string {
	if p.SnapshotEligible {
		return "Eligible"
	}
	return "Unavailable · " + p.SnapshotReason
}
