package whodis

import "slices"

// Permissions describes what the built-in providers may use for a request.
// It contains no target, credentials or endpoints. Provider implementations
// supplied by SDK callers are responsible for their own external effects.
type Permissions struct {
	Registration       bool
	DNS                bool
	Services           bool
	Globalping         bool
	Enrichments        []string
	CloudRanges        bool
	RefreshCloudRanges bool
}

// Permissions applies the same stage defaults and opt-ins as Run without
// initializing an engine, reading credentials or doing any I/O.
func (r Request) Permissions() Permissions {
	return r.WithDNSDefaults().permissions()
}

func (r Request) permissions() Permissions {
	var p Permissions
	switch r.Operation {
	case "", OperationRegistration:
		p.Registration = true
		p.DNS = r.Registration.DNSMode != "" && r.Registration.DNSMode != DNSOff
	case OperationInspect:
		p.Registration, p.DNS, p.Globalping = true, true, r.DNS.Globalping
	case OperationDNSQuery, OperationDNSCompare, OperationDNSInventory:
		p.DNS, p.Globalping = true, r.DNS.Globalping
	case OperationDNSTrace, OperationDNSTransfer:
		p.DNS = true
	case OperationDiagnose, OperationInvestigate:
		p.Registration, p.DNS, p.Services = true, true, true
		p.Globalping = r.Diagnose.Remote || r.Diagnose.DNS.Globalping
		if r.Operation == OperationInvestigate {
			opt := r.Investigation
			p.Globalping = p.Globalping || opt.DNS.Globalping
			p.Enrichments = uniqueLowerStrings(opt.Enrichments)
			p.CloudRanges = opt.CloudRanges || opt.CloudRangeStore != nil
			p.RefreshCloudRanges = opt.CloudRanges && opt.CloudRangesAutoRefresh
		}
	}
	return p
}

// Restrict the inputs passed to providers to the operations declared above.
// In particular, a saved endpoint or an available credential is not consent.
func (r Request) permittedRequest() Request {
	r = r.WithDNSDefaults()
	p := r.permissions()
	r.Investigation.Enrichments = p.Enrichments
	r.Investigation.CloudRangesAutoRefresh = p.RefreshCloudRanges
	if !p.CloudRanges {
		r.Investigation.CloudRangeStore = nil
	}
	if !slices.Contains(p.Enrichments, "otx") {
		r.Investigation.OTXToken = ""
	}
	if !p.Globalping {
		r.Diagnose.Remote = false
		for _, dns := range []*DNSOptions{&r.DNS, &r.Diagnose.DNS, &r.Investigation.DNS} {
			dns.Globalping = false
			dns.GlobalpingToken = ""
		}
	}
	return r
}
