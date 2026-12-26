package whodis

import (
	"context"
	"slices"
	"testing"
)

type permissionFixture struct {
	stageFixture
	received InvestigationOptions
}

func (f *permissionFixture) Investigate(_ context.Context, _ Subject, _ *DiagnosisReport, opt InvestigationOptions) (*InvestigationReport, error) {
	f.received = opt
	return &InvestigationReport{}, nil
}

func TestPermissionsMatchEffectiveProviderOptions(t *testing.T) {
	fixture := &permissionFixture{}
	engine := NewEngine(EngineOptions{Registration: fixture, DNS: fixture, Diagnose: fixture, Investigation: fixture})
	defer engine.Close()
	for mask := 0; mask < 16; mask++ {
		remote, otx, ranges, refresh := mask&1 != 0, mask&2 != 0, mask&4 != 0, mask&8 != 0
		request := Request{Operation: OperationInvestigate, Target: "example.test",
			DNS:           DNSOptions{Globalping: remote, GlobalpingToken: "remote-key"},
			Investigation: InvestigationOptions{OTXToken: "otx-key", CloudRanges: ranges, CloudRangesAutoRefresh: refresh}}
		if otx {
			request.Investigation.Enrichments = []string{" OTX ", "otx"}
		}
		p := request.Permissions()
		if !p.Registration || !p.DNS || !p.Services || p.Globalping != remote || slices.Contains(p.Enrichments, "otx") != otx || p.CloudRanges != ranges || p.RefreshCloudRanges != (ranges && refresh) {
			t.Fatalf("mask %d unexpected permissions %+v", mask, p)
		}
		if _, err := engine.Run(t.Context(), request); err != nil {
			t.Fatal(err)
		}
		got := fixture.received
		if (got.OTXToken != "") != otx || got.CloudRangesAutoRefresh != p.RefreshCloudRanges || !slices.Equal(p.Enrichments, got.Enrichments) {
			t.Fatalf("mask %d provider disagrees with permissions", mask)
		}
		for _, dns := range []DNSOptions{fixture.diagnosisDNS, got.DNS} {
			if dns.Globalping != remote || (dns.GlobalpingToken != "") != remote {
				t.Fatalf("mask %d remote options differ", mask)
			}
		}
		if request.Investigation.OTXToken != "otx-key" || request.DNS.GlobalpingToken != "remote-key" {
			t.Fatal("changed caller request")
		}
	}
}

func TestPermissionsIgnoreInactiveStages(t *testing.T) {
	r := Request{DNS: DNSOptions{Globalping: true}, Diagnose: DiagnoseOptions{Remote: true},
		Investigation: InvestigationOptions{Enrichments: []string{"ct"}, CloudRanges: true, CloudRangesAutoRefresh: true}}
	for _, op := range []Operation{"", OperationRegistration, OperationInspect, OperationDNSQuery, OperationDNSInventory, OperationDNSCompare, OperationDNSTrace, OperationDNSTransfer, OperationDiagnose} {
		r.Operation = op
		p := r.Permissions()
		if len(p.Enrichments) != 0 || p.CloudRanges || p.RefreshCloudRanges {
			t.Errorf("%s enabled unrelated settings", op)
		}
		remote := op == OperationInspect || op == OperationDNSQuery || op == OperationDNSInventory || op == OperationDNSCompare || op == OperationDiagnose
		if p.Globalping != remote {
			t.Errorf("%s remote permission %t", op, p.Globalping)
		}
	}
}
