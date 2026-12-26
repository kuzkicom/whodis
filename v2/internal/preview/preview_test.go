package preview

import (
	"strings"
	"testing"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/audit"
)

func TestPreviewDestinations(t *testing.T) {
	for _, host := range []string{"localhost", "printer.lan.", "10.1.2.3:53", "100.64.0.1", "[fd00::1]:53", "sdns://encoded-data", "dnscrypt://stamp.example.test"} {
		if got := destination("Resolver", host, false); got != "Resolver" {
			t.Errorf("exposed %s", got)
		}
	}
	endpoint := "https://user:password@public.example.test:8443/secret?key=value"
	if got := destination("Resolver", endpoint, false); got != "Resolver (public.example.test)" {
		t.Errorf("endpoint %s", got)
	}
	if got := destination("Resolver", endpoint, true); got != "Resolver" {
		t.Errorf("redacted endpoint %s", got)
	}
}

func TestPreviewUsesEffectiveScopesAndReplayEligibility(t *testing.T) {
	request := whodis.Request{Operation: whodis.OperationInvestigate, Target: "example.test",
		DNS:           whodis.DNSOptions{Resolvers: []string{"unused.example.test"}},
		Diagnose:      whodis.DiagnoseOptions{DNS: whodis.DNSOptions{Resolvers: []string{"first.example.test"}}},
		Investigation: whodis.InvestigationOptions{DNS: whodis.DNSOptions{Resolvers: []string{"second.example.test"}}}}
	plan := Describe(request, whodis.NetworkPolicy{}, Storage{})
	if value := plan.Summary(); !strings.Contains(value, "first.example.test") || !strings.Contains(value, "second.example.test") || strings.Contains(value, "unused.example.test") {
		t.Fatal(value)
	}
	for _, r := range []whodis.Request{request, {Operation: whodis.OperationInvestigate, Target: "example.test"},
		{Operation: whodis.OperationDiagnose, Target: "example.test", Diagnose: whodis.DiagnoseOptions{Remote: true}},
		{Operation: whodis.OperationDNSTransfer, Target: "example.test"},
		{Operation: whodis.OperationInspect, Target: "example.test", DNS: whodis.DNSOptions{Globalping: true}}} {
		plan := Describe(r, whodis.NetworkPolicy{}, Storage{})
		_, err := audit.NewSnapshot([]whodis.Request{r}, whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{Operation: r.Operation}}}, audit.GeneratorInfo{}, "")
		if plan.SnapshotEligible != (err == nil) || (err != nil && (plan.SnapshotReason == "" || !strings.Contains(err.Error(), plan.SnapshotReason))) {
			t.Errorf("preview %s differs from snapshot %v", plan.Summary(), err)
		}
	}
}

func TestPreviewReportsOptionalDataWithoutItsValue(t *testing.T) {
	r := whodis.Request{Operation: whodis.OperationDiagnose, Registration: whodis.LookupOptions{RefreshBootstrap: true},
		DNS:      whodis.DNSOptions{EDNS: whodis.EDNSOptions{ECS: "192.0.2.0/24", Cookie: "0123456789abcdef"}},
		Diagnose: whodis.DiagnoseOptions{Trace: true, Remote: true}}
	plan := Describe(r, whodis.NetworkPolicy{}, Storage{})
	text := plan.Summary()
	for _, want := range []string{"IANA bootstrap refresh", "client subnet", "DNS cookie", "Network path checks", "Globalping"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in %s", want, text)
		}
	}
	if strings.Contains(text, r.DNS.EDNS.ECS) || strings.Contains(text, r.DNS.EDNS.Cookie) {
		t.Fatal("preview exposed option values")
	}
}
