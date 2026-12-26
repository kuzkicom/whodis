package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/internal/preview"
)

type offlineTransport struct{ t *testing.T }

func (rt offlineTransport) RoundTrip(*http.Request) (*http.Response, error) {
	rt.t.Error("unexpected HTTP request")
	return nil, fmt.Errorf("offline")
}

func offlineRuntime(t *testing.T, dir string) cliRuntime {
	rt := testRuntime(dir, nil, false)
	rt.newEngine = func(whodis.EngineOptions) *whodis.Engine { t.Fatal("unexpected engine construction"); return nil }
	rt.userCacheDir = func() (string, error) { t.Fatal("unexpected cache access"); return "", nil }
	rt.httpClient = &http.Client{Transport: offlineTransport{t}}
	rt.getenv = func(name string) string {
		if name == "WHODIS_OTX_API_KEY" || name == "GLOBALPING_TOKEN" || name == "TEST_SIGNING_KEY" {
			t.Fatal("unexpected credential read")
		}
		return ""
	}
	return rt
}

func TestDryRunUsesEffectiveSettingsWithoutSideEffects(t *testing.T) {
	dir := t.TempDir()
	writeConfigForTest(t, dir, `{"cloud_ranges":true,"dns_resolvers":["https://resolver.example.test/private/path?token=hidden"]}`)
	rt := offlineRuntime(t, dir)
	dest := filepath.Join(dir, "out.json")
	archive := filepath.Join(dir, "report.zip")
	code, out, stderr := runCLIForTest(t, rt, "investigate", "first.test", "second.test", "--dry-run", "--enrich", "ct,otx", "--json", "--bundle", archive, "--output", dest)
	if code != 0 || stderr != "" {
		t.Fatalf("%d %s", code, stderr)
	}
	var plan preview.Plan
	if err := json.Unmarshal([]byte(out), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.TargetCount != 2 || len(plan.ThirdParty) != 2 || plan.SnapshotEligible || plan.Operation != whodis.OperationInvestigate {
		t.Fatal(out)
	}
	for _, want := range []string{"resolver.example.test", "cached cloud ranges", "OTX", "Write output file", "evidence bundle"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	for _, omit := range []string{"first.test", "second.test", dir, "hidden", "private/path", "Globalping", "RIPEstat", "range feeds"} {
		if strings.Contains(out, omit) {
			t.Errorf("unexpected %q in %s", omit, out)
		}
	}
	for _, path := range []string{dest, archive} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("dry run touched %s", path)
		}
	}
	code, out, stderr = runCLIForTest(t, rt, "investigate", "example.test", "--dry-run", "--no-cloud-ranges", "--redact", "--save")
	if code != 0 || stderr != "" || !strings.Contains(out, "Save snapshot") || strings.Contains(out, "resolver.example.test") || strings.Contains(out, "cloud ranges") {
		t.Fatalf("%d %s %s", code, out, stderr)
	}
}

func TestDryRunDoesNotOpenResumeOrLoadSecrets(t *testing.T) {
	dir := t.TempDir()
	rt := offlineRuntime(t, dir)
	path := filepath.Join(dir, "already.ndjson")
	if err := os.WriteFile(path, []byte("do not parse or replace"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"example.test", "--dry-run", "--resume", path},
		{"dns", "transfer", "example.test", "--dry-run", "--tsig-name", "test", "--tsig-secret-file", filepath.Join(dir, "absent")},
		{"dns", "transfer", "example.test", "--dry-run", "--tsig-name", "test", "--tsig-secret-env", "TEST_SIGNING_KEY"},
		{"diagnose", "example.test", "--remote", "--dry-run", "--yaml"},
	} {
		code, out, stderr := runCLIForTest(t, rt, args...)
		if code != 0 || out == "" || stderr != "" || strings.Contains(out, dir) {
			t.Errorf("%v: %d %s %s", args, code, out, stderr)
		}
	}
	if payload, err := os.ReadFile(path); err != nil || string(payload) != "do not parse or replace" {
		t.Fatalf("resume changed: %s %v", payload, err)
	}
	for _, args := range [][]string{{"example.test", "--dry-run=false"}, {"diagnose", "example.test", "--globalping", "--save", "--dry-run"}, {"investigate", "example.test", "--enrich", "otx", "--save", "--dry-run"}} {
		if code, _, _ := runCLIForTest(t, rt, args...); code != 2 {
			t.Errorf("invalid options accepted: %v", args)
		}
	}
}

func TestOfflineHelpersNeverStartEngine(t *testing.T) {
	rt := offlineRuntime(t, t.TempDir())
	payload, err := json.Marshal(cliPowerReportFixture())
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"help", "privacy"}, {"pivot", "--to", "ns", "-i", "-"}, {"explain", "test.finding", "-i", "-"}} {
		rt.stdin = bytes.NewReader(payload)
		if code, out, stderr := runCLIForTest(t, rt, args...); code != 0 || out == "" {
			t.Errorf("%v: %d %s", args, code, stderr)
		}
	}
}

func TestPrivateCLIFormatsAndBundle(t *testing.T) {
	provider := fakeRegistrationProvider{lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
		result := fakeRegistrationResult(subject, "Public Registrar")
		result.Object.Entities = []whodis.Entity{{Email: "private@example.test", Address: []string{"private street"}}}
		result.Route.Endpoint = "https://example.test/rdap?token=private-key"
		result.Sources = []whodis.Source{{Raw: "private raw"}}
		return result, nil
	}}
	rt := fakeEngineRuntime(t, provider, whodis.EngineLimits{})
	rt.getenv = offlineRuntime(t, t.TempDir()).getenv
	for _, format := range []string{"--json", "--ndjson", "--csv", "--yaml", "--plain"} {
		args := []string{"example.test", "other.test", "--redact", format}
		dir := filepath.Join(t.TempDir(), "bundle")
		if format == "--json" {
			args = append(args, "--bundle", dir)
		}
		code, out, stderr := runCLIForTest(t, rt, args...)
		if code != 0 || stderr != "" || !strings.Contains(out, "example.test") || strings.Contains(out, "private") {
			t.Fatalf("%s: %d %s %s", format, code, out, stderr)
		}
		if format == "--json" {
			data, err := os.ReadFile(filepath.Join(dir, "report.json"))
			if err != nil || bytes.Contains(data, []byte("private")) || !bytes.Contains(data, []byte("Public Registrar")) {
				t.Fatalf("bundle: %v %s", err, data)
			}
		}
	}
}

func TestSavedSnapshotOperationsRemainOffline(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"XDG_DATA_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE"} {
		t.Setenv(key, dir)
	}
	rt := offlineRuntime(t, dir)
	request := whodis.Request{Operation: whodis.OperationRegistration, Target: "example.test"}
	subject, err := whodis.ParseSubject(request.Target, request.Operation)
	if err != nil {
		t.Fatal(err)
	}
	r := fakeRegistrationResult(subject, "Test Registrar")
	r.Object.Events = nil
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{SchemaVersion: whodis.ReportSchemaVersion, Operation: request.Operation, Subject: subject, Registration: &r}}}
	if _, err := saveBatchSnapshot([]whodis.Request{request}, batch, "baseline"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"snapshot", "list"}, {"snapshot", "show", "baseline"}, {"diff", "baseline", "baseline"}, {"check", "--snapshot", "baseline", "--json"}} {
		code, out, stderr := runCLIForTest(t, rt, args...)
		want := 0
		if args[0] == "check" {
			// Missing observations remain unknown. An offline check must
			// never start a lookup to fill them in.
			want = 6
			if !strings.Contains(out, "dns.available") || !strings.Contains(out, "unknown") {
				t.Fatal(out)
			}
		}
		if code != want || out == "" {
			t.Errorf("%v: %d %s %s", args, code, out, stderr)
		}
	}
}

type captureInvestigation struct {
	received whodis.InvestigationOptions
}

func (p *captureInvestigation) Investigate(_ context.Context, _ whodis.Subject, _ *whodis.DiagnosisReport, opts whodis.InvestigationOptions) (*whodis.InvestigationReport, error) {
	p.received = opts
	return &whodis.InvestigationReport{}, nil
}

func TestCLICloudRangesAreCacheOnly(t *testing.T) {
	dir := t.TempDir()
	writeConfigForTest(t, dir, `{"cloud_ranges":true}`)
	rt := offlineRuntime(t, dir)
	rt.userCacheDir = func() (string, error) { return dir, nil }
	var capture captureInvestigation
	rt.newEngine = func(options whodis.EngineOptions) *whodis.Engine {
		options.Registration = fakeRegistrationProvider{lookup: func(_ context.Context, subject whodis.Subject, _ whodis.LookupOptions) (whodis.RegistrationResult, error) {
			return fakeRegistrationResult(subject, "Test Registrar"), nil
		}}
		options.DNS = fakeCLIDNSProvider{}
		options.Diagnose = fakeCLIDiagnoseProvider{report: &whodis.DiagnosisReport{}}
		options.Investigation = &capture
		return whodis.NewEngine(options)
	}
	for _, tc := range []struct {
		flag    string
		enabled bool
	}{{"", true}, {"--no-cloud-ranges", false}, {"--cloud-ranges", true}} {
		args := []string{"investigate", "example.test", "--json"}
		if tc.flag != "" {
			args = append(args, tc.flag)
		}
		code, _, stderr := runCLIForTest(t, rt, args...)
		if code != 0 || stderr != "" {
			t.Fatalf("%v: %d %s", args, code, stderr)
		}
		got := capture.received
		if got.CloudRanges != tc.enabled || (got.CloudRangeStore != nil) != tc.enabled || got.CloudRangesAutoRefresh || len(got.CloudRangeEndpoints) != 0 {
			t.Fatalf("%v: unexpected range or refresh settings", args)
		}
	}
}
