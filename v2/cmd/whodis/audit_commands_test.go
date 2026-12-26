package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/audit"
)

func TestParseCheckCLIOptions(t *testing.T) {
	options, help, err := parseCheckCLIOptions([]string{
		"example.com", "--active", "--against", "baseline", "--scrutiny", "strict",
		"--policy", "policy.yaml", "--webhook-env", "HOOK", "--markdown",
		"--output", "report.md", "--timeout", "45s", "--jobs", "8", "--save", "--label", "nightly",
	})
	if err != nil || help {
		t.Fatalf("parseCheckCLIOptions() = (%+v, %v, %v)", options, help, err)
	}
	if strings.Join(options.targets, ",") != "example.com" || !options.active || options.against != "baseline" ||
		options.scrutiny != audit.ScrutinyStrict || options.policy != "policy.yaml" || options.webhookEnv != "HOOK" ||
		options.format != "markdown" || options.output != "report.md" || options.timeout != 45*time.Second ||
		options.jobs != 8 || !options.save || options.label != "nightly" {
		t.Fatalf("parsed check options = %+v", options)
	}
}

func TestParseCheckCLIOptionsRejectsInvalidCombinations(t *testing.T) {
	for _, args := range [][]string{
		{"--active", "--passive", "example.com"},
		{"example.com", "--timeout", "never"},
		{"example.com", "--jobs", "0"},
		{"example.com", "--json", "--yaml"},
		{"example.com", "--unknown"},
		{"example.com", "--policy"},
	} {
		if _, _, err := parseCheckCLIOptions(args); err == nil {
			t.Fatalf("parseCheckCLIOptions(%q) succeeded", args)
		}
	}
}

func TestValidateCheckCLIOptions(t *testing.T) {
	for _, options := range []checkCLIOptions{
		{label: "nightly"},
		{snapshot: "saved", targets: []string{"example.com"}},
		{},
	} {
		if err := validateCheckCLIOptions(options); err == nil {
			t.Fatalf("validateCheckCLIOptions(%+v) succeeded", options)
		}
	}
	if err := validateCheckCLIOptions(checkCLIOptions{targets: []string{"example.com"}}); err != nil {
		t.Fatalf("valid target check rejected: %v", err)
	}
	if err := validateCheckCLIOptions(checkCLIOptions{snapshot: "saved"}); err != nil {
		t.Fatalf("valid offline check rejected: %v", err)
	}
}

func TestActiveCheckHonorsTimeout(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want time.Duration
	}{
		{[]string{"--active"}, 30 * time.Second},
		{[]string{"--timeout", "2s", "--active"}, 2 * time.Second},
		{[]string{"--active", "--timeout", "42s"}, 42 * time.Second},
		{nil, 20 * time.Second},
	} {
		o, _, err := parseCheckCLIOptions(tc.args)
		if err != nil || o.effectiveTimeout() != tc.want {
			t.Fatalf("args %v, timeout %v, err %v", tc.args, o.effectiveTimeout(), err)
		}
	}
}

func TestProtectedOutputPublicationAndMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "target")
	out, commit, err := openOutput(path, false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer abortOutput(out)
	if runtime.GOOS != "windows" {
		info, err := out.(*atomicOutput).file.Stat()
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("temp permissions %v, %v", info, err)
		}
	}
	if err := os.WriteFile(path, []byte("winner"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := commit(); err == nil {
		t.Fatal("overwrote concurrently created output")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "winner" {
		t.Fatalf("concurrent output %q: %v", data, err)
	}
	if runtime.GOOS != "windows" {
		out, commit, err := openOutput(path, true, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		defer abortOutput(out)
		if _, err := io.WriteString(out, "replacement"); err != nil {
			t.Fatal(err)
		}
		if err := commit(); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0400 {
			t.Fatalf("forced replacement permissions %v, %v", info, err)
		}
	}
	if err := writeProtectedJSON(path, "changed"); err == nil {
		t.Fatal("replaced existing export")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "absent"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, _, err := openOutput(link, false, io.Discard); err == nil {
		t.Fatal("accepted dangling symlink")
	}
	if err := writeProtectedJSON(link, "value"); err == nil {
		t.Fatal("export replaced dangling symlink")
	}
}

func TestWebhookRedirectsAndErrors(t *testing.T) {
	initial, err := http.NewRequest(http.MethodPost, "https://hook.example/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		url     string
		allowed bool
	}{
		{"https://HOOK.EXAMPLE:443/same", true},
		{"http://hook.example/down", false},
		{"https://hook.example:8443/change", false},
		{"https://elsewhere.example/other", false},
	} {
		next, err := http.NewRequest(http.MethodPost, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkWebhookRedirect(next, []*http.Request{initial}); (err == nil) != tc.allowed {
			t.Errorf("redirect %s: %v", tc.url, err)
		}
	}
	for _, endpoint := range []string{"bad://secretuser@hook.example/secretpath?secretquery", "https://hook.example/secretpath%?secretquery"} {
		var stderr bytes.Buffer
		code := deliverCheckWebhook(checkCLIOptions{webhook: endpoint}, audit.CheckReport{Summary: audit.CheckSummary{Failed: 1}}, &stderr, cliRuntime{})
		if code != 1 || strings.Contains(stderr.String(), "secret") {
			t.Fatalf("delivery code %d, stderr %q", code, stderr.String())
		}
	}
}

func TestSnapshotImportSanitizationAndCheckAgainstInspect(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dir)
	t.Setenv("LOCALAPPDATA", dir)
	t.Setenv("HOME", dir)
	inspect, err := parseArgs([]string{"inspect", "example.test", "--save"})
	if err != nil {
		t.Fatal(err)
	}
	recursive := !inspect.noRecursion
	request := whodis.Request{Target: inspect.target, Operation: whodis.OperationInspect, Timeout: inspect.timeout, Registration: whodis.LookupOptions{Protocol: inspect.protocol, Fallback: inspect.fallback}, DNS: whodis.DNSOptions{Recursive: &recursive, EDNS: inspect.edns, Strategy: inspect.resolverStrategy}}
	subject, err := whodis.ParseSubject(request.Target, request.Operation)
	if err != nil {
		t.Fatal(err)
	}
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{SchemaVersion: whodis.ReportSchemaVersion, Operation: request.Operation, Subject: subject}}}
	snapshot, err := audit.NewSnapshot([]whodis.Request{request}, batch, audit.GeneratorInfo{}, "baseline")
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Batch.Reports[0].Errors = []whodis.OperationError{{Provider: "dns", Message: "failed https://secret-user:secret-pass@test.invalid/url?secret-query"}}
	path := filepath.Join(dir, "snapshot.json")
	if err := writeProtectedJSON(path, snapshot); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := runSnapshotCommand([]string{"import", path}, io.Discard, &stderr); code != 0 {
		t.Fatalf("import %d: %s", code, &stderr)
	}
	store, err := audit.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.Get("baseline")
	if err != nil {
		t.Fatal(err)
	}
	if saved.ID != snapshot.ID || strings.Contains(saved.Batch.Reports[0].Errors[0].Message, "secret") {
		t.Fatalf("imported report %#v", saved.Batch.Reports[0])
	}
	options, _, err := parseCheckCLIOptions([]string{"example.test", "--against", "baseline"})
	if err != nil {
		t.Fatal(err)
	}
	if requests := buildCheckRequests(options, userConfig{}, false, nil); !requests[0].DNS.EDNS.DNSSEC {
		t.Fatal("standalone check lost its DNSSEC default")
	}
	requests := buildCheckRequests(options, userConfig{}, false, &saved)
	diff, err := compareCheckBaseline(&saved, requests, batch, nil)
	if err != nil || len(diff.Warnings) != 1 || !strings.Contains(diff.Warnings[0], "dns was incomplete") {
		t.Fatalf("against inspect: %#v, %v", diff, err)
	}
}

type webhookTransport func(*http.Request) (*http.Response, error)

func (f webhookTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestDeliveryStopsAtCrossOriginRedirect(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	var calls int
	http.DefaultTransport = webhookTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if calls > 1 {
			return nil, fmt.Errorf("unexpected forwarded request")
		}
		if req.Method != http.MethodPost {
			t.Fatalf("webhook method %s", req.Method)
		}
		return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": []string{"https://other.test/private-path"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	var stderr bytes.Buffer
	code := deliverCheckWebhook(checkCLIOptions{webhook: "https://hook.test/private-path?private-query"}, audit.CheckReport{Summary: audit.CheckSummary{Failed: 1}}, &stderr, cliRuntime{})
	if code != 1 || calls != 1 || strings.Contains(stderr.String(), "private") {
		t.Fatalf("delivery code %d, requests %d, stderr %s", code, calls, &stderr)
	}
}

func TestDiffOnlyClaimsNoChangesForCompleteComparisons(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"XDG_DATA_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE"} {
		t.Setenv(key, dir)
	}
	rt := offlineRuntime(t, dir)
	subject, err := whodis.ParseSubject("example.test", whodis.OperationInspect)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name                       string
		changed, timeout, mismatch bool
		code                       int
		headline                   string
	}{
		{"baseline", false, false, false, 0, "No material changes."},
		{"changed", true, false, false, 5, "registrar"},
		{"incomplete", false, true, false, 6, "Comparison incomplete."},
		{"partial", true, true, false, 5, "Comparison incomplete."},
		{"mismatch", false, false, true, 6, "Not comparable."},
	} {
		req := whodis.Request{Operation: whodis.OperationInspect, Target: "example.test"}
		registration := fakeRegistrationResult(subject, "Initial registrar")
		registration.Object.Events = nil
		report := whodis.Report{SchemaVersion: whodis.ReportSchemaVersion, Operation: req.Operation, Subject: subject, Registration: &registration}
		if test.changed {
			report.Registration.Object.Registrar = "New registrar"
		}
		if test.timeout {
			report.Errors = []whodis.OperationError{{Provider: "dns", Kind: whodis.ErrorUnavailable, Message: "DNS unavailable"}}
		}
		if test.mismatch {
			req.DNS.Types = []string{"MX"}
		}
		batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{report}}
		if _, err := saveBatchSnapshot([]whodis.Request{req}, batch, test.name); err != nil {
			t.Fatal(err)
		}
		for _, markdown := range []bool{false, true} {
			args := []string{"diff", "baseline", test.name}
			if markdown {
				args = append(args, "--markdown")
			}
			code, out, stderr := runCLIForTest(t, rt, args...)
			if code != test.code || !strings.Contains(out, test.headline) || strings.Contains(out, "No material changes.") != (test.code == 0) {
				t.Errorf("%v: got %d %s %s", args, code, out, stderr)
			}
			if test.timeout && !strings.Contains(out, "DNS unavailable") || test.changed && !strings.Contains(out, "New registrar") {
				t.Errorf("%v missing warning or confirmed change: %s", args, out)
			}
		}
	}
}
