package guiapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex9001/whodis/v2"
)

func privacyFixture(seed uint64) (whodis.BatchReport, []string) {
	marker := fmt.Sprintf("private%016x", seed)
	email := marker + "@example.test"
	local := []string{"10.23.45.67", "100.64.0.10", "[fd00::1]", "printer.lan", "example.home.arpa."}
	host := local[seed%uint64(len(local))]
	entity := whodis.Entity{Email: email, Phone: marker, Address: []string{marker}}
	for range (seed >> 3) % 5 {
		entity = whodis.Entity{Entities: []whodis.Entity{entity}}
	}
	sensitive := []string{"X-OTX-Api-Key", "authorization", "access_token", "Cookie", "Password"}
	field := sensitive[(seed>>6)%uint64(len(sensitive))]
	report := whodis.Report{
		SchemaVersion: whodis.ReportSchemaVersion, Operation: whodis.OperationInvestigate,
		Subject: whodis.Subject{Original: "example.test", Canonical: "example.test"},
		Registration: &whodis.RegistrationResult{
			Object: whodis.Object{Registrar: "Public Registrar", Entities: []whodis.Entity{entity},
				Extras: map[string][]string{"street": {marker}, "notes": {email, "public"}}},
			Sources: []whodis.Source{{Raw: marker, Endpoint: "https://" + marker + "@rdap.example.test/path?q=" + marker + "#" + marker}},
		},
		DNS: &whodis.DNSOperationResult{Messages: []whodis.DNSMessage{{
			Resolver: host + ":53", Server: host, Raw: []byte(marker), Error: field + "=" + marker + "\nBearer " + marker,
		}}},
		Investigation: &whodis.InvestigationReport{
			SecurityTxt: &whodis.SecurityTxtProfile{Contact: []string{"mailto:" + email, "https://example.test/security?token=" + marker}},
			Components:  []whodis.StackComponent{{Evidence: []whodis.InvestigationEvidence{{Field: field, Value: marker}}}},
		},
	}
	return whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{report}}, []string{marker, base64.StdEncoding.EncodeToString([]byte(marker)), strings.Trim(host, "[]")}
}

func assertPrivate(t *testing.T, text string, sensitive []string) {
	t.Helper()
	for _, value := range sensitive {
		if strings.Contains(text, value) {
			t.Fatalf("found private marker %q in %s", value, text)
		}
	}
}

func FuzzPrivateExports(f *testing.F) {
	for _, seed := range []uint64{0, 1, 66, 127, 163, 239, 284} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, seed uint64) {
		batch, sensitive := privacyFixture(seed)
		before, err := json.Marshal(batch)
		if err != nil {
			t.Fatal(err)
		}
		for _, opts := range []whodis.RedactionOptions{{}, desktopRedaction} {
			safe, err := whodis.RedactForExport(batch, opts)
			if err != nil {
				t.Fatal(err)
			}
			again, err := whodis.RedactForExport(safe, opts)
			if err != nil {
				t.Fatal(err)
			}
			first, err := json.Marshal(safe)
			if err != nil {
				t.Fatal(err)
			}
			second, err := json.Marshal(again)
			if err != nil || !bytes.Equal(first, second) {
				t.Fatalf("redaction changed on second pass: %s vs %s (%v)", first, second, err)
			}
			assertPrivate(t, string(first), sensitive)
			if hasLink := bytes.Contains(first, []byte("https://example.test/security")); hasLink == opts.OmitContactLinks {
				t.Fatalf("unexpected security contact policy: %s", first)
			}
			if r := safe.Reports[0]; r.Subject.Canonical != "example.test" || r.Registration.Object.Registrar != "Public Registrar" || len(r.DNS.Messages) != 1 {
				t.Fatal("lost public technical fields")
			}
		}
		for _, format := range []string{"json", "yaml", "ndjson", "markdown", "plain", "csv", "tsv"} {
			result, err := renderReportExport(batch, exportParams{PrivacyRedact: true, Format: format})
			if err != nil {
				t.Fatal(err)
			}
			assertPrivate(t, result.Content, sensitive)
		}
		after, err := json.Marshal(batch)
		if err != nil || !bytes.Equal(before, after) || batch.Reports[0].Registration.Sources[0].Raw != sensitive[0] {
			t.Fatal("modified original report")
		}
	})
}

func TestRedactedBundleMatchesSDKAndCopyFailureStopsExport(t *testing.T) {
	batch, sensitive := privacyFixture(91)
	dest := filepath.Join(t.TempDir(), "bundle")
	manifest, err := whodis.WriteEvidenceBundle(dest, batch, whodis.BundleOptions{Redact: true})
	if err != nil || len(manifest.Files) != 1 || manifest.Files[0].Path != "report.json" {
		t.Fatalf("bundle files: %v, %v", manifest.Files, err)
	}
	data, err := os.ReadFile(filepath.Join(dest, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	assertPrivate(t, string(data), sensitive)
	expected, err := json.MarshalIndent(whodis.RedactBatchReport(batch), "", "  ")
	if err != nil || !bytes.Equal(bytes.TrimSpace(data), expected) {
		t.Fatal("bundle differs from SDK redaction")
	}
	batch.Reports[0].ObservedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if got, err := whodis.RedactForExport(batch, whodis.RedactionOptions{}); err == nil || len(got.Reports) != 0 {
		t.Fatal("returned uncopyable batch")
	}
	if got := whodis.RedactReport(batch.Reports[0]); got.Registration != nil {
		t.Fatal("legacy helper returned uncopyable report")
	}
	if result, err := renderReportExport(batch, exportParams{PrivacyRedact: true, Format: "plain"}); err == nil || result.Content != "" {
		t.Fatal("desktop exported uncopyable report")
	}
	archive := filepath.Join(t.TempDir(), "invalid.zip")
	if _, err := whodis.WriteEvidenceBundle(archive, batch, whodis.BundleOptions{Redact: true}); err == nil {
		t.Fatal("bundle accepted uncopyable report")
	}
	if _, err := os.Stat(archive); !os.IsNotExist(err) {
		t.Fatalf("unexpected archive: %v", err)
	}
}
