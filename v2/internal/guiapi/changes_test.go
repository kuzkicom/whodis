package guiapi

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/audit"
)

func TestActiveChangesOffline(t *testing.T) {
	var output bytes.Buffer
	engine := engineFunc(func(context.Context, whodis.BatchRequest) (whodis.BatchReport, error) {
		t.Error("comparison started a lookup")
		return whodis.BatchReport{}, nil
	})
	server := NewServerWithEngine("test", engine, nil, &output, nil)
	dir := t.TempDir()
	server.SetSnapshotDir(dir)
	store, err := audit.NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	base := putTestSnapshot(t, store, "private baseline", "Old Registrar", "00000001")
	other := putTestSnapshot(t, store, "other", "Other Registrar", "00000002")
	other.ID = other.ID[:len(other.ID)-8] + "00000003"
	other.Label = "other settings"
	other.CreatedAt = base.CreatedAt.Add(time.Hour)
	other.Requests[0].DNS.Types = []string{"A"}
	if _, err = store.Put(other); err != nil {
		t.Fatal(err)
	}
	// Use the same observed data except for a confirmed registration change
	// and a failed DNS provider. A timeout must never imply DNS removal.
	req, _ := guiSnapshotFixture(t, "example.com", "")
	active := base.Sanitized().Batch
	report := &active.Reports[0]
	report.Registration.Object.Registrar = "New Registrar"
	report.DNS = nil
	report.Errors = []whodis.OperationError{{Provider: "dns", Kind: whodis.ErrorUnavailable, Message: "private resolver error"}}
	token, err := server.storeReportResult(active, []string{"example.com"}, []whodis.Request{req})
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]string{"token": token}
	for _, version := range []int{5, 6} {
		if _, failure := invokeTestRPC(t, server, &output, "hello", "hello", helloParams{ProtocolVersion: version}); failure != nil {
			t.Fatal(failure)
		}
		data, failure := invokeTestRPC(t, server, &output, "find", "snapshot.compatible", params)
		if version == 5 {
			if failure == nil || failure.Code != -32601 {
				t.Fatalf("v5 discovery returned %s, %+v", data, failure)
			}
			continue
		}
		if failure != nil {
			t.Fatal(failure)
		}
		got := decodeRPCResult[compatibleResult](t, data)
		if len(got.Snapshots) != 2 || !strings.Contains(got.Scope, "inspect") || !strings.Contains(got.Scope, "example.com") {
			t.Fatalf("unexpected baselines: %+v", got)
		}
		for _, item := range got.Snapshots {
			if item.ID == other.ID || item.Path != "" {
				t.Fatalf("invalid candidate: %+v", item)
			}
		}
	}
	data, failure := invokeTestRPC(t, server, &output, "compare", "check.run", checkRunParams{Token: token, Against: base.ID})
	if failure != nil {
		t.Fatal(failure)
	}
	check := decodeRPCResult[struct {
		audit.CheckReport
		Display changeDisplay `json:"display"`
	}](t, data)
	snap, err := audit.NewSnapshot([]whodis.Request{req}, active, audit.GeneratorInfo{}, "")
	if err != nil {
		t.Fatal(err)
	}
	want, err := audit.Diff(base, snap, audit.DiffOptions{})
	if err != nil || check.Changes == nil || !reflect.DeepEqual(check.Changes.Changes, want.Changes) ||
		!reflect.DeepEqual(check.Changes.Warnings, want.Warnings) || len(want.Changes) != 1 {
		t.Fatalf("desktop diff diverged: %+v, want %+v, %v", check.Changes, want, err)
	}
	if check.Display.Brief != "Whodis · Comparison incomplete. 1 confirmed change.\nRegistration · 1" {
		t.Fatalf("unexpected redacted summary: %q", check.Display.Brief)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 4 {
		t.Fatalf("comparison changed store: %v, %v", files, err)
	}
}

func TestChangeGroupsAndClipboardAllowlist(t *testing.T) {
	server := &Server{}
	set := &audit.ChangeSet{}
	for _, field := range []string{"diagnosis/http", "registration/object/contacts", "diagnosis/tls", "diagnosis/dns", "dns/inventory", "secret"} {
		set.Changes = append(set.Changes, audit.Change{Path: "/reports/private.test/inspect/" + field,
			Before: []string{"sensitive@example.test"}, After: []string{"https://private.test/?token=private"}})
	}
	got := server.describeChanges(set)
	want := []changeGroup{{"Registration", []int{1}}, {"DNS", []int{3, 4}}, {"Certificates", []int{2}}, {"Services", []int{0}}, {"Other", []int{5}}}
	if !reflect.DeepEqual(got.Groups, want) || got.Brief != "Whodis · 6 confirmed changes.\nRegistration · 1\nDNS · 2\nCertificates · 1\nServices · 1\nOther · 1" {
		t.Fatalf("unexpected groups or disclosure: %+v", got)
	}
}
