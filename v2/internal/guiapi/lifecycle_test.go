package guiapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/internal/preview"
)

func TestPreviewNegotiationAndOptIns(t *testing.T) {
	t.Setenv("WHODIS_OTX_API_KEY", "example-key")
	for _, version := range []int{5, 6} {
		var output bytes.Buffer
		engine := engineFunc(func(context.Context, whodis.BatchRequest) (whodis.BatchReport, error) {
			t.Error("preview started a lookup")
			return whodis.BatchReport{}, nil
		})
		server := NewServerWithEngine("test", engine, nil, &output, nil)
		data, rpcErr := invokeTestRPC(t, server, &output, "hello", "hello", helloParams{ProtocolVersion: version})
		var hello helloResult
		if rpcErr != nil || json.Unmarshal(data, &hello) != nil || hello.ProtocolVersion != version {
			t.Fatalf("hello: %s %v", data, rpcErr)
		}
		for _, capability := range []string{"preview", "result_expiry", "active_changes"} {
			if slices.Contains(hello.Capabilities, capability) != (version == 6) {
				t.Fatalf("unexpected capability %s: %s", capability, data)
			}
		}
		params := runParams{Operation: whodis.OperationInvestigate, DNS: whodis.DNSOptions{Globalping: true}, Investigation: whodis.InvestigationOptions{Enrichments: []string{"OTX", "ct"}, CloudRanges: true}}
		data, rpcErr = invokeTestRPC(t, server, &output, "plan", "preview", params)
		if version == 5 {
			if rpcErr == nil || rpcErr.Code != -32601 || hello.Limits != nil || hello.SupportedVersions != nil {
				t.Fatalf("legacy preview: %s %v", data, rpcErr)
			}
			continue
		}
		want := engineLimits{MaxBatchItems: maximumGUIBatchItems, MaxWorkers: whodis.MaximumBatchWorkers, DefaultWorkers: whodis.DefaultBatchWorkers}
		if hello.Limits == nil || *hello.Limits != want || !slices.Equal(hello.SupportedVersions, []int{5, 6}) {
			t.Fatalf("wrong limits or versions: %+v", hello)
		}
		var plan struct {
			preview.Plan
			Summary string `json:"summary"`
		}
		if rpcErr != nil || json.Unmarshal(data, &plan) != nil || len(plan.ThirdParty) != 3 || plan.SnapshotEligible || plan.Summary != plan.Plan.Summary() || bytes.Contains(data, []byte("example-key")) {
			t.Fatalf("preview: %s %v", data, rpcErr)
		}
		if server.nextRun.Load() != 0 || len(server.results) != 0 || server.cloudRangeStore != nil {
			t.Fatal("preview initialized run state")
		}
		params.Targets = []string{"example.test"}
		params.Investigation = whodis.InvestigationOptions{}
		if request := server.runRequests(params)[0]; request.Investigation.OTXToken != "" {
			t.Fatal("loaded an unrequested credential")
		}
		params.Workers = whodis.MaximumBatchWorkers + 1
		if _, rpcErr = invokeTestRPC(t, server, &output, "bad", "preview", params); rpcErr == nil || rpcErr.Code != -32602 {
			t.Fatal("preview ignored invalid worker count")
		}
	}
}

func assertResultUnavailable(t *testing.T, server *Server, output *bytes.Buffer, token, reason string) {
	t.Helper()
	server.SetSnapshotDir(t.TempDir())
	for _, method := range []string{"export", "raw", "check.run", "snapshot.save", "snapshot.compatible", "run"} {
		var params any = map[string]string{"token": token}
		if method == "run" {
			params = runParams{Operation: whodis.OperationRegistration, Targets: []string{"example.test"}, BaseToken: token, ReplaceIndices: []int{0}}
		}
		_, failure := invokeTestRPC(t, server, output, method, method, params)
		if failure == nil || failure.Code != -32602 {
			t.Fatalf("%s: missing failure %v", method, failure)
		}
		data, ok := failure.Data.(map[string]any)
		if !ok || data["reason"] != reason || data["token"] != token {
			t.Fatalf("%s: unexpected failure %+v", method, failure)
		}
	}
}

func TestResultExpiryBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var output bytes.Buffer
		server := NewServerWithEngine("test", fakeEngine{}, nil, &output, nil)
		inputs := []string{"example.test"}
		batch := whodis.BatchReport{Reports: []whodis.Report{{Operation: whodis.OperationRegistration}}}
		token, err := server.storeReportResult(batch, inputs)
		if err != nil {
			t.Fatal(err)
		}
		for _, version := range []int{5, 6} {
			if _, rpcErr := invokeTestRPC(t, server, &output, "hello", "hello", helloParams{ProtocolVersion: version}); rpcErr != nil {
				t.Fatal(rpcErr)
			}
			result := server.buildRunResult(nil, token, inputs, batch.Reports, false)
			var expected int64
			if version == 6 {
				expected = time.Now().Add(storedResultTTL).UnixMilli()
			}
			if result.ExpiresAtMS != expected {
				t.Fatalf("v%d unexpected expiry %d", version, result.ExpiresAtMS)
			}
		}
		time.Sleep(storedResultTTL - time.Nanosecond)
		if _, ok := server.loadResult(token); !ok {
			t.Fatal("early expiry")
		}
		time.Sleep(time.Nanosecond)
		assertResultUnavailable(t, server, &output, token, "expired")
		assertResultUnavailable(t, server, &output, "other", "unknown")
		if len(server.results) != 0 || len(server.resultIDs) != 0 || server.resultBytes != 0 {
			t.Fatal("retained expired data")
		}
	})
}

// Each of three slots is either untouched, canceled before execution, completed,
// or canceled after returning partial data. Exercise all combinations twice,
// including a reverse retry order and two identical inputs.
func TestBoundedRetryLifecycle(t *testing.T) {
	var output bytes.Buffer
	server := NewServerWithEngine("test", fakeEngine{}, nil, &output, nil)
	inputs := []string{"repeat.test", "second.test", "repeat.test"}
	var batch whodis.BatchReport
	var reqs []whodis.Request
	for i, input := range inputs {
		id := fmt.Sprintf("initial-%d", i)
		batch.Reports = append(batch.Reports, whodis.Report{RequestID: id, Subject: whodis.Subject{Canonical: input}})
		reqs = append(reqs, whodis.Request{ID: id, Target: input})
	}
	for scenario := 0; scenario < 64; scenario++ {
		base := storedResult{reportBatch: &batch, inputs: inputs, requests: reqs}
		expected := []string{"initial-0", "initial-1", "initial-2"}
		for round := 0; round < 2; round++ {
			var retry whodis.BatchReport
			var requests []whodis.Request
			var params runParams
			for i := len(inputs) - 1; i >= 0; i-- {
				action := (scenario>>(2*i) + round) % 4
				if action == 0 {
					continue
				}
				id := fmt.Sprintf("retry-%d-%d", round, i)
				params.ReplaceIndices = append(params.ReplaceIndices, i)
				params.Targets = append(params.Targets, inputs[i])
				requests = append(requests, whodis.Request{ID: id, Target: inputs[i]})
				item := whodis.Report{RequestID: id, Subject: whodis.Subject{Canonical: inputs[i]}}
				if action != 2 {
					item.Errors = []whodis.OperationError{{Kind: whodis.ErrorCanceled}}
				}
				if action != 1 {
					item.DNS = &whodis.DNSOperationResult{}
					expected[i] = id
				}
				retry.Reports = append(retry.Reports, item)
			}
			merged, targets := mergeRetryResult(retry, params, &base)
			replay := mergeRetryRequests(retry, requests, params, &base)
			if !slices.Equal(inputs, targets) || len(merged.Reports) != len(inputs) || len(replay) != len(inputs) {
				t.Fatal("lost input position")
			}
			token, err := server.storeReportResult(merged, targets, replay)
			if err != nil {
				t.Fatal(err)
			}
			var ok bool
			base, ok = server.loadResult(token)
			if !ok {
				t.Fatal("just saved result unavailable")
			}
			exported, failure := invokeTestRPC(t, server, &output, "export", "export", exportParams{Token: token, Format: "json", PrivacyRedact: true})
			var result exportResult
			var saved whodis.BatchReport
			if failure != nil || json.Unmarshal(exported, &result) != nil || json.Unmarshal([]byte(result.Content), &saved) != nil || len(saved.Reports) != len(inputs) {
				t.Fatalf("export: %s %v", exported, failure)
			}
			for i, id := range expected {
				if saved.Reports[i].RequestID != id || base.requests[i].ID != id || base.requests[i].Target != inputs[i] || !strings.HasPrefix(batch.Reports[i].RequestID, "initial-") {
					t.Fatalf("scenario %d round %d slot %d, expected %s", scenario, round, i, id)
				}
			}
		}
	}
	if len(server.results) > maximumStoredResults || len(server.retired) > maximumStoredResults {
		t.Fatal("unbounded retention")
	}
}
