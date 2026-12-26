package guiapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Alex9001/whodis/v2"
	"github.com/Alex9001/whodis/v2/audit"
)

// Policies evaluate the original batch. Comparisons and saves use its sanitized
// snapshot, built from the retained requests rather than current UI settings.
func (server *Server) activeSnapshot(token, label string) (whodis.BatchReport, audit.Snapshot, error) {
	stored, ok := server.loadResult(token)
	if !ok || stored.reportBatch == nil {
		return whodis.BatchReport{}, audit.Snapshot{}, errResultUnavailable
	}
	if len(stored.requests) == 0 || len(stored.requests) != len(stored.reportBatch.Reports) {
		return whodis.BatchReport{}, audit.Snapshot{}, fmt.Errorf("stored result does not retain replayable requests")
	}
	generator := audit.GeneratorInfo{Name: "whodis-gui-engine", Version: server.version}
	snapshot, err := audit.NewSnapshot(stored.requests, *stored.reportBatch, generator, label)
	return *stored.reportBatch, snapshot, err
}

func (server *Server) legacySession() bool {
	server.stateMutex.Lock()
	defer server.stateMutex.Unlock()
	return server.legacyClient
}

type compatibleResult struct {
	Scope     string           `json:"scope"`
	Snapshots []audit.Metadata `json:"snapshots"`
}

func (server *Server) handleCompatible(id json.RawMessage, payload json.RawMessage, store *audit.FileStore) {
	if server.legacySession() {
		server.writeError(id, -32601, "method not found", nil)
		return
	}
	var params struct {
		Token string `json:"token"`
	}
	if err := decodeParams(payload, &params); err != nil {
		server.writeError(id, -32602, err.Error(), nil)
		return
	}
	server.startCancelable(id, func(ctx context.Context) {
		_, current, err := server.activeSnapshot(params.Token, "")
		if errors.Is(err, errResultUnavailable) {
			server.resultUnavailable(id, params.Token)
			return
		}
		if err != nil {
			server.writeError(id, -32602, err.Error(), nil)
			return
		}
		if len(current.Requests) != 1 {
			server.writeError(id, -32602, "Changes requires a single lookup", nil)
			return
		}
		items, err := store.ListCompatible(ctx, current)
		if ctx.Err() != nil {
			server.writeLookupError(id, ctx.Err())
			return
		}
		if err != nil {
			server.writeError(id, -32000, err.Error(), nil)
			return
		}
		if items == nil {
			items = []audit.Metadata{}
		}
		server.writeResult(id, compatibleResult{Scope: lookupScope(current), Snapshots: items})
	})
}

func lookupScope(current audit.Snapshot) string {
	req := current.Requests[0]
	parts := []string{current.Batch.Reports[0].Subject.Canonical, string(req.Operation)}
	if req.Registration.Protocol != "" {
		parts = append(parts, string(req.Registration.Protocol))
	}
	if req.Registration.Server != "" {
		parts = append(parts, "custom registry")
	}
	if req.Operation != whodis.OperationRegistration {
		if len(req.DNS.Types) > 0 {
			parts = append(parts, strings.Join(req.DNS.Types, ", "))
		}
		if req.DNS.InventoryProfile != "" {
			parts = append(parts, req.DNS.InventoryProfile)
		}
		if len(req.DNS.Resolvers) > 0 {
			parts = append(parts, fmt.Sprintf("configured resolvers × %d", len(req.DNS.Resolvers)))
		} else {
			parts = append(parts, "default resolvers")
		}
		if req.DNS.Strategy != "" {
			parts = append(parts, string(req.DNS.Strategy))
		}
		if req.DNS.EDNS.DNSSEC {
			parts = append(parts, "DNSSEC")
		}
	}
	return strings.Join(parts, " · ")
}

// Keep presentation metadata private to the desktop protocol. Row indexes
// refer to the original, ordered changes so values need not be sent twice.
type changeDisplay struct {
	Summary string        `json:"summary"`
	Groups  []changeGroup `json:"groups,omitempty"`
	Brief   string        `json:"brief"`
}

type changeGroup struct {
	Name string `json:"name"`
	Rows []int  `json:"rows"`
}

func (server *Server) describeChanges(set *audit.ChangeSet) *changeDisplay {
	if set == nil || server.legacySession() {
		return nil
	}
	display := &changeDisplay{Summary: set.Summary()}
	byGroup := make(map[string][]int)
	for i, change := range set.Changes {
		name := changeSection(change.Path)
		byGroup[name] = append(byGroup[name], i)
	}
	// Clipboard text is an allowlist. Never include a target, label, raw
	// path, before/after value, or arbitrary error text from an imported file.
	brief := []string{"Whodis · " + display.Summary}
	for _, name := range []string{"Registration", "DNS", "Certificates", "Services", "Other"} {
		if indexes := byGroup[name]; len(indexes) != 0 {
			display.Groups = append(display.Groups, changeGroup{name, indexes})
			brief = append(brief, fmt.Sprintf("%s · %d", name, len(indexes)))
		}
	}
	display.Brief = strings.Join(brief, "\n")
	return display
}

func changeSection(path string) string {
	// /reports/<escaped target>/<operation>/<section>/...
	parts := strings.SplitN(path, "/", 6)
	if len(parts) < 5 || parts[1] != "reports" {
		return "Other"
	}
	switch parts[4] {
	case "registration":
		return "Registration"
	case "dns":
		return "DNS"
	case "diagnosis":
		if len(parts) == 6 {
			field, _, _ := strings.Cut(parts[5], "/")
			switch field {
			case "dns", "delegation", "tlsa":
				return "DNS"
			case "tls":
				return "Certificates"
			}
		}
		return "Services"
	case "investigation":
		return "Services"
	default:
		return "Other"
	}
}
