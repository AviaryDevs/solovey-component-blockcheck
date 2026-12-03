package blockcheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/AviaryDevs/solovey-host/operationref"
)

func TestHistoryCaptureIsBoundedAndDoesNotMutateLiveEvidence(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	finish := start.Add(time.Second)
	catalog := Catalog{Groups: []Group{{ID: "voice", Targets: []Target{{Name: "Voice test", Host: "fixture.example", Role: "connection control"}}},
		{ID: "skip", Disabled: true}}}
	capture := NewHistoryCapture(catalog, SuiteRequest{All: true, RunRequest: RunRequest{Family: IPv4}})
	capture.Observe(SuiteEvent{Kind: "started", StartedAt: &start, Job: operationref.Job{Reference: operationref.NewReference(ID, "catalog", "run-fixture")}})
	group := GroupProgress{ID: "voice", Completed: 2, Total: 3}
	row := Result{Cell: Cell{Target: 0, Probe: HTTPS}, TargetRef: "target", Stage: StageTLS, Status: ConnectionReset,
		AttemptedAddress: "9.9.9.9", Socket: &SocketEvidence{Egress: "snell", Interface: "fixture0"},
		DNSSocket: &SocketEvidence{Egress: "resolver-outbound", Interface: "fixture1"}}
	startMS := int64(0)
	timed := Result{Cell: Cell{Target: 0, Probe: HTTP3}, TargetRef: "target", Stage: StageHTTP, Status: HTTPResponse, HTTPStatus: 204, HTTPResponseStartMS: &startMS}
	capture.Observe(SuiteEvent{Kind: "progress", Group: &group, Rows: []Result{row, timed}})
	_, entry := capture.Observe(SuiteEvent{Kind: "group", Group: &group, Report: &Report{GroupID: "voice", StartedAt: start, FinishedAt: finish}})
	run, _ := capture.Observe(SuiteEvent{Kind: "finished", FinishedAt: &finish, Job: operationref.Job{Phase: "CANCELED"}})
	if entry == nil || len(run.Groups) != 0 {
		t.Fatal("capture did not hand off the group independently")
	}
	run.Groups = append(run.Groups, *entry)
	data, err := json.Marshal(History{Version: 1, Runs: []HistoryRun{*run}})
	if err != nil || bytes.Contains(data, []byte(row.AttemptedAddress)) || bytes.Contains(data, []byte(row.Socket.Interface)) || bytes.Contains(data, []byte(row.DNSSocket.Interface)) {
		t.Fatalf("history retained network address or interface: %s (%v)", data, err)
	}
	if row.Socket.Interface != "fixture0" || row.AttemptedAddress != "9.9.9.9" {
		t.Fatal("history touched live evidence")
	}
	stored, err := DecodeHistory(data, finish)
	if err != nil || len(stored.Runs) != 1 || len(stored.Runs[0].Groups) != 1 || len(stored.Runs[0].GroupIDs) != 1 {
		t.Fatalf("bad history: %+v, %v", stored, err)
	}
	got := stored.Runs[0]
	if got.Phase != "CANCELED" || got.Depth != Quick || len(got.Groups[0].Report.Results) != 2 || got.Groups[0].Report.Results[0].Status != ConnectionReset || got.Groups[0].Targets[0].Role != "connection control" {
		t.Fatalf("lost partial evidence: %+v", got)
	}
	if stored := got.Groups[0].Report.Results[0]; stored.Socket.Egress != "snell" || stored.DNSSocket.Egress != "resolver-outbound" {
		t.Fatalf("lost comparable socket evidence: %+v", stored)
	}
	if duration := got.Groups[0].Report.Results[1].HTTPResponseStartMS; duration == nil || *duration != 0 {
		t.Fatal("history dropped an observed zero response-start duration")
	}
	if stripped := (Report{Results: []Result{row}}).Redacted(); stripped.Results[0].AttemptedAddress != "" {
		t.Fatal("copy retained the attempted address")
	}
}

func TestHistoryDropsOversizeGroupAsAUnitAndPrunesOldRuns(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	finish := start.Add(time.Second)
	capture := NewHistoryCapture(Catalog{Groups: []Group{{ID: "large"}, {ID: "small"}}}, SuiteRequest{All: true})
	capture.Observe(SuiteEvent{Kind: "started", StartedAt: &start, Job: operationref.Job{Reference: operationref.NewReference(ID, "catalog", "run-current")}})
	large := GroupProgress{ID: "large"}
	capture.Observe(SuiteEvent{Kind: "progress", Group: &large, Rows: []Result{{Status: OK}, {Reason: strings.Repeat("x", MaxHistoryGroupBytes)}}})
	if _, item := capture.Observe(SuiteEvent{Kind: "group", Group: &large, Report: &Report{GroupID: "large"}}); item != nil {
		t.Fatal("unexpected truncated group")
	}
	small := GroupProgress{ID: "small"}
	capture.Observe(SuiteEvent{Kind: "progress", Group: &small, Rows: []Result{{Status: OK}}})
	_, item := capture.Observe(SuiteEvent{Kind: "group", Group: &small, Report: &Report{GroupID: "small"}})
	run, _ := capture.Observe(SuiteEvent{Kind: "finished", FinishedAt: &finish, Job: operationref.Job{Phase: "COMPLETED"}})
	if item == nil || item.Report.GroupID != "small" || run.Omitted != 1 {
		t.Fatalf("oversize group displaced small group: %+v", run)
	}
	old := start.Add(-MaxHistoryAge)
	data, err := json.Marshal(History{Version: 1, Runs: []HistoryRun{*run, {ID: "old", StartedAt: old, FinishedAt: old}}})
	history, decoded := DecodeHistory(data, finish)
	if err != nil || decoded != nil || len(history.Runs) != 1 || history.Runs[0].ID != run.ID {
		t.Fatalf("wrong legacy retention: %+v (%v, %v)", history, err, decoded)
	}
}

func TestHistoryKeepsConfiguredSTUNPortsFromTheRunRevision(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	group := Group{ID: "voice", Targets: []Target{
		{Name: "Standard", Host: "voice.example", Role: "voice", Port: 3478},
		{Name: "Alternate", Host: "voice.example", Role: "voice", Port: 19302},
	}}
	capture := NewHistoryCapture(Catalog{Groups: []Group{group}}, SuiteRequest{All: true})
	capture.Observe(SuiteEvent{Kind: "started", StartedAt: &start, Job: operationref.Job{Reference: operationref.NewReference(ID, "catalog", "ports")}})
	progress := GroupProgress{ID: group.ID}
	capture.Observe(SuiteEvent{Kind: "progress", Group: &progress, Rows: []Result{{Cell: Cell{Target: 0, Probe: STUN}}, {Cell: Cell{Target: 1, Probe: STUN}}}})
	_, entry := capture.Observe(SuiteEvent{Kind: "group", Group: &progress, Report: &Report{GroupID: group.ID}})
	group.Targets[0].Port = 19302 // subsequent catalog edit does not relabel an old result
	targets := entry.Targets
	if len(targets) != 2 || targets[0].Port != 3478 || targets[1].Port != 19302 || targets[1].Name != "Alternate" {
		t.Fatalf("wrong endpoint metadata: %+v", targets)
	}
}
