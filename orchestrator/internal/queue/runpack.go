// SPDX-License-Identifier: Apache-2.0

package queue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/config"
	"github.com/homelab-next/homelab-next/orchestrator/internal/profile"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
	"github.com/homelab-next/homelab-next/orchestrator/internal/store"
)

// PackBuilder is the scheduler's view of package runpack: a pack, or the pack_notice.
type PackBuilder interface {
	Pack(ctx context.Context, req runpack.Request) (*runpack.Pack, string)
}

// widerPack is the reason of a run whose pack records a grant the controller did not render.
const widerPack = "internal: the run pack records a grant this run was not rendered with"

// wantsPack: a pack is red, so only a local_only profile of the agent runner gets one (ADR-0068
// decision 1), whatever a registry reloaded since controller check says.
func (sch *Scheduler) wantsPack(p *profile.Profile) bool {
	return sch.cfg.Packs != nil && p.PromptContext.RunPack && p.LocalOnly &&
		(sch.cfg.PackAgent == nil || sch.cfg.PackAgent(p.AgentKey))
}

// holdPack gives d's session the recorded pack's text and grants (ADR-0068 decisions 4, 5 and
// 11). Without a pack an ordinary run keeps the prompt prepare built, with a notice. It returns
// why the job cannot run: a memory pass with no pack, or a pack that records more than the run
// was rendered with.
func (sch *Scheduler) holdPack(ctx context.Context, d *dispatch) string {
	job, s := d.job, &d.session
	if !d.wantPack {
		// a profile switched off since an earlier dispatch: the row names no pack any more
		if job.PackID != "" || job.PackNotice != "" {
			sch.recordPack(job.RunID, store.PackRecord{SHA256: promptDigest(s.Prompt), Bytes: len(s.Prompt)})
		}
		return ""
	}
	req := runpack.Request{
		RunID: job.RunID, AgentKey: job.AgentKey, Lane: s.Lane, Purpose: d.purpose, TraceID: job.TraceID,
		Grants: runpack.GrantSet{Toolsets: append([]string{}, s.Toolsets...), Servers: []runpack.Server{}},
	}
	for _, id := range slices.Sorted(maps.Keys(s.Servers)) {
		req.Grants.Servers = append(req.Grants.Servers, runpack.Server{ID: id, Kind: kindOf(id, s.Servers[id])})
	}
	pass := d.purpose == runpack.PurposeConsolidate
	if pass {
		runs, notice := sch.passRuns(job.AgentKey)
		if notice == runpack.OverBound {
			return sch.noPassPack(d, notice) + fmt.Sprintf(": more than %d finished runs in keep_days", maxPassRuns)
		}
		if notice != "" {
			return sch.noPassPack(d, notice)
		}
		req.Runs = runs
	} else {
		req.Dispatch = &runpack.Dispatch{Text: d.packText, SHA256: runpack.Digest(d.packText)}
	}
	pack, notice := sch.cfg.Packs.Pack(ctx, req)
	// cancelled meanwhile: nothing of the pack is the run's. The attempt chain ends it as any
	// cancelled run, and starts no session, a memory pass's included: the pool starts none under
	// an ended context
	if errors.Is(ctx.Err(), context.Canceled) {
		return ""
	}
	if pack != nil {
		// a memory pass holds no toolset and no server, whatever its pack records
		toolsets, servers, err := []string{runner.NoTools}, map[string]runner.Server{}, error(nil)
		if !pass {
			toolsets, servers, err = narrowed(*s, pack.Grants)
		}
		if err != nil {
			sch.recordPack(job.RunID, store.PackRecord{SHA256: promptDigest(s.Prompt), Bytes: len(s.Prompt)})
			return widerPack
		}
		s.Prompt, s.Toolsets, s.Servers = pack.Prompt, toolsets, servers
		if pack.Data != nil {
			s.Pack = &runner.PackInput{ID: pack.ID, Data: pack.Data}
		}
		if pass {
			// the pass's budgets in place of the profile's, for the session, the run's limit and
			// its token alike; the profile's own max_runtime_s still holds
			own := *d.prof
			own.Budgets = pack.Budgets
			d.prof = own.WithinRuntime(sch.jobDeadline())
			s.Budgets = sessionBudgets(d.prof)
		}
		if sch.cfg.Reports != nil {
			s.ReportPath = sch.cfg.Reports.Copy(job.RunID)
		}
		sch.recordPack(job.RunID, store.PackRecord{PackID: pack.ID, SHA256: promptDigest(s.Prompt), Bytes: len(s.Prompt)})
		return ""
	}
	if pass {
		if n := runpack.RequestBytes(req); notice == runpack.OverBound && n > runpack.MaxRequestBytes {
			return sch.noPassPack(d, notice) + fmt.Sprintf(": the request of %d finished runs is %d bytes, at most %d",
				len(req.Runs), n, runpack.MaxRequestBytes)
		}
		return sch.noPassPack(d, notice)
	}
	sch.counters.packLeftOutOf(job.AgentKey, notice)
	sch.recordPack(job.RunID, store.PackRecord{Notice: notice, SHA256: promptDigest(s.Prompt), Bytes: len(s.Prompt)})
	sch.logf("queue: run=%s agent=%s pack_notice=%s: dispatched with the controller's own prompt", job.RunID, job.AgentKey, notice)
	return ""
}

// noPassPack records why a memory pass has no pack and returns why it cannot run.
func (sch *Scheduler) noPassPack(d *dispatch, notice string) string {
	sch.counters.packLeftOutOf(d.job.AgentKey, notice)
	sch.recordPack(d.job.RunID, store.PackRecord{Notice: notice, SHA256: promptDigest(d.session.Prompt), Bytes: len(d.session.Prompt)})
	sch.logf("queue: run=%s agent=%s pack_notice=%s: a memory pass needs its pack", d.job.RunID, d.job.AgentKey, notice)
	return "pack-" + notice
}

// maxPassRuns is the most job rows a pass is given: the helper takes a list of 5000 as a cut one.
const maxPassRuns = 4999

// passRuns are a memory pass's job rows: the finished runs of its agent key that a run's records
// are still kept for, or the pack_notice.
func (sch *Scheduler) passRuns(agentKey string) ([]runpack.Run, string) {
	keep := sch.cfg.PackKeepDays
	if keep <= 0 {
		keep = config.DefaultKeepDays
	}
	rows, err := sch.cfg.Store.FinishedRuns(agentKey, time.Now().AddDate(0, 0, -keep), maxPassRuns+1)
	switch {
	case err != nil:
		sch.logf("queue: agent=%s cannot read its finished runs: %v", agentKey, err)
		return nil, runpack.UnitFailed
	case len(rows) > maxPassRuns:
		// a part of them would skip runs for good
		return nil, runpack.OverBound
	}
	out := make([]runpack.Run, len(rows))
	for i, r := range rows {
		out[i] = runpack.Run{RunID: r.RunID, SessionID: r.SessionID, State: string(r.State), Shadow: r.Shadow, FinishedAt: r.FinishedAt}
	}
	return out, ""
}

// PassReady reports whether a memory pass of agentKey would get its pack as the profiles are now.
func (sch *Scheduler) PassReady(agentKey string) bool {
	p, err := sch.resolve(agentKey)
	return err == nil && sch.wantsPack(p)
}

func (sch *Scheduler) recordPack(runID string, p store.PackRecord) {
	if err := sch.cfg.Store.UpdatePackRecord(runID, p); err != nil {
		sch.logf("queue: run=%s cannot record the run pack: %v", runID, err)
	}
}

// promptDigest is prompt_sha256 in the job row's form (prompt.Meta.SHA256).
func promptDigest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func kindOf(id string, s runner.Server) string {
	if s.Kind == "" {
		return id
	}
	return s.Kind
}

var errWider = errors.New("wider than rendered")

// narrowed is s's toolsets and servers as the pack records them: each of them one s already has,
// the server's own definition taken from s, never from the pack. No toolset at all is the
// explicit runner.NoTools. A session with the runner's own server set (nil) keeps it.
func narrowed(s runner.Session, g runpack.GrantSet) ([]string, map[string]runner.Server, error) {
	for _, t := range g.Toolsets {
		if t != runner.NoTools && !slices.Contains(s.Toolsets, t) {
			return nil, nil, errWider
		}
	}
	toolsets := slices.Clone(g.Toolsets)
	if len(toolsets) == 0 {
		toolsets = []string{runner.NoTools}
	}
	var servers map[string]runner.Server
	if s.Servers != nil {
		servers = map[string]runner.Server{}
	}
	for _, x := range g.Servers {
		own, ok := s.Servers[x.ID]
		if !ok || kindOf(x.ID, own) != x.Kind {
			return nil, nil, errWider
		}
		servers[x.ID] = own
	}
	return toolsets, servers, nil
}
