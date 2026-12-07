package core

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/vcs"
)

// plan resolves the targets into repo branches and the commit each points
// to. branchSets maps a repo to its extra branches when the full set is
// known (listing succeeded): findings of other extra branches are closed.
func (p *Pipeline) plan(ctx context.Context, req ScanRequest, prog Progress, run *model.ScanRun) (results []*repoResult, branchSets map[string][]string, gone []string) {
	branchSets = map[string][]string{}
	primaries, gone := p.resolve(ctx, req, prog, run)
	p.parallel(primaries, func(r *repoResult) { p.applyBranchOverride(ctx, r, prog) })
	for _, r := range primaries {
		results = append(results, r)
		extras, complete := p.extraBranches(ctx, r, prog)
		for _, b := range extras {
			repo := r.repo
			repo.Ref = b
			results = append(results, &repoResult{repo: repo, branch: b, target: r.target, prov: r.prov, targetID: r.targetID})
		}
		if complete {
			branchSets[r.repo.FullName()] = extras
		}
	}
	p.parallel(results, func(r *repoResult) {
		if r.sha != "" { // resolved by applyBranchOverride
			return
		}
		sha, err := r.prov.ResolveRef(ctx, r.repo, r.repo.Ref)
		switch {
		case err == nil:
			r.sha = sha
		case r.branch != "" && errors.Is(err, vcs.ErrNotFound):
			r.missing = true
		default:
			r.fail(prog, "resolve %s: %v", r.repo.Ref, err)
		}
	})
	out := results[:0]
	for _, r := range results {
		if !r.missing {
			out = append(out, r)
			continue
		}
		prog.Event("info", r.repo.FullName(), fmt.Sprintf("branch %s does not exist: skipped", r.branch))
		if keep, ok := branchSets[r.repo.FullName()]; ok {
			branchSets[r.repo.FullName()] = without(keep, r.branch)
		}
	}
	if extra := len(out) - countPrimary(out); extra > 0 {
		prog.Event("info", "", fmt.Sprintf("%d extra branches to scan", extra))
	}
	return out, branchSets, gone
}

// applyBranchOverride makes r's override branch (the repo's scan branch set
// in the web app, else the target's branch_overrides) its primary branch
// when the branch exists; otherwise r keeps its branch. It also records the
// primary branch of the previous scan (r.prevRef).
func (p *Pipeline) applyBranchOverride(ctx context.Context, r *repoResult, prog Progress) {
	var b string
	if p.Catalog != nil && r.targetID != 0 {
		if rec, err := p.Catalog.GetRepo(ctx, r.repo.FullName()); err == nil {
			b, r.prevRef = rec.ScanBranch, rec.LastRef
		}
	}
	if b == "" {
		b = r.target.BranchOverrideFor(r.repo.Name)
	}
	if b == "" || b == r.repo.Ref {
		return
	}
	sha, err := r.prov.ResolveRef(ctx, r.repo, b)
	switch {
	case err == nil:
		r.repo.Ref, r.sha = b, sha
	case errors.Is(err, vcs.ErrNotFound):
		prog.Event("info", r.repo.FullName(), fmt.Sprintf("branch %s does not exist: scanning %s", b, r.repo.Ref))
	default:
		prog.Event("warn", r.repo.FullName(), fmt.Sprintf("resolve %s: %v (scanning %s)", b, err, r.repo.Ref))
	}
}

// primarySwitched turns the "fixed" findings of repos whose primary branch
// changed since their previous scan into "removed": they were not fixed,
// the branch they were found on is just no longer the one scanned.
func (p *Pipeline) primarySwitched(ctx context.Context, results []*repoResult, diff *model.Diff, prog Progress) {
	switched := map[string]string{} // repo → previous branch
	for _, r := range results {
		if r.branch == "" && !r.failed && r.prevRef != "" && r.prevRef != r.repo.Ref {
			switched[r.repo.FullName()] = r.prevRef
		}
	}
	if len(switched) == 0 {
		return
	}
	kept := diff.Fixed[:0]
	moved := map[string]int{}
	for _, f := range diff.Fixed {
		if _, ok := switched[f.Repo]; !ok || f.Branch != "" {
			kept = append(kept, f)
			continue
		}
		if err := p.Store.SetFindingStatus(ctx, f.ID, model.StatusRemoved); err != nil {
			prog.Event("warn", f.Repo, fmt.Sprintf("mark %s removed: %v", f.ID, err))
			kept = append(kept, f)
			continue
		}
		moved[f.Repo]++
	}
	diff.Fixed = kept
	for repo, prev := range switched {
		prog.Event("info", repo, fmt.Sprintf("primary branch changed from %s: %d findings only on %s closed as removed, not fixed", prev, moved[repo], prev))
	}
}

func countPrimary(rs []*repoResult) int {
	n := 0
	for _, r := range rs {
		if r.branch == "" {
			n++
		}
	}
	return n
}

// extraBranches expands the target's branch names and globs for r, without
// its primary branch, sorted and capped. complete is false when a listing
// needed for a glob failed (the set of branches is then unknown).
func (p *Pipeline) extraBranches(ctx context.Context, r *repoResult, prog Progress) (extras []string, complete bool) {
	pats := r.target.Branches
	if len(pats) == 0 {
		return nil, true
	}
	complete = true
	var listed []string
	if slicesAny(pats, isGlob) {
		bl, ok := r.prov.(vcs.BranchLister)
		var err error
		switch {
		case !ok:
			err = fmt.Errorf("provider %s cannot list branches", r.prov.Name())
		default:
			listed, err = bl.ListBranches(ctx, r.repo)
		}
		if err != nil {
			prog.Event("warn", r.repo.FullName(), fmt.Sprintf("list branches: %v (branch globs skipped)", err))
			complete = false
		}
	}
	set := map[string]bool{}
	for _, pat := range pats {
		if !isGlob(pat) {
			set[pat] = true
			continue
		}
		for _, name := range listed {
			if ok, _ := path.Match(pat, name); ok {
				set[name] = true
			}
		}
	}
	delete(set, r.repo.Ref)
	for b := range set {
		extras = append(extras, b)
	}
	sort.Strings(extras)
	if limit := r.target.BranchCap(); len(extras) > limit {
		prog.Event("warn", r.repo.FullName(), fmt.Sprintf("%d branches match, scanning the first %d (max_branches)", len(extras), limit))
		extras = extras[:limit]
	}
	return extras, complete
}

// changedOnly keeps the branches whose commit differs from their last
// successful scan. Failures are left to full scans (a poll stays quiet).
func (p *Pipeline) changedOnly(ctx context.Context, rs []*repoResult, prog Progress) []*repoResult {
	var out []*repoResult
	for _, r := range rs {
		if r.failed {
			continue
		}
		st, err := p.Store.GetRepoState(ctx, r.repo.FullName(), r.repo.Ref)
		if err == nil && st.HeadSHA == r.sha {
			continue
		}
		prog.Event("info", r.scope(), fmt.Sprintf("%s moved to %.7s", r.repo.Ref, r.sha))
		out = append(out, r)
	}
	return out
}

func isGlob(s string) bool { return strings.ContainsAny(s, "*?[") }

func slicesAny(s []string, f func(string) bool) bool {
	for _, v := range s {
		if f(v) {
			return true
		}
	}
	return false
}

func without(s []string, v string) []string {
	out := make([]string, 0, len(s))
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}
