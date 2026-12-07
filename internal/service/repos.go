package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/store"
	"github.com/hungnm98/heimdall-cve/internal/vcs"
)

type reposSvc struct{ *base }

func (s *reposSvc) List(ctx context.Context, f store.RepoFilter) (*Page[model.RepoRecord], error) {
	if _, _, err := store.ResolveRepoSort(f.Sort, f.Order); err != nil {
		return nil, sortInvalid(err)
	}
	if f.After != "" {
		if _, err := store.ParseRepoCursor(f); err != nil {
			return nil, invalid("cursor", err.Error())
		}
	}
	limit := ClampLimit(f.Limit)
	f.Limit = limit + 1
	items, err := s.d.Catalog.ListRepos(ctx, f)
	if err != nil {
		return nil, err
	}
	page := &Page[model.RepoRecord]{Items: items}
	if len(items) > limit {
		page.Items = items[:limit]
		page.NextCursor = store.RepoCursor(items[limit-1], f)
	}
	for i := range page.Items {
		counts, err := s.openCounts(ctx, page.Items[i].FullName())
		if err != nil {
			return nil, err
		}
		page.Items[i].OpenBySeverity = counts
	}
	return page, nil
}

// openCounts counts a repo's open findings by severity (one page of repos
// at a time, so the cost is bounded by the page size).
func (s *reposSvc) openCounts(ctx context.Context, repo string) (map[model.Severity]int, error) {
	counts := map[model.Severity]int{}
	err := eachFinding(ctx, s.d.Store, store.FindingFilter{Repo: repo, Status: model.StatusOpen, DefaultBranchOnly: true}, func(f model.Finding) {
		counts[f.Severity]++
	})
	return counts, err
}

func (s *reposSvc) Get(ctx context.Context, fullName, branch string) (*RepoDetail, error) {
	rec, err := s.d.Catalog.GetRepo(ctx, fullName)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	var all, open []model.Finding
	err2 := eachFinding(ctx, s.d.Store, store.FindingFilter{Repo: fullName, Status: model.StatusOpen}, func(f model.Finding) {
		all = append(all, f)
		if f.Branch == branch {
			open = append(open, f)
		}
	})
	if err2 != nil {
		return nil, err2
	}
	if branch != "" && len(open) == 0 && !s.scannedBranch(ctx, fullName, branch) {
		return nil, fmt.Errorf("branch %s of %s: %w", branch, fullName, ErrNotFound)
	}
	if rec == nil {
		// Not in the cached listing (e.g. an ad-hoc repo scan): show it if it has findings.
		if len(open) == 0 {
			return nil, err
		}
		owner, name, _ := strings.Cut(fullName, "/")
		rec = &model.RepoRecord{Repo: model.Repo{Owner: owner, Name: name, Provider: open[0].Provider}}
	}
	d := &RepoDetail{Record: *rec, Branch: branch, Findings: open}
	if rec.TargetID != 0 {
		if spec, err := s.d.Catalog.GetTarget(ctx, rec.TargetID); err == nil {
			d.ConfigBranch = spec.BranchOverrideFor(rec.Name)
		}
	}
	if d.Branches, err = s.branches(ctx, *rec, all); err != nil {
		return nil, err
	}
	d.Record.OpenBySeverity = map[model.Severity]int{}
	for _, f := range open {
		d.Record.OpenBySeverity[f.Severity]++
	}
	for _, f := range open {
		if f.Kind == model.KindRuntime && f.Runtime != nil {
			d.Runtimes = append(d.Runtimes, *f.Runtime)
		}
	}
	d.UpgradePlan = upgradePlan(open)
	return d, nil
}

func (s *reposSvc) scannedBranch(ctx context.Context, repo, branch string) bool {
	_, err := s.d.Store.GetRepoState(ctx, repo, branch)
	return err == nil
}

// branches lists the scanned branches of rec with their open counts: the
// primary branch, branches with open findings, and branches scanned no
// earlier than the primary (a branch no longer scanned stops being updated).
func (s *reposSvc) branches(ctx context.Context, rec model.RepoRecord, open []model.Finding) ([]BranchStatus, error) {
	states, err := s.d.Store.ListRepoStates(ctx, rec.FullName())
	if err != nil {
		return nil, err
	}
	primary := rec.LastRef // the branch actually scanned (may be an override)
	if primary == "" {
		primary = rec.Ref
	}
	if primary == "" {
		primary = rec.DefaultBranch
	}
	idx := map[string]int{}
	var out []BranchStatus
	get := func(name string) *BranchStatus {
		i, ok := idx[name]
		if !ok {
			i = len(out)
			idx[name] = i
			out = append(out, BranchStatus{Name: name, Primary: name == primary, OpenBySeverity: map[model.Severity]int{}})
		}
		return &out[i]
	}
	if primary != "" {
		get(primary)
	}
	for _, f := range open {
		name := f.Branch
		if name == "" {
			name = primary
		}
		get(name).OpenBySeverity[f.Severity]++
	}
	var primaryAt time.Time
	for _, st := range states {
		if st.Ref == primary {
			primaryAt = st.ScannedAt
		}
	}
	for _, st := range states {
		if _, ok := idx[st.Ref]; ok || !st.ScannedAt.Before(primaryAt) {
			b := get(st.Ref)
			b.HeadSHA, b.ScannedAt = st.HeadSHA, st.ScannedAt
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Primary != out[j].Primary {
			return out[i].Primary
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// upgradePlan folds dependency findings into one line per manifest+package,
// worst severity first.
func upgradePlan(findings []model.Finding) []model.UpgradeItem {
	idx := map[string]int{}
	var out []model.UpgradeItem
	for _, f := range findings {
		if f.Kind != model.KindDependency {
			continue
		}
		key := f.ManifestPath + "\x00" + f.Package.Key()
		i, ok := idx[key]
		if !ok {
			idx[key] = len(out)
			out = append(out, model.UpgradeItem{
				Package: f.Package, Manifest: f.ManifestPath, Direct: f.Direct, Severity: f.Severity,
				Recommended: f.RecommendedVersion, Bump: f.Bump, Advice: f.Advice,
			})
			i = len(out) - 1
		}
		it := &out[i]
		if f.AdvisoryID != "" {
			it.Advisories = append(it.Advisories, f.AdvisoryID)
		}
		if f.Severity.Rank() > it.Severity.Rank() {
			it.Severity = f.Severity
		}
		if it.Recommended == "" && f.RecommendedVersion != "" {
			it.Recommended, it.Bump, it.Advice = f.RecommendedVersion, f.Bump, f.Advice
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity.Rank() > out[j].Severity.Rank() })
	return out
}

func (s *reposSvc) SearchBranches(ctx context.Context, fullName, q string, limit int) ([]string, error) {
	rec, err := s.d.Catalog.GetRepo(ctx, fullName)
	if err != nil {
		return nil, err
	}
	spec, err := s.d.Catalog.GetTarget(ctx, rec.TargetID)
	if err != nil {
		return nil, err
	}
	if s.d.ProviderFor == nil {
		return nil, ErrUnavailable
	}
	p, err := s.d.ProviderFor(ctx, spec.Target)
	if err != nil {
		return nil, &UpstreamError{Err: err}
	}
	bl, ok := p.(vcs.BranchLister)
	if !ok {
		return nil, fmt.Errorf("provider %s cannot list branches: %w", p.Name(), ErrUnavailable)
	}
	all, err := bl.ListBranches(ctx, rec.Repo)
	if err != nil {
		return nil, &UpstreamError{Err: err}
	}
	q = strings.ToLower(strings.TrimSpace(q))
	out := []string{}
	for _, b := range all {
		if strings.Contains(strings.ToLower(b), q) {
			out = append(out, b)
		}
	}
	sort.Strings(out)
	if limit = ClampLimit(limit); len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *reposSvc) SetScanBranch(ctx context.Context, actor Actor, fullName, branch string) (*model.RepoRecord, error) {
	branch = strings.TrimSpace(branch)
	if branch != "" && !validBranchName(branch) {
		return nil, invalid("branch", "not a valid branch name")
	}
	rec, err := s.d.Catalog.GetRepo(ctx, fullName)
	if err != nil {
		return nil, err
	}
	if err := s.d.Catalog.SetRepoScanBranch(ctx, fullName, branch); err != nil {
		return nil, err
	}
	s.audit(ctx, actor, "repo.scan_branch", "repo", fullName, map[string]any{"from": rec.ScanBranch, "to": branch})
	rec.ScanBranch = branch
	return rec, nil
}

// validBranchName is a conservative git check-ref-format for branch names.
func validBranchName(b string) bool {
	if len(b) > 255 || strings.HasPrefix(b, "-") || strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") ||
		strings.HasSuffix(b, ".") || strings.HasSuffix(b, ".lock") || strings.Contains(b, "..") ||
		strings.Contains(b, "//") || strings.Contains(b, "@{") || b == "@" {
		return false
	}
	for _, r := range b {
		if r <= ' ' || r == 0x7f || strings.ContainsRune("~^:?*[\\", r) {
			return false
		}
	}
	return true
}
