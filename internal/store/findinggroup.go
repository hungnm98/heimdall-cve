package store

import (
	"cmp"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/model"
)

// FindingGroup aggregates the findings of one advisory (a CVE, GHSA, GO-...
// or EOL-<runtime>-<cycle> ID) across repos: the findings page grouped view.
type FindingGroup struct {
	AdvisoryID string
	Kind       model.FindingKind
	Aliases    []string
	Summary    string
	Severity   model.Severity // the worst of its findings
	Priority   float64        // the highest of its findings
	EPSS       float64
	InKEV      bool
	Malicious  bool
	Packages   []string // distinct package (or runtime) names, sorted
	Repos      int      // distinct repos
	Findings   int
	FirstSeen  time.Time // earliest
}

// GroupSort is the key ListFindingGroups orders by. Every order ends with the
// advisory ID in the same direction, so it is total and keyset pagination is stable.
//
//	severity  worst severity, then repo count (default desc)
//	priority  highest priority (default desc)
//	repos     repo count (default desc)
//	advisory  advisory ID (default asc)
type GroupSort string

const (
	GroupSortSeverity GroupSort = "severity"
	GroupSortPriority GroupSort = "priority"
	GroupSortRepos    GroupSort = "repos"
	GroupSortAdvisory GroupSort = "advisory"
)

// ResolveGroupSort applies the defaults (severity, then the key's default
// order) and validates both values.
func ResolveGroupSort(sort GroupSort, order SortOrder) (GroupSort, SortOrder, error) {
	switch sort {
	case "":
		sort = GroupSortSeverity
	case GroupSortSeverity, GroupSortPriority, GroupSortRepos, GroupSortAdvisory:
	default:
		return "", "", &SortError{Field: "sort", Msg: "must be severity, priority, repos or advisory"}
	}
	if order == "" {
		order = OrderDesc
		if sort == GroupSortAdvisory {
			order = OrderAsc
		}
	}
	if order != OrderAsc && order != OrderDesc {
		return "", "", &SortError{Field: "order", Msg: "must be asc or desc"}
	}
	return sort, order, nil
}

// GroupKey is a group's position in one sort order: the decoded form of a cursor.
type GroupKey struct {
	Sort     GroupSort
	Order    SortOrder
	Rank     int     // severity
	Repos    int     // severity, repos
	Priority float64 // priority
	ID       string  // advisory ID
}

// GroupKeyOf returns g's key in the given (resolved) order.
func GroupKeyOf(g FindingGroup, sort GroupSort, order SortOrder) GroupKey {
	k := GroupKey{Sort: sort, Order: order, ID: g.AdvisoryID}
	switch sort {
	case GroupSortSeverity:
		k.Rank, k.Repos = g.Severity.Rank(), g.Repos
	case GroupSortPriority:
		k.Priority = g.Priority
	case GroupSortRepos:
		k.Repos = g.Repos
	}
	return k
}

// Compare orders two keys of the same sort: < 0 when a is listed before b.
func (a GroupKey) Compare(b GroupKey) int {
	var c int
	switch a.Sort {
	case GroupSortSeverity:
		c = cmp.Or(cmp.Compare(a.Rank, b.Rank), cmp.Compare(a.Repos, b.Repos))
	case GroupSortPriority:
		c = cmp.Compare(a.Priority, b.Priority)
	case GroupSortRepos:
		c = cmp.Compare(a.Repos, b.Repos)
	}
	c = cmp.Or(c, cmp.Compare(a.ID, b.ID))
	if a.Order == OrderDesc {
		c = -c
	}
	return c
}

const groupCursorVersion = "g1"

// GroupCursor returns the keyset cursor positioned after g in flt's order.
func GroupCursor(g FindingGroup, flt FindingFilter) string {
	sort, order, _ := ResolveGroupSort(GroupSort(flt.Sort), flt.Order)
	k := GroupKeyOf(g, sort, order)
	parts := []string{groupCursorVersion, string(sort), string(order),
		strconv.Itoa(k.Rank), strconv.Itoa(k.Repos), strconv.FormatFloat(k.Priority, 'g', -1, 64), k.ID}
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Join(parts, "\x00")))
}

// ParseGroupCursor decodes flt.After for a group listing. It fails when the
// cursor is malformed or was issued for another sort or order than flt's.
func ParseGroupCursor(flt FindingFilter) (GroupKey, error) {
	sort, order, err := ResolveGroupSort(GroupSort(flt.Sort), flt.Order)
	if err != nil {
		return GroupKey{}, err
	}
	b, err := base64.RawURLEncoding.DecodeString(flt.After)
	if err != nil {
		return GroupKey{}, errors.New("malformed cursor")
	}
	p := strings.Split(string(b), "\x00")
	if len(p) != 7 || p[0] != groupCursorVersion || p[1] != string(sort) || p[2] != string(order) {
		return GroupKey{}, ErrStaleCursor
	}
	k := GroupKey{Sort: sort, Order: order, ID: p[6]}
	var e1, e2, e3 error
	k.Rank, e1 = strconv.Atoi(p[3])
	k.Repos, e2 = strconv.Atoi(p[4])
	k.Priority, e3 = strconv.ParseFloat(p[5], 64)
	if e1 != nil || e2 != nil || e3 != nil {
		return GroupKey{}, errors.New("malformed cursor")
	}
	return k, nil
}

// SeverityOfRank is the inverse of model.Severity.Rank.
func SeverityOfRank(r int) model.Severity {
	for _, s := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow} {
		if s.Rank() == r {
			return s
		}
	}
	return model.SeverityUnknown
}
