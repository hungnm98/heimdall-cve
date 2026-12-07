package store

import (
	"cmp"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/model"
)

// RepoSort is the key ListRepos orders by.
//
//	name          full name (the default, ascending)
//	last_scanned  LastScannedAt, never-scanned repos counting as the oldest,
//	              then full name, both in the requested order
//	risk          open primary-branch findings: KEV count, then critical,
//	              high, medium, low counts (default desc: most at risk first),
//	              then full name in the opposite order (A→Z when desc)
//	review        risk score of the latest agent review (default desc),
//	              never-reviewed repos counting as the lowest, then full name
//	              in the opposite order (A→Z when desc)
type RepoSort string

const (
	RepoSortName        RepoSort = "name"
	RepoSortLastScanned RepoSort = "last_scanned"
	RepoSortRisk        RepoSort = "risk"
	RepoSortReview      RepoSort = "review"
)

// RepoRisk is a repo's risk sort key: open KEV, critical, high, medium and
// low findings of its primary branch.
func RepoRisk(r model.RepoRecord) [5]int {
	return [5]int{r.OpenKEV, r.OpenBySeverity[model.SeverityCritical], r.OpenBySeverity[model.SeverityHigh],
		r.OpenBySeverity[model.SeverityMedium], r.OpenBySeverity[model.SeverityLow]}
}

// ResolveRepoSort applies the defaults (name asc; last_scanned desc) and
// validates both values.
func ResolveRepoSort(sort RepoSort, order SortOrder) (RepoSort, SortOrder, error) {
	switch sort {
	case "":
		sort = RepoSortName
	case RepoSortName, RepoSortLastScanned, RepoSortRisk, RepoSortReview:
	default:
		return "", "", &SortError{Field: "sort", Msg: "must be name, last_scanned, risk or review"}
	}
	switch {
	case order == "" && sort == RepoSortName:
		order = OrderAsc
	case order == "":
		order = OrderDesc
	case order != OrderAsc && order != OrderDesc:
		return "", "", &SortError{Field: "order", Msg: "must be asc or desc"}
	}
	return sort, order, nil
}

// RepoKey is a repo's position in one sort order: the decoded form of a cursor.
type RepoKey struct {
	Sort    RepoSort
	Order   SortOrder
	Scanned *time.Time // last_scanned; nil = never
	Risk    [5]int     // risk (see RepoRisk)
	Review  *float64   // review score; nil = never reviewed
	Name    string     // full name
}

// RepoKeyOf returns r's key in the given (resolved) order.
func RepoKeyOf(r model.RepoRecord, sort RepoSort, order SortOrder) RepoKey {
	k := RepoKey{Sort: sort, Order: order, Name: r.FullName()}
	switch sort {
	case RepoSortLastScanned:
		k.Scanned = r.LastScannedAt
	case RepoSortRisk:
		k.Risk = RepoRisk(r)
	case RepoSortReview:
		k.Review = r.ReviewScore
	}
	return k
}

// Compare orders two keys of the same sort: < 0 when a is listed before b.
func (a RepoKey) Compare(b RepoKey) int {
	c := 0
	if a.Sort == RepoSortRisk {
		if c = slices.Compare(a.Risk[:], b.Risk[:]); c == 0 {
			c = -cmp.Compare(a.Name, b.Name) // names run opposite to risk
		}
	} else if a.Sort == RepoSortReview {
		switch {
		case a.Review == nil && b.Review == nil:
		case a.Review == nil:
			c = -1
		case b.Review == nil:
			c = 1
		default:
			c = cmp.Compare(*a.Review, *b.Review)
		}
		if c == 0 {
			c = -cmp.Compare(a.Name, b.Name) // names run opposite to the score
		}
	} else if a.Sort == RepoSortLastScanned {
		switch {
		case a.Scanned == nil && b.Scanned == nil:
		case a.Scanned == nil:
			c = -1
		case b.Scanned == nil:
			c = 1
		default:
			c = a.Scanned.Compare(*b.Scanned)
		}
	}
	if c == 0 {
		c = cmp.Compare(a.Name, b.Name)
	}
	if a.Order == OrderDesc {
		c = -c
	}
	return c
}

const repoCursorVersion = "r2"

// RepoCursor returns the keyset cursor positioned after r in f's order. For
// the default order (name asc) it is the repo's full name, as before sorting
// existed; other orders get an opaque cursor.
func RepoCursor(r model.RepoRecord, f RepoFilter) string {
	sort, order, _ := ResolveRepoSort(f.Sort, f.Order)
	if sort == RepoSortName && order == OrderAsc {
		return r.FullName()
	}
	scanned := "" // the sort's own key: last scan time, risk counts or review score
	switch {
	case sort == RepoSortLastScanned && r.LastScannedAt != nil:
		scanned = r.LastScannedAt.UTC().Format(time.RFC3339Nano)
	case sort == RepoSortRisk:
		risk := RepoRisk(r)
		parts := make([]string, len(risk))
		for i, n := range risk {
			parts[i] = strconv.Itoa(n)
		}
		scanned = strings.Join(parts, ",")
	case sort == RepoSortReview && r.ReviewScore != nil:
		scanned = strconv.FormatFloat(*r.ReviewScore, 'g', -1, 64)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Join(
		[]string{repoCursorVersion, string(sort), string(order), scanned, r.FullName()}, "\x00")))
}

// ParseRepoCursor decodes f.After. It fails when the cursor is malformed or
// was issued for another sort or order than f's (ErrStaleCursor).
func ParseRepoCursor(f RepoFilter) (RepoKey, error) {
	sort, order, err := ResolveRepoSort(f.Sort, f.Order)
	if err != nil {
		return RepoKey{}, err
	}
	k := RepoKey{Sort: sort, Order: order}
	// A full name (owner/name) never decodes as base64url: it holds a '/'.
	if strings.Contains(f.After, "/") {
		if sort != RepoSortName || order != OrderAsc {
			return RepoKey{}, ErrStaleCursor
		}
		k.Name = f.After
		return k, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(f.After)
	if err != nil {
		return RepoKey{}, errors.New("malformed cursor")
	}
	parts := strings.Split(string(b), "\x00")
	if len(parts) != 5 || parts[0] != repoCursorVersion {
		return RepoKey{}, errors.New("malformed cursor")
	}
	if parts[1] != string(sort) || parts[2] != string(order) {
		return RepoKey{}, ErrStaleCursor
	}
	switch {
	case sort == RepoSortReview:
		if parts[3] != "" {
			v, err := strconv.ParseFloat(parts[3], 64)
			if err != nil {
				return RepoKey{}, errors.New("malformed cursor")
			}
			k.Review = &v
		}
	case sort == RepoSortRisk:
		nums := strings.Split(parts[3], ",")
		if len(nums) != len(k.Risk) {
			return RepoKey{}, errors.New("malformed cursor")
		}
		for i, n := range nums {
			v, err := strconv.Atoi(n)
			if err != nil || v < 0 {
				return RepoKey{}, errors.New("malformed cursor")
			}
			k.Risk[i] = v
		}
	case parts[3] != "":
		t, err := time.Parse(time.RFC3339Nano, parts[3])
		if err != nil {
			return RepoKey{}, errors.New("malformed cursor")
		}
		k.Scanned = &t
	}
	k.Name = parts[4]
	return k, nil
}
