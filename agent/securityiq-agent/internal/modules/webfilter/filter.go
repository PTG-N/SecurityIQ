package webfilter

import (
	"encoding/json"
	"fmt"
	"github.com/securityiq/agent/internal/tiset"
	"regexp"
	"sort"
	"strings"
)

// Verdict reasons (web_block raw_event.reason).
const (
	ReasonBlockList = "block_list"
	ReasonCategory  = "category"
	ReasonCNAME     = "cname"
	// ReasonThreatIntel: a domain of the pushed indicator set
	// (THREAT-INTEL.md 3.2); in audit mode the name resolves and the event
	// says detected.
	ReasonThreatIntel = "threat_intel"
)

// CategoriesFormat is the ARTIFACT_KIND_WEB_CATEGORIES body format.
const CategoriesFormat = "securityiq.web-categories/v1"

// Limits on the category artefact.
const (
	maxCategories       = 256
	maxCategoryDomains  = 5_000_000
	maxListDomains      = 100_000
	categoryNamePattern = `^[a-z0-9][a-z0-9_-]{0,63}$`
)

var categoryNameRe = regexp.MustCompile(categoryNamePattern)

// normaliseDomain lowercases, drops one trailing dot and a leading "*." (a
// list entry always covers its subdomains).
func normaliseDomain(d string) string {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	return strings.TrimPrefix(d, "*.")
}

var domainLabelRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

func validDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if !domainLabelRe.MatchString(l) {
			return false
		}
	}
	return true
}

// domainSet matches a name and its parents on label boundaries.
type domainSet map[string]struct{}

func newDomainSet(list []string, what string) (domainSet, error) {
	if len(list) > maxListDomains {
		return nil, fmt.Errorf("%s: at most %d domains", what, maxListDomains)
	}
	s := domainSet{}
	for _, d := range list {
		n := normaliseDomain(d)
		if !validDomain(n) {
			return nil, fmt.Errorf("%s: %q is not a domain", what, d)
		}
		s[n] = struct{}{}
	}
	return s, nil
}

// match returns the entry covering name ("" when none).
func (s domainSet) match(name string) string {
	if len(s) == 0 {
		return ""
	}
	for n := name; n != ""; {
		if _, ok := s[n]; ok {
			return n
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	return ""
}

// categories maps a domain to its categories.
type categories struct {
	version string
	byName  map[string][]string
	count   int
}

func (c *categories) lookup(name string) (string, []string) {
	if c == nil {
		return "", nil
	}
	for n := name; n != ""; {
		if cats, ok := c.byName[n]; ok {
			return n, cats
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	return "", nil
}

// parseCategories reads a securityiq.web-categories/v1 body. Invalid
// entries refuse the whole list (the previous one stays in force).
func parseCategories(raw []byte, version string) (*categories, error) {
	var doc struct {
		Format     string              `json:"format"`
		Version    string              `json:"version"`
		Categories map[string][]string `json:"categories"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("web categories: %w", err)
	}
	if doc.Format != CategoriesFormat {
		return nil, fmt.Errorf("web categories: format %q, want %q", doc.Format, CategoriesFormat)
	}
	if len(doc.Categories) > maxCategories {
		return nil, fmt.Errorf("web categories: more than %d categories", maxCategories)
	}
	c := &categories{version: version, byName: map[string][]string{}}
	names := make([]string, 0, len(doc.Categories))
	for name := range doc.Categories {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, cat := range names {
		if !categoryNameRe.MatchString(cat) {
			return nil, fmt.Errorf("web categories: category name %q", cat)
		}
		for _, d := range doc.Categories[cat] {
			n := normaliseDomain(d)
			if !validDomain(n) {
				return nil, fmt.Errorf("web categories: %s: %q is not a domain", cat, d)
			}
			c.byName[n] = append(c.byName[n], cat)
			if c.count++; c.count > maxCategoryDomains {
				return nil, fmt.Errorf("web categories: more than %d entries", maxCategoryDomains)
			}
		}
	}
	return c, nil
}

// safeSearchTarget returns the enforcement name a search engine host is
// answered with ("" when it is not one): ZTNA-SWG-DESIGN.md 5.1.
func safeSearchTarget(name string) string {
	switch name {
	case "www.bing.com", "bing.com":
		return "strict.bing.com"
	case "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com":
		return "restrict.youtube.com"
	case "duckduckgo.com", "www.duckduckgo.com":
		return "safe.duckduckgo.com"
	}
	// www.google.<tld> and google.<tld>, incl. two-label country suffixes
	// (google.co.uk, google.com.au).
	n := strings.TrimPrefix(name, "www.")
	if rest, ok := strings.CutPrefix(n, "google."); ok && rest != "" {
		labels := strings.Split(rest, ".")
		if len(labels) <= 2 && validDomain(rest) && !strings.Contains(rest, "googleapis") {
			return "forcesafesearch.google.com"
		}
	}
	return ""
}

// verdict is what the filter decided for one name.
type verdict struct {
	block    bool
	allow    bool // explicitly allowed (allow list)
	reason   string
	category string
	match    string
	audit    bool    // an indicator hit in audit mode: answered normally, reported
	ti       *tiInfo // set for ReasonThreatIntel
}

// engine holds one policy's lists and the current categories.
type engine struct {
	allow   domainSet
	block   domainSet
	blocked map[string]bool // blocked category names
	cats    *categories
	safe    bool
	ti      *tiset.Set // indicator set, when its domain layer is active
}

func (e *engine) decide(name string) verdict {
	if m := e.allow.match(name); m != "" {
		return verdict{allow: true, match: m}
	}
	if m := e.block.match(name); m != "" {
		return verdict{block: true, reason: ReasonBlockList, match: m}
	}
	if len(e.blocked) > 0 {
		if m, cats := e.cats.lookup(name); m != "" {
			for _, c := range cats {
				if e.blocked[c] {
					return verdict{block: true, reason: ReasonCategory, category: c, match: m}
				}
			}
		}
	}
	return e.decideIndicators(name)
}
