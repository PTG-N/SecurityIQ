package collect

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// browserProfileRoot is a browser's per-user data directory, relative to the
// user's home directory, with forward slashes.
type browserProfileRoot struct {
	Browser string
	Rel     string
	Firefox bool
}

type homeDir struct {
	User string
	Path string
}

const maxManifestBytes = 1 << 20

// browserExtensions lists Chromium-family extensions (Extensions/<id>/<ver>/
// manifest.json) and Firefox add-ons (extensions.json) for every home
// directory. It only reads files.
func browserExtensions(ctx context.Context, e *env, homes []homeDir, roots []browserProfileRoot) ([]Row, error) {
	var rows []Row
	full := func() bool { return e.limit > 0 && len(rows) >= e.limit }
	for _, h := range homes {
		for _, r := range roots {
			if ctx.Err() != nil {
				return rows, ctx.Err()
			}
			if !e.allow() {
				return rows, errBudget
			}
			base := filepath.Join(h.Path, filepath.FromSlash(r.Rel))
			profiles, err := os.ReadDir(base)
			if err != nil {
				continue
			}
			for _, p := range profiles {
				if !p.IsDir() || full() {
					continue
				}
				pdir := filepath.Join(base, p.Name())
				if r.Firefox {
					rows = append(rows, firefoxAddons(pdir, r.Browser, h.User, p.Name())...)
				} else {
					rows = append(rows, chromiumExtensions(pdir, r.Browser, h.User, p.Name())...)
				}
			}
		}
	}
	return rows, nil
}

func chromiumExtensions(profile, browser, user, profName string) []Row {
	var rows []Row
	ids, err := os.ReadDir(filepath.Join(profile, "Extensions"))
	if err != nil {
		return nil
	}
	for _, id := range ids {
		if !id.IsDir() {
			continue
		}
		vers, err := os.ReadDir(filepath.Join(profile, "Extensions", id.Name()))
		if err != nil {
			continue
		}
		for _, v := range vers {
			if !v.IsDir() {
				continue
			}
			raw, err := readCapped(filepath.Join(profile, "Extensions", id.Name(), v.Name(), "manifest.json"), maxManifestBytes)
			if err != nil {
				continue
			}
			var m struct {
				Name        string        `json:"name"`
				Version     string        `json:"version"`
				Permissions []interface{} `json:"permissions"`
				Hosts       []interface{} `json:"host_permissions"`
			}
			_ = json.Unmarshal(raw, &m)
			rows = append(rows, Row{"browser": browser, "user": user, "profile": profName, "id": id.Name(),
				"name": m.Name, "version": m.Version, "permissions": joinAny(m.Permissions, m.Hosts)})
		}
	}
	return rows
}

func joinAny(lists ...[]interface{}) string {
	var parts []string
	for _, l := range lists {
		for _, x := range l {
			if s, ok := x.(string); ok {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, " ")
}

func firefoxAddons(profile, browser, user, profName string) []Row {
	raw, err := readCapped(filepath.Join(profile, "extensions.json"), 16<<20)
	if err != nil {
		return nil
	}
	var doc struct {
		Addons []struct {
			ID      string `json:"id"`
			Version string `json:"version"`
			Type    string `json:"type"`
			Active  bool   `json:"active"`
			Locale  struct {
				Name string `json:"name"`
			} `json:"defaultLocale"`
		} `json:"addons"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var rows []Row
	for _, a := range doc.Addons {
		if a.Type != "" && a.Type != "extension" {
			continue
		}
		rows = append(rows, Row{"browser": browser, "user": user, "profile": profName, "id": a.ID,
			"name": a.Locale.Name, "version": a.Version, "active": a.Active})
	}
	return rows
}

// homesUnder lists the directories directly under root as home directories
// (macOS /Users, Windows C:\Users), skipping shared and default profiles.
func homesUnder(root string) []homeDir {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	skip := map[string]bool{"shared": true, "public": true, "default": true, "default user": true, "all users": true, "guest": true}
	var out []homeDir
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || skip[strings.ToLower(e.Name())] {
			continue
		}
		out = append(out, homeDir{User: e.Name(), Path: filepath.Join(root, e.Name())})
	}
	return out
}
