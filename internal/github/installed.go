package github

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// InstalledPerPage is the number of repositories a page of
// InstallationRepositories holds.
const InstalledPerPage = 100

const installedPerPage = InstalledPerPage

// InstalledRepository is a repository the installation of an app reaches.
type InstalledRepository struct {
	ID            int64
	Owner, Name   string // as GitHub spells them
	Private       bool
	Archived      bool
	Disabled      bool
	DefaultBranch string
	PushedAt      string // as GitHub returns it; "" when null
}

// InstallationRepositories returns one page (page counts from 1, 100
// repositories a page) of the repositories the app installation of owner
// reaches, and the number of repositories GitHub says the installation
// reaches in all. The request is sent with the
// credentials of owner, which the URL does not name. A response that holds
// anything but repositories of owner is ErrBadResponse as a whole.
func (c *Client) InstallationRepositories(ctx context.Context, owner string, page int) (repos []InstalledRepository, total int64, err error) {
	if !validOwner(owner) {
		return nil, 0, fmt.Errorf("%w: owner %q", ErrInvalidInput, owner)
	}
	if page < 1 {
		return nil, 0, fmt.Errorf("%w: page %d", ErrInvalidInput, page)
	}
	u := c.base + "/installation/repositories?per_page=" + strconv.Itoa(installedPerPage) + "&page=" + strconv.Itoa(page)
	r, err := c.fetchAs(ctx, owner, u, acceptJSON, c.opts.MaxTreeBytes)
	if err != nil {
		return nil, 0, err
	}
	var body struct {
		TotalCount   int64 `json:"total_count"`
		Repositories []struct {
			ID    int64  `json:"id"`
			Name  string `json:"name"`
			Owner struct {
				Login string `json:"login"`
			} `json:"owner"`
			Private       bool    `json:"private"`
			Archived      bool    `json:"archived"`
			Disabled      bool    `json:"disabled"`
			DefaultBranch string  `json:"default_branch"`
			PushedAt      *string `json:"pushed_at"`
		} `json:"repositories"`
	}
	if err := json.Unmarshal(r.body, &body); err != nil {
		return nil, 0, fmt.Errorf("%w: installation repositories response is not a JSON object", ErrBadResponse)
	}
	if body.TotalCount < 0 || len(body.Repositories) > installedPerPage {
		return nil, 0, fmt.Errorf("%w: installation repositories response is malformed", ErrBadResponse)
	}
	seen := make(map[int64]bool, len(body.Repositories))
	out := make([]InstalledRepository, 0, len(body.Repositories))
	for _, e := range body.Repositories {
		if e.ID <= 0 || seen[e.ID] || !strings.EqualFold(e.Owner.Login, owner) {
			return nil, 0, fmt.Errorf("%w: malformed installation repository", ErrBadResponse)
		}
		if _, perr := ParseRepo(e.Owner.Login + "/" + e.Name); perr != nil {
			return nil, 0, fmt.Errorf("%w: malformed installation repository", ErrBadResponse)
		}
		seen[e.ID] = true
		pushed := ""
		if e.PushedAt != nil {
			pushed = *e.PushedAt
		}
		out = append(out, InstalledRepository{
			ID: e.ID, Owner: e.Owner.Login, Name: e.Name,
			Private: e.Private, Archived: e.Archived, Disabled: e.Disabled,
			DefaultBranch: e.DefaultBranch, PushedAt: pushed,
		})
	}
	return out, body.TotalCount, nil
}

// treePath reports whether p is a path a tree of Git can hold: relative,
// without empty, "." or ".." components.
func treePath(p string) bool {
	return p != "" && p != "." && p != ".." && !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "../") && path.Clean(p) == p
}

// TreeFile is a regular file or a symbolic link of a tree, with its path from
// the root.
type TreeFile struct {
	Path string
	Size int64
	SHA  string
	// Link is set for a symbolic link; its content is the path it leads to.
	Link bool
}

// RecursiveTree lists every regular file and symbolic link under the tree
// treeSHA of repo (owner/name). truncated reports that GitHub cut the listing
// short; no file is returned then. Directories and submodules are left out.
func (c *Client) RecursiveTree(ctx context.Context, repo, treeSHA string) (files []TreeFile, truncated bool, err error) {
	rp, err := ParseRepo(repo)
	if err != nil {
		return nil, false, err
	}
	if !validSHA(treeSHA) {
		return nil, false, fmt.Errorf("%w: tree %q is not a 40-hex SHA", ErrInvalidInput, treeSHA)
	}
	r, err := c.get(ctx, c.repoURL(rp, "/git/trees/"+treeSHA+"?recursive=1"), acceptJSON, c.opts.MaxTreeBytes)
	if err != nil {
		return nil, false, err
	}
	var t struct {
		SHA       string `json:"sha"`
		Truncated bool   `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Mode string `json:"mode"`
			Type string `json:"type"`
			SHA  string `json:"sha"`
			Size int64  `json:"size"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(r.body, &t); err != nil {
		return nil, false, fmt.Errorf("%w: tree response is not a JSON object", ErrBadResponse)
	}
	if t.SHA != treeSHA {
		return nil, false, fmt.Errorf("%w: tree response does not match the request", ErrBadResponse)
	}
	if t.Truncated {
		return nil, true, nil
	}
	seen := make(map[string]bool, len(t.Tree))
	out := make([]TreeFile, 0, len(t.Tree))
	for _, e := range t.Tree {
		typ, ok := entryTypeOfMode(e.Mode, e.Type)
		if !ok || !validSHA(e.SHA) || e.Size < 0 || !treePath(e.Path) || seen[e.Path] {
			return nil, false, fmt.Errorf("%w: malformed tree entry", ErrBadResponse)
		}
		seen[e.Path] = true
		if typ != EntryFile && typ != EntrySymlink {
			continue
		}
		// A path this client would not ask for (a backslash, a control
		// character, an overlong path) is a file the repository may well
		// hold; it is left out, not an error. A YAML file is not left out:
		// whoever reads the YAML files of the repository has to know that
		// these are all of them.
		if !ValidPath(e.Path, false) {
			if l := strings.ToLower(e.Path); strings.HasSuffix(l, ".yml") || strings.HasSuffix(l, ".yaml") || strings.HasSuffix(l, "/kustomization") || l == "kustomization" {
				return nil, false, ErrTreePathUnusable
			}
			continue
		}
		out = append(out, TreeFile{Path: e.Path, Size: e.Size, SHA: e.SHA, Link: typ == EntrySymlink})
	}
	return out, false, nil
}
