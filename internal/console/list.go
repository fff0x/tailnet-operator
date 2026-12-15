package console

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// listStep is how many rows a list shows at first and how many "Show 25 more" adds. The server
// cuts the list, so a long list costs the browser no more than a short one.
const listStep = 25

// searchOf is the search of a list page as typed, at most 100 characters, and its words in
// lower case.
func searchOf(r *http.Request) (string, []string) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if c := []rune(q); len(c) > 100 {
		q = strings.TrimSpace(string(c[:100]))
	}
	return q, strings.Fields(strings.ToLower(q))
}

// found reports whether the text of a row has every word. The search runs over all rows, also
// over those the page does not show.
func found(words []string, text ...string) bool {
	if len(words) == 0 {
		return true
	}
	all := strings.ToLower(strings.Join(text, " "))
	return !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(all, w) })
}

// rowsAsked is how many rows the request asks for in the parameter name: listStep or more.
func rowsAsked(r *http.Request, name string) int {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return listStep
	}
	return max(n, listStep)
}

// rowsParam is the parameter for n rows; the first listStep need none.
func rowsParam(n int) string {
	if n <= listStep {
		return ""
	}
	return strconv.Itoa(n)
}

// pageURL is path with the parameters that have a value, in the order given. A space is %20:
// html/template writes "+" in an attribute as a character reference.
func pageURL(path string, pairs ...string) string {
	var q []string
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			q = append(q, pairs[i]+"="+strings.ReplaceAll(url.QueryEscape(pairs[i+1]), "+", "%20"))
		}
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + strings.Join(q, "&")
}

// kept is the query that a form on a list page carries, so that its answer leads back to the
// same list: the view, the filter, the search and the rows shown.
func kept(r *http.Request) string {
	q, one := r.URL.Query(), func(v, allowed string) string {
		if v == allowed {
			return v
		}
		return ""
	}
	search, _ := searchOf(r)
	return pageURL("", "view", one(q.Get("view"), "advanced"), "filter", one(q.Get("filter"), "decision"), "q", search,
		"n", rowsParam(rowsAsked(r, "n")), "gn", rowsParam(rowsAsked(r, "gn")))
}

// window is the part of a list that a page shows.
type window struct {
	Shown, Total int
	Mark         int    // the first row that the last "Show 25 more" added; 0 without one
	More         string // the page with 25 more rows; empty when the page shows all
}

// cut returns the first n rows and the window over them; link is the page with another number
// of rows.
func cut[T any](rows []T, n int, link func(n int) string) ([]T, window) {
	w := window{Shown: min(n, len(rows)), Total: len(rows)}
	if n > listStep && n-listStep < w.Shown {
		w.Mark = n - listStep
	}
	if w.Shown < w.Total {
		w.More = link(n + listStep)
	}
	return rows[:w.Shown], w
}

// listSearch is the search form of a list page. Keep are the parameters the search keeps, name
// and value; the number of rows starts anew.
type listSearch struct {
	Path, Label, Query, Clear string
	Keep                      [][2]string
}
