package console

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

// policySection is one tailnet's live policy with the state the overview shows for it.
type policySection struct {
	Tailnet, Mode, Document string
	Policy                  state
	Problem, Empty          bool
}

// formatPolicy indents a JSON document with two spaces and keeps the order of its keys. Anything
// else, HuJSON with comments above all, stands word for word.
func formatPolicy(doc string) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(doc), "", "  "); err != nil {
		return doc
	}
	return buf.String()
}

// policyPage shows the live policy of every tailnet, read only: the console offers no way to
// change, download or render it, and nothing of the document reaches the log.
func (s *Server) policyPage(w http.ResponseWriter, r *http.Request, sess *session) {
	var tns tnv1.TailnetList
	if err := s.reader.List(r.Context(), &tns); err != nil {
		s.log.Info("policy read failed")
		s.message(w, r, http.StatusServiceUnavailable, "Policy unavailable", "The console cannot read the cluster state right now.")
		return
	}
	slices.SortFunc(tns.Items, func(a, b tnv1.Tailnet) int { return strings.Compare(a.Name, b.Name) })
	body := make([]policySection, 0, len(tns.Items))
	for _, tn := range tns.Items {
		sec := policySection{Tailnet: tn.Name, Mode: policyMode(&tn), Policy: policyState(tn.Status.Conditions)}
		switch data, err := s.dir.get(r.Context(), tn.Name); {
		case err != nil:
			s.log.Info("policy read failed", "tailnet", tn.Name, "error", err.Error())
			sec.Problem = true
		case strings.TrimSpace(data.Policy) == "":
			sec.Empty = true
		default:
			sec.Document = formatPolicy(data.Policy)
		}
		body = append(body, sec)
	}
	s.render(w, http.StatusOK, "policy", page{Title: "Policy", Session: sess, Body: body})
}
