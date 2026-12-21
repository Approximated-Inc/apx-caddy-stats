package apxstats

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
)

var challengeAnswerJSONFields = []string{
	"challenge_answer", "challenge_answer_reason", "challenge_fetch_mode",
	"challenge_fetch_dest", "challenge_fetch_site", "challenge_prefetch",
}

func setChallengeAnswerVars(r *http.Request, vals map[string]any) {
	for k, v := range vals {
		caddyhttp.SetVar(r.Context(), k, v)
	}
}

// encodeRowJSON encodes one row and returns the line (without "\n") and its
// decoded object.
func encodeRowJSON(t *testing.T, row requestEventRow) (string, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	require.NoError(t, encodeRequestEventRow(gz, 42, row))
	require.NoError(t, gz.Close())
	gzr, err := gzip.NewReader(&buf)
	require.NoError(t, err)
	defer gzr.Close()
	line, err := readAll(gzr)
	require.NoError(t, err)
	s := strings.TrimSuffix(string(line), "\n")
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(s), &got))
	return s, got
}

func serveChallengeRow(t *testing.T, outcome string, vals map[string]any) requestEventRow {
	t.Helper()
	app := &fakeApp{modeV2: true}
	h := &StatsHandler{app: app}
	r := newRequestWithChallengeOutcome("GET", "/", "example.com", outcome)
	setChallengeAnswerVars(r, vals)
	require.NoError(t, h.ServeHTTP(httptest.NewRecorder(), r, nextHandler(429)))
	evs := app.reqEventSnapshot()
	require.Len(t, evs, 1)
	return evs[0]
}

func TestChallengeAnswer_PresentVarsAreWritten(t *testing.T) {
	row := serveChallengeRow(t, "failed", map[string]any{
		"apx_challenge_answer":        "plain_error",
		"apx_challenge_answer_reason": "prefetch",
		"apx_challenge_fetch_mode":    "navigate",
		"apx_challenge_fetch_dest":    "document",
		"apx_challenge_fetch_site":    "", // header absent: var set to ""
		"apx_challenge_prefetch":      "true",
	})
	require.Equal(t, dispChallengeFailed, row.Disposition)

	line, got := encodeRowJSON(t, row)
	require.True(t, strings.HasSuffix(line,
		`,"challenge_answer":"plain_error","challenge_answer_reason":"prefetch","challenge_fetch_mode":"navigate","challenge_fetch_dest":"document","challenge_fetch_site":"","challenge_prefetch":"true"}`),
		line)
	require.Equal(t, "", got["challenge_fetch_site"], "a var set to \"\" is written as \"\"")
	// Existing fields are unchanged.
	require.Equal(t, "challenge_failed", got["disposition"])
	require.Equal(t, "example.com", got["host"])
}

func TestChallengeAnswer_AbsentVarsAreOmitted(t *testing.T) {
	// An older challenge plugin sets no answer vars; a non-string var counts
	// as absent. Only the vars that are present are written.
	row := serveChallengeRow(t, "issued", map[string]any{
		"apx_challenge_answer":   "page",
		"apx_challenge_prefetch": true, // not a string
	})
	_, got := encodeRowJSON(t, row)
	require.Equal(t, "page", got["challenge_answer"])
	for _, f := range challengeAnswerJSONFields[1:] {
		_, ok := got[f]
		require.False(t, ok, "%s must be omitted when its var is absent", f)
	}

	row = serveChallengeRow(t, "issued", nil)
	line, got := encodeRowJSON(t, row)
	for _, f := range challengeAnswerJSONFields {
		_, ok := got[f]
		require.False(t, ok, "%s must be omitted when its var is absent", f)
	}
	require.True(t, strings.HasSuffix(line, `"disposition":"challenge_issued","host":"example.com","request_id":""}`), line)
}

func TestChallengeAnswer_OversizeValuesAreCut(t *testing.T) {
	long := strings.Repeat("a", 100)
	vals := map[string]any{}
	for _, f := range challengeAnswerFields {
		vals[f.varKey] = long
	}
	row := serveChallengeRow(t, "failed", vals)
	_, got := encodeRowJSON(t, row)
	for _, f := range challengeAnswerJSONFields {
		require.Equal(t, long[:32], got[f], f)
	}
	require.Equal(t, 6*32, row.ChallengeAnswer.bytes(), "memory accounting counts the cut values")
	require.Equal(t, requestEventRowFixedBytes+6*32+
		len(row.ClientIP)+len(row.ForwardedIP)+len(row.FrontProxy)+len(row.Method)+len(row.Path)+
		len(row.PathBucket)+len(row.HTTPVersion)+len(row.UA)+len(row.Origin)+len(row.MachineID)+
		len(row.Disposition)+len(row.Host)+len(row.RequestID)+len(row.UpstreamFailureReason),
		requestEventRowBytes(&row))
}

func TestChallengeAnswer_NonChallengeRowsUnaffected(t *testing.T) {
	// A served row never carries the vars, even if a var was left in the map.
	app := &fakeApp{modeV2: true}
	h := &StatsHandler{app: app}
	r := newRequestWithReplacer("GET", "/api", "100", upstreamSelected("10.0.0.1:8080"))
	setChallengeAnswerVars(r, map[string]any{
		"apx_challenge_answer":        "page",
		"apx_challenge_answer_reason": "other",
		"apx_challenge_fetch_mode":    "navigate",
	})
	require.NoError(t, h.ServeHTTP(httptest.NewRecorder(), r, nextHandler(200)))
	evs := app.reqEventSnapshot()
	require.Len(t, evs, 1)
	require.Equal(t, dispServed, evs[0].Disposition)
	require.Equal(t, challengeAnswerVars{}, evs[0].ChallengeAnswer)
	line, _ := encodeRowJSON(t, evs[0])
	require.NotContains(t, line, `"challenge_`)

	// Block reasons win over a challenge outcome: a WAF-blocked row is not a
	// challenge row either.
	r = newRequestWithChallengeOutcome("GET", "/", "example.com", "issued")
	setChallengeAnswerVars(r, map[string]any{"apx_challenge_answer": "page"})
	require.Equal(t, challengeAnswerVars{}, readChallengeAnswerVars(r, dispWafBlocked))
	require.Equal(t, challengeAnswerVars{}, readChallengeAnswerVars(r, dispRateLimited))
}
