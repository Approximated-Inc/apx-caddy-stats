package apxstats

import (
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// challengeAnswerVarCount is the number of answer vars the apx_challenge
// handler sets beside a page, plain error or stream error.
const challengeAnswerVarCount = 6

// challengeAnswerFields pairs each answer var with the request_event JSON
// field it is written to, in wire order. The field is the var without its
// `apx_` prefix. Values the challenge plugin sets:
//
//	challenge_answer         page | plain_error | stream_error
//	challenge_answer_reason  why that answer (fetch_dest_non_document, prefetch, head, ...)
//	challenge_fetch_mode     raw Sec-Fetch-Mode, "" when the header was absent
//	challenge_fetch_dest     raw Sec-Fetch-Dest, "" when the header was absent
//	challenge_fetch_site     raw Sec-Fetch-Site, "" when the header was absent
//	challenge_prefetch       "true" | "false"
var challengeAnswerFields = [challengeAnswerVarCount]struct{ varKey, field string }{
	{"apx_challenge_answer", "challenge_answer"},
	{"apx_challenge_answer_reason", "challenge_answer_reason"},
	{"apx_challenge_fetch_mode", "challenge_fetch_mode"},
	{"apx_challenge_fetch_dest", "challenge_fetch_dest"},
	{"apx_challenge_fetch_site", "challenge_fetch_site"},
	{"apx_challenge_prefetch", "challenge_prefetch"},
}

// challengeAnswerMaxBytes caps each recorded value. The challenge plugin
// already caps the raw headers at 32 bytes; the cap here keeps the row
// bounded against any plugin version.
const challengeAnswerMaxBytes = 32

// challengeAnswerVars holds the answer vars of one challenge row. present
// has bit i set when var i was set to a string, so a var the plugin set to ""
// (a header the client did not send) is written as "" while an absent var
// (an older challenge plugin, a pass, a verify outcome) is not written.
type challengeAnswerVars struct {
	values  [challengeAnswerVarCount]string
	present uint8
}

// readChallengeAnswerVars reads the answer vars for a row whose disposition
// is a challenge_* one, and returns the zero value for any other row. A
// non-string var counts as absent.
func readChallengeAnswerVars(r *http.Request, disposition string) challengeAnswerVars {
	var out challengeAnswerVars
	if !strings.HasPrefix(disposition, "challenge_") {
		return out
	}
	for i, f := range challengeAnswerFields {
		s, ok := caddyhttp.GetVar(r.Context(), f.varKey).(string)
		if !ok {
			continue
		}
		out.values[i] = truncateBytes(s, challengeAnswerMaxBytes)
		out.present |= 1 << i
	}
	return out
}

// bytes is the backing size of the recorded values, for the row's memory
// accounting.
func (c *challengeAnswerVars) bytes() int {
	n := 0
	for _, v := range c.values {
		n += len(v)
	}
	return n
}

// write appends `,"<field>":"<value>"` for each present var, in wire order.
func (c *challengeAnswerVars) write(b *strings.Builder) {
	if c.present == 0 {
		return
	}
	for i, f := range challengeAnswerFields {
		if c.present&(1<<i) == 0 {
			continue
		}
		b.WriteByte(',')
		writeString(b, f.field, c.values[i])
	}
}
