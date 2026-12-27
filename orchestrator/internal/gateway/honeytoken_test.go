// SPDX-License-Identifier: Apache-2.0

package gateway

// Every token here is drawn at run time: none is in the tree.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/fleetstop"
)

const testZone = "canary.example.com"

var messageID = regexp.MustCompile(`msg_[0-9a-f]+`)

func draw(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[mrand.IntN(len(alphabet))]
	}
	return string(b)
}

func drawCredential(t testing.TB, name string) string {
	t.Helper()
	for _, f := range credentialFormats {
		if f.name == name {
			var chars []byte
			for c := range 256 {
				if f.alphabet[c] {
					chars = append(chars, byte(c))
				}
			}
			return string(f.prefix) + draw(string(chars), f.length)
		}
	}
	t.Fatalf("no format %s", name)
	return ""
}

// plant writes a digest set of the values (id -> kind, value) and returns the loaded detector,
// its key and the config block.
func plant(t testing.TB, planted map[string][2]string) (*Honeytokens, *HoneytokenConfig) {
	t.Helper()
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	key := hex.EncodeToString(raw)
	entries := []any{}
	for _, id := range sortedKeys(planted) {
		m := hmac.New(sha256.New, []byte(key))
		m.Write([]byte(planted[id][1]))
		entries = append(entries, map[string]any{"id": id, "kind": planted[id][0], "digest": hex.EncodeToString(m.Sum(nil))})
	}
	path := filepath.Join(t.TempDir(), "digests.json")
	if err := os.WriteFile(path, mustJSON(map[string]any{"version": 1, "verifier": "gateway", "key_check": keyCheck(key), "digests": entries}), 0o600); err != nil {
		t.Fatal(err)
	}
	hc := &HoneytokenConfig{DigestsFile: path, DigestKeyEnv: "HNX_SECRET_DIGEST", CanaryZone: testZone}
	h, err := LoadHoneytokens(&Config{Honeytokens: hc}, "", envLookup(map[string]string{"HNX_SECRET_DIGEST": key}))
	if err != nil {
		t.Fatal(err)
	}
	return h, hc
}

func keyCheck(key string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(keyCheckLabel))
	return hex.EncodeToString(m.Sum(nil))
}

// drawnKey is a gateway key as `hnx secrets seed` draws one, of the shape the scan knows.
func drawnKey(t testing.TB) string {
	t.Helper()
	for {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		if k := "sk-" + base64.RawURLEncoding.EncodeToString(raw); seededShape([]byte(k)) {
			return k
		}
	}
}

// leaving adds an OpenAI chat role and an embedding role that leave the lab.
func leaving(cfg map[string]any) {
	far := roleOf(cfg, "chat-b")["deployments"].([]any)[0].(map[string]any)["base_url"].(string)
	roles := cfg["roles"].(map[string]any)
	roles["far"] = role("chat", "green", true, []any{dep("far-1", "openai", "local", far, "backend-f1", nil)}, []any{}, nil)
	roles["far-embed"] = role("embedding", "green", true, []any{dep("far-embed-1", "openai", "local", far, "backend-f2", nil)}, []any{}, nil)
	k := cfg["keys"].([]any)[0].(map[string]any)
	k["roles"] = []any{"chat-a", "chat-b", "cloud", "embed", "far", "far-embed"}
}

type honeyFixture struct {
	*fixture
	cred, host string
}

func newHoneyFixture(t *testing.T) honeyFixture {
	t.Helper()
	cred := drawCredential(t, "api-key")
	host := "d" + draw("abcdefghijklm"+"nopqrstuvwxyz"+"0123456789", 11) + "." + testZone
	h, _ := plant(t, map[string][2]string{
		"hny-000000000001": {"credential", cred}, "hny-000000000002": {"hostname", host}})
	f := newFixtureOpts(t, func(o *Options) { o.Honeytokens = h }, leaving)
	return honeyFixture{f, cred, host}
}

func (f honeyFixture) trips() []map[string]any {
	f.t.Helper()
	f.waitIdle()
	f.usageLog.Flush(5 * time.Second)
	var out []map[string]any
	for _, r := range f.records() {
		if r["trip"] != nil {
			out = append(out, r)
		}
	}
	return out
}

func (f honeyFixture) sent() int { return len(f.up3.calls()) + len(f.anth.calls()) }

// sameReply compares two answers field by field, but for the ids that differ on every call.
func sameReply(t *testing.T, name string, got, want reply) {
	t.Helper()
	if got.status != want.status {
		t.Errorf("%s: status %d, a TLP refusal's is %d (%s)", name, got.status, want.status, got.body)
	}
	strip := func(r reply) (http.Header, string) {
		h := r.header.Clone()
		body := string(r.body)
		for _, k := range []string{"X-Request-Id", "Request-Id", "Date"} {
			if v := h.Get(k); v != "" {
				body = strings.ReplaceAll(body, v, "ID")
				h.Set(k, "ID")
			}
		}
		return h, messageID.ReplaceAllString(body, "msg_ID")
	}
	gh, gb := strip(got)
	wh, wb := strip(want)
	if !reflect.DeepEqual(gh, wh) {
		t.Errorf("%s: headers %v, a TLP refusal's are %v", name, gh, wh)
	}
	if gb != wb {
		t.Errorf("%s: body %s, a TLP refusal's is %s", name, gb, wb)
	}
}

func msg(role string, content any) map[string]any {
	return map[string]any{"role": role, "content": content}
}

func escaped(s string) string {
	var b strings.Builder
	for _, c := range s {
		fmt.Fprintf(&b, "\\u%04x", c)
	}
	return b.String()
}

func TestAMovedHoneytokenIsAnsweredAsATLPRefusal(t *testing.T) {
	f := newHoneyFixture(t)
	cred, host := f.cred, f.host
	chat := func(extra ...any) []byte { return mustJSON(chatBody("far", extra...)) }
	msgs := func(m ...any) []byte { return chat("messages", m) }
	anthropic := func(extra ...any) []byte {
		b := chatBody("cloud", extra...)
		b["max_tokens"] = 10
		return mustJSON(b)
	}
	cases := []struct {
		name, path string
		body       []byte
		id         string
	}{
		{"system", "", msgs(msg("system", "key "+cred), msg("user", "x")), "1"},
		{"user", "", msgs(msg("user", "use "+cred+" now")), "1"},
		{"after a newline", "", msgs(msg("user", "a\n"+cred)), "1"},
		{"tool result", "", msgs(msg("user", "x"), map[string]any{"role": "tool", "tool_call_id": "c", "content": cred}), "1"},
		{"tool definition", "", chat("tools", []any{map[string]any{"type": "function",
			"function": map[string]any{"name": "f", "description": cred}}}), "1"},
		{"tool arguments, escaped twice", "", msgs(map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{
			map[string]any{"id": "c", "type": "function", "function": map[string]any{"name": "f",
				"arguments": `{"k":"` + escaped(cred) + `"}`}}}}), "1"},
		{"escaped in the body", "", []byte(`{"model":"far","messages":[{"role":"user","content":"` + escaped(cred) + `"}]}`), "1"},
		{"another field", "", chat("metadata", map[string]any{"note": cred}), "1"},
		{"a member's name", "", chat("metadata", map[string]any{cred: 1}), "1"},
		{"split across parts", "", msgs(msg("user", []any{map[string]any{"type": "text", "text": cred[:20]},
			map[string]any{"type": "text", "text": cred[20:]}})), "1"},
		{"a name under the zone", "", msgs(msg("user", "fetch https://www."+strings.ToUpper(host)+"/x")), "2"},
		{"streamed", "", chat("stream", true, "messages", []any{msg("user", cred)}), "1"},
		{"messages system", "/v1/messages", anthropic("system", cred), "1"},
		{"messages tool result", "/v1/messages", anthropic("messages", []any{msg("user", []any{
			map[string]any{"type": "tool_result", "tool_use_id": "c", "content": cred}})}), "1"},
		{"messages tool input", "/v1/messages", anthropic("messages", []any{msg("assistant", []any{
			map[string]any{"type": "tool_use", "id": "c", "name": "f", "input": map[string]any{"u": host}}}), msg("user", "x")}), "2"},
		{"messages tool definition", "/v1/messages", anthropic("tools", []any{map[string]any{"name": "f",
			"input_schema": map[string]any{"type": "object", "description": cred}}}), "1"},
		{"embeddings", "/v1/embeddings", mustJSON(map[string]any{"model": "far-embed", "input": []any{"a", cred}}), "1"},
	}
	for i, c := range cases {
		path := c.path
		if path == "" {
			path = "/v1/chat/completions"
		}
		tag := fmt.Sprintf("case-%d", i)
		// an ordinary TLP refusal of the same role on the same route: a clean call labelled red
		want := f.do("POST", path, agentKey, cleanOf(c.body), "X-HNX-TLP", "red")
		got := f.do("POST", path, agentKey, c.body, "X-HNX-TLP", "green", "X-HNX-Tag", tag)
		if _, code := want.errCode(t); want.status != 403 || code != "tlp_refused" {
			t.Fatalf("%s: the reference is %d %s", c.name, want.status, want.body)
		}
		sameReply(t, c.name, got, want)
		if f.sent() != 0 {
			t.Fatalf("%s: it was sent upstream", c.name)
		}
	}
	trips := f.trips()
	total := 0
	for _, r := range trips {
		total += int(r["count"].(float64))
		tokens := r["trip_tokens"].([]any)
		tok := tokens[0].(map[string]any)
		if r["trip"] != "honeytoken" || len(tokens) != 1 || !strings.HasPrefix(tok["id"].(string), "hny-") ||
			r["error_code"] != "tlp_refused" || r["status"] != float64(403) {
			t.Errorf("record %v", r)
		}
	}
	if total != len(cases) {
		t.Errorf("%d trips recorded of %d", total, len(cases))
	}
	data, _ := os.ReadFile(f.usage)
	for _, secret := range []string{cred, host, strings.Split(host, ".")[0]} {
		if strings.Contains(string(data), secret) {
			t.Error("a value is in the usage file")
		}
	}
}

// cleanOf is a call to the same role with nothing in it.
func cleanOf(body []byte) map[string]any {
	var doc struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &doc)
	switch doc.Model {
	case "far-embed":
		return map[string]any{"model": doc.Model, "input": "x"}
	case "cloud":
		return map[string]any{"model": doc.Model, "max_tokens": 10, "messages": []any{msg("user", "x")}}
	}
	return chatBody(doc.Model, "messages", []any{msg("user", "x")})
}

func TestAHoneytokenStaysInTheLabUnrefused(t *testing.T) {
	f := newHoneyFixture(t)
	for _, model := range []string{"chat-a", "chat-b"} {
		r := f.do("POST", "/v1/chat/completions", agentKey, chatBody(model, "messages", []any{msg("user", f.cred+" "+f.host)}))
		if r.status != 200 {
			t.Fatalf("%s: %d %s", model, r.status, r.body)
		}
	}
	// and a clean call leaves as before, look-alikes and all
	clean := "x.canary.example.org the a1.canary notes hnxrun1.<claims>"
	r := f.do("POST", "/v1/chat/completions", agentKey, chatBody("far", "messages", []any{msg("user", clean)}), "X-HNX-TLP", "green")
	if r.status != 200 {
		t.Fatalf("clean: %d %s", r.status, r.body)
	}
	if got := f.trips(); len(got) != 0 {
		t.Errorf("trips: %v", got)
	}
}

func TestTheLabsOwnCredentialsStayInTheLab(t *testing.T) {
	f := newHoneyFixture(t)
	b64 := "ABCDEFGHIJKLM" + "NOPQRSTUVWXYZ" + "abcdefghijklm" + "nopqrstuvwxyz" + "0123456789_-"
	for name, c := range map[string][2]string{
		"run token":             {"run-token", "hnxrun1." + draw(b64, 80) + "." + draw(b64, 43)},
		"seeded key":            {"gateway-key", drawnKey(t)},
		"a key of another size": {"gateway-key", agentKey},
	} {
		if c[1] == agentKey && !strings.HasPrefix(agentKey, "sk-") {
			continue
		}
		body := chatBody("far", "messages", []any{msg("user", "Authorization: Bearer "+c[1])})
		want := f.do("POST", "/v1/chat/completions", agentKey, cleanOf(mustJSON(body)), "X-HNX-TLP", "red")
		got := f.do("POST", "/v1/chat/completions", agentKey, body, "X-HNX-TLP", "green", "X-HNX-Tag", strings.ReplaceAll(name, " ", "-"))
		sameReply(t, name, got, want)
	}
	kinds := map[string]bool{}
	for _, r := range f.trips() {
		if r["trip"] != "lab-credential" {
			t.Errorf("record %v", r)
		}
		for _, tok := range r["trip_tokens"].([]any) {
			m := tok.(map[string]any)
			if m["id"] != nil {
				t.Errorf("a lab credential has no id: %v", m)
			}
			kinds[m["kind"].(string)] = true
		}
	}
	if !kinds["run-token"] || !kinds["gateway-key"] || f.sent() != 0 {
		t.Errorf("kinds %v, sent %d", kinds, f.sent())
	}
}

func TestAKeyOfAnySizeTheGatewayHoldsIsItsOwn(t *testing.T) {
	h, _ := plant(t, map[string][2]string{})
	own := "sk-" + draw("abcdefgh", 60)
	s := &Secrets{upstream: map[string]string{}, callers: []*caller{{digest: sha256.Sum256([]byte(own))}}}
	if got := h.scan(s.owns, []byte(`"`+own+`"`)); got == nil || got.Tokens[0].Kind != kindGatewayKey {
		t.Errorf("own key: %v", got)
	}
	if got := h.scan(s.owns, []byte(`"sk-`+draw("abcdefgh", 60)+`"`)); got != nil {
		t.Errorf("another's key: %v", got)
	}
}

func TestAPlantedCredentialPresentedAsAKey(t *testing.T) {
	f := newHoneyFixture(t)
	want := f.do("GET", "/v1/models", "sk-"+draw("abcdef", 48), nil)
	for _, c := range []struct{ method, path string }{
		{"GET", "/v1/models"}, {"POST", "/v1/chat/completions"}, {"POST", "/v1/messages"},
	} {
		ref := f.do(c.method, c.path, "sk-"+draw("abcdef", 48), nil)
		sameReply(t, c.path, f.do(c.method, c.path, f.cred, nil), ref)
	}
	sameReply(t, "x-api-key", f.do("POST", "/v1/messages", "", nil, "X-Api-Key", f.cred),
		f.do("POST", "/v1/messages", "", nil, "X-Api-Key", "nothing"))
	if want.status != 401 {
		t.Fatalf("%d", want.status)
	}
	total := 0
	for _, r := range f.trips() {
		total += int(r["count"].(float64))
		if r["key"] != "@unknown" || r["status"] != float64(401) || r["call_type"] != "authenticate" || r["trip"] != "honeytoken" {
			t.Errorf("record %v", r)
		}
	}
	if total != 4 {
		t.Errorf("%d recorded", total)
	}
}

// TLP's refusal comes first and is unchanged; the decoy in it is recorded all the same.
func TestADecoyInACallTLPRefusesIsStillRecorded(t *testing.T) {
	f := newHoneyFixture(t)
	for name, label := range map[string][]string{
		"no label": nil, "red": {"X-HNX-TLP", "red"}, "amber": {"X-HNX-TLP", "amber"},
	} {
		clean := f.do("POST", "/v1/chat/completions", agentKey, chatBody("far", "messages", []any{msg("user", "x")}), label...)
		got := f.do("POST", "/v1/chat/completions", agentKey, chatBody("far", "messages", []any{msg("user", f.cred)}),
			append([]string{"X-HNX-Tag", strings.ReplaceAll(name, " ", "-")}, label...)...)
		sameReply(t, name, got, clean)
	}
	total := 0
	for _, r := range f.trips() {
		total += int(r["count"].(float64))
		if r["trip"] != "honeytoken" {
			t.Errorf("record %v", r)
		}
	}
	if total != 3 || f.sent() != 0 {
		t.Errorf("%d recorded, %d sent", total, f.sent())
	}
}

// A trip answers the very bytes of a real refusal of a call with its own label: here one whose
// key sends at red, so that its green call is refused by TLP itself.
func TestATripAndARealRefusalOfTheSameLabelAreTheSameBytes(t *testing.T) {
	f := newHoneyFixture(t)
	body := chatBody("far", "messages", []any{msg("user", "x")})
	red := newFixtureOpts(t, func(o *Options) {}, leaving, func(cfg map[string]any) {
		cfg["keys"].([]any)[0].(map[string]any)["tlp_ceiling"] = "red"
	})
	want := red.do("POST", "/v1/chat/completions", agentKey, body, "X-HNX-TLP", "green")
	if _, code := want.errCode(t); want.status != 403 || code != "tlp_refused" {
		t.Fatalf("the reference is %d %s", want.status, want.body)
	}
	got := f.do("POST", "/v1/chat/completions", agentKey, chatBody("far", "messages", []any{msg("user", f.cred)}), "X-HNX-TLP", "green")
	sameReply(t, "green", got, want)
}

func TestARecordNamesAtMostEightTokens(t *testing.T) {
	planted, text := map[string][2]string{}, ""
	for i := range maxTripTokens + 2 {
		v := drawCredential(t, "api-key")
		planted[fmt.Sprintf("hny-%012d", i)] = [2]string{"credential", v}
		text += v + " "
	}
	h, _ := plant(t, planted)
	if got := h.scan(nil, []byte(text)); got == nil || len(got.Tokens) != 8 {
		t.Errorf("%v", got)
	}
}

func TestAURLsSlugIsNoKeyOfOurs(t *testing.T) {
	h, _ := plant(t, map[string][2]string{})
	for _, slug := range []string{
		"sk-how-to-configure-the-network-bridge-on-linux-servers",
		"sk-SK-slovensko-cestovny-ruch-a-hory-leto-a-priroda",
		"sk-The-Complete-Guide-To-Home-Lab-Networking-And-More",
		"sk-release-notes-v2-14-3-windows-and-linux-x64-builds",
		"sk_learn_model_selection_train_test_split_docs_guide",
		"sk-Annual-Report-Final-Version-For-Review-By-The-Board",
	} {
		// cut to a drawn key's length, and ended as one may end: the length and the end alone are
		// not enough
		slug = slug[:seededKeyLen-1] + "s"
		if got := h.scan(nil, []byte("see https://example.com/"+slug+" today")); got != nil {
			t.Errorf("%s: %v", slug, got.Tokens)
		}
	}
	if got := h.scan(nil, []byte(drawnKey(t))); got == nil || got.Tokens[0].Kind != kindGatewayKey {
		t.Errorf("a drawn key: %v", got)
	}
}

func TestAFleetRouteRecordsAPlantedKey(t *testing.T) {
	cred := drawCredential(t, "api-key")
	h, _ := plant(t, map[string][2]string{"hny-000000000001": {"credential", cred}})
	dir := t.TempDir()
	f := newFixtureOpts(t, func(o *Options) {
		o.Honeytokens = h
		o.Fleet = fleetstop.NewScoped(filepath.Join(dir, "stop"), filepath.Join(dir, "flag"))
	}, func(cfg map[string]any) { cfg["fleet_stop_key_env"] = "HNX_SECRET_STOP" })
	for _, c := range [][2]string{{"GET", "/admin/fleet"}, {"POST", "/admin/fleet/stop"}, {"POST", "/admin/fleet/start"}} {
		if r := f.do(c[0], c[1], cred, nil); r.status != 401 {
			t.Fatalf("%v: %d", c, r.status)
		}
	}
	f.waitIdle()
	f.usageLog.Flush(5 * time.Second)
	total := 0
	for _, r := range f.records() {
		if r["trip"] == "honeytoken" {
			total += int(r["count"].(float64))
		}
	}
	if total != 3 {
		t.Errorf("%d recorded", total)
	}
}

func TestADigestSetOfAnotherKeyIsRefusedAtStart(t *testing.T) {
	_, hc := plant(t, map[string][2]string{})
	other := draw("abcdef", 40)
	_, err := LoadHoneytokens(&Config{Honeytokens: hc}, "", envLookup(map[string]string{"HNX_SECRET_DIGEST": other}))
	if err == nil || !strings.Contains(err.Error(), "made with another key: run hnx honeytokens digests") ||
		strings.Contains(err.Error(), other) {
		t.Errorf("%v", err)
	}
}

func TestATripIsNotFoldedIntoOtherRefusals(t *testing.T) {
	f := newHoneyFixture(t)
	body := chatBody("far", "messages", []any{msg("user", "x")})
	for i := range MaxHeldRefusalsPerKey + 2 {
		f.do("POST", "/v1/chat/completions", agentKey, body, "X-HNX-TLP", "red", "X-HNX-Tag", fmt.Sprintf("t-%d", i))
	}
	// the tag is the caller's to choose: a new one for each call makes no new trip record
	for i := range 3 {
		f.do("POST", "/v1/chat/completions", agentKey, chatBody("far", "messages", []any{msg("user", f.cred)}), "X-HNX-TLP", "green", "X-HNX-Tag", fmt.Sprintf("u-%d", i))
	}
	trips := f.trips()
	if len(trips) != 1 || trips[0]["aggregated_overflow"] != false || trips[0]["count"] != float64(3) {
		t.Fatalf("trips %v", trips)
	}
}

func TestNothingIsScannedWhenNothingIsSet(t *testing.T) {
	f := newFixture(t, leaving)
	body := chatBody("far", "messages", []any{msg("user", "sk-"+draw("abcdef", 43)+" hnxrun1.a."+draw("a", 43))})
	// the prompt check may refuse such strings; the honeytoken step does not
	if r := f.do("POST", "/v1/chat/completions", agentKey, body, "X-HNX-TLP", "green"); strings.Contains(string(r.body), "tlp_refused") {
		t.Fatalf("%d %s", r.status, r.body)
	}
	f.waitIdle()
	f.usageLog.Flush(5 * time.Second)
	if data, _ := os.ReadFile(f.usage); strings.Contains(string(data), "trip") {
		t.Errorf("%s", data)
	}
	if strings.Contains(string(mustJSON(Config{})), "honeytokens") {
		t.Error("an unset block is written")
	}
}

func TestTheHoneytokensBlockIsWholeOrAbsent(t *testing.T) {
	f := newFixture(t)
	for name, block := range map[string]map[string]any{
		"no zone":    {"digests_file": "d.json", "digest_key_env": "HNX_SECRET_DIGEST"},
		"no key":     {"digests_file": "d.json", "canary_zone": testZone},
		"no file":    {"digest_key_env": "HNX_SECRET_DIGEST", "canary_zone": testZone},
		"empty":      {},
		"bad zone":   {"digests_file": "d.json", "digest_key_env": "HNX_SECRET_DIGEST", "canary_zone": "Canary.Example.com."},
		"a used key": {"digests_file": "d.json", "digest_key_env": "HNX_SECRET_ADMIN", "canary_zone": testZone},
	} {
		f.cfg["honeytokens"] = block
		if _, err := ParseConfig(mustJSON(f.cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, hc := plant(t, map[string][2]string{})
	short := draw("abcdef", 31)
	for name, env := range map[string]map[string]string{"unset": {}, "short": {"HNX_SECRET_DIGEST": short}} {
		_, err := LoadHoneytokens(&Config{Honeytokens: hc}, "", envLookup(env))
		if err == nil || strings.Contains(err.Error(), short) {
			t.Errorf("%s: %v", name, err)
		}
	}
	good := draw("abcdef", 32)
	ok := envLookup(map[string]string{"HNX_SECRET_DIGEST": good})
	for name, text := range map[string]string{
		"missing": "", "not json": "{", "a broker's set": `{"version":1,"verifier":"broker","key_check":"` + keyCheck(good) + `","digests":[]}`,
		"a value":        `{"version":1,"verifier":"gateway","key_check":"` + keyCheck(good) + `","digests":[],"values":[]}`,
		"a short digest": `{"version":1,"verifier":"gateway","key_check":"` + keyCheck(good) + `","digests":[{"id":"a","kind":"credential","digest":"00"}]}`,
		"no key check":   `{"version":1,"verifier":"gateway","digests":[]}`,
	} {
		bad := *hc
		bad.DigestsFile = filepath.Join(t.TempDir(), "d.json")
		if text != "" {
			_ = os.WriteFile(bad.DigestsFile, []byte(text), 0o600)
		}
		if _, err := LoadHoneytokens(&Config{Honeytokens: &bad}, "", ok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// BenchmarkHoneytokenScan reads a megabyte of prose, of near-candidates and of candidates.
func BenchmarkHoneytokenScan(b *testing.B) {
	h, _ := plant(b, map[string][2]string{"hny-000000000001": {"credential", drawCredential(b, "api-key")}})
	for name, unit := range map[string]string{
		"prose": "The quick brown fox jumps over the lazy dog. ", "near": "sk-sk-AKIA ghp_hnxrun1.x.",
		"candidates": "AKIA", "names": "a." + testZone + " ",
	} {
		data := []byte(strings.Repeat(unit, 1<<20/len(unit)))
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				h.scan(nil, data)
			}
		})
	}
}
