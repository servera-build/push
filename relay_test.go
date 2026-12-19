package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSender struct {
	mu   sync.Mutex
	sent []message
	err  error
}

func (f *fakeSender) send(_ context.Context, m message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.sent = append(f.sent, m)
	return nil
}

func newTestRelay(t *testing.T) (*httptest.Server, *fakeSender, *store) {
	t.Helper()
	st, err := openStore(filepath.Join(t.TempDir(), "push.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.db.Close() })
	f := &fakeSender{}
	srv := httptest.NewServer(newRelay(st, f, slog.New(slog.NewTextHandler(io.Discard, nil))).routes())
	t.Cleanup(srv.Close)
	return srv, f, st
}

func call(t *testing.T, method, url, grant string, body any) (int, map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, url, &buf)
	if grant != "" {
		req.Header.Set("Authorization", "Bearer "+grant)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]string{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

var token = strings.Repeat("ab", 32)

const install = "01a28165-49cb-712d-b59c-f3904cbef087"

func TestGrantAndPush(t *testing.T) {
	srv, f, st := newTestRelay(t)
	code, out := call(t, "POST", srv.URL+"/v1/grants", "", grantInput{APNsToken: token, Environment: "sandbox"})
	if code != http.StatusCreated || len(out["grant"]) != 43 {
		t.Fatalf("create grant: %d %v", code, out)
	}
	g := out["grant"]

	// The database holds the grant's hash, never the grant.
	var n int
	if err := st.db.QueryRow(`SELECT count(*) FROM grants WHERE hash=?`, []byte(g)).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the grant is stored as itself: %d %v", n, err)
	}

	ct := base64.StdEncoding.EncodeToString([]byte("sealed"))
	code, out = call(t, "POST", srv.URL+"/v1/push", g, pushInput{Ciphertext: ct, Installation: install, Thread: "project-1", CollapseID: "dep-1", Urgent: true})
	if code != http.StatusAccepted {
		t.Fatalf("push: %d %v", code, out)
	}
	if len(f.sent) != 1 {
		t.Fatalf("sent %d", len(f.sent))
	}
	m := f.sent[0]
	if m.Token != token || m.Env != "sandbox" || m.CollapseID != "dep-1" || !m.Urgent {
		t.Fatalf("message %+v", m)
	}
	var p struct {
		APS struct {
			Alert   struct{ Title, Body string }
			Mutable int    `json:"mutable-content"`
			Thread  string `json:"thread-id"`
		} `json:"aps"`
		E, I string
	}
	if err := json.Unmarshal(m.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.APS.Alert.Body != placeholderMsg || p.APS.Mutable != 1 || p.APS.Thread != "project-1" || p.E != ct || p.I != install {
		t.Fatalf("payload %s", m.Payload)
	}

	// A new token from Apple, then the app unpairs: the grant stops working.
	if code, _ = call(t, "PUT", srv.URL+"/v1/grants", g, grantInput{APNsToken: strings.Repeat("cd", 32), Environment: "production"}); code != http.StatusNoContent {
		t.Fatalf("update: %d", code)
	}
	if gr, _ := st.get(context.Background(), g); gr.Token != strings.Repeat("cd", 32) || gr.Env != "production" {
		t.Fatalf("update kept %+v", gr)
	}
	if code, _ = call(t, "DELETE", srv.URL+"/v1/grants", g, nil); code != http.StatusNoContent {
		t.Fatalf("delete: %d", code)
	}
	if code, _ = call(t, "POST", srv.URL+"/v1/push", g, pushInput{Ciphertext: ct, Installation: install}); code != http.StatusGone {
		t.Fatalf("push after delete: %d", code)
	}
}

func TestRefusals(t *testing.T) {
	srv, f, _ := newTestRelay(t)
	for _, in := range []grantInput{{APNsToken: "zz", Environment: "sandbox"}, {APNsToken: token, Environment: "staging"}} {
		if code, _ := call(t, "POST", srv.URL+"/v1/grants", "", in); code != http.StatusBadRequest {
			t.Fatalf("bad grant %+v: %d", in, code)
		}
	}
	if code, _ := call(t, "POST", srv.URL+"/v1/push", "", pushInput{}); code != http.StatusUnauthorized {
		t.Fatalf("no grant: %d", code)
	}
	_, out := call(t, "POST", srv.URL+"/v1/grants", "", grantInput{APNsToken: token, Environment: "sandbox"})
	g := out["grant"]
	ct := base64.StdEncoding.EncodeToString([]byte("x"))
	for _, in := range []pushInput{
		{Ciphertext: "not base64!", Installation: install},
		{Ciphertext: ct, Installation: "x"},
		{Ciphertext: ct, Installation: install, CollapseID: "has spaces"},
		{Ciphertext: base64.StdEncoding.EncodeToString(make([]byte, 4000)), Installation: install},
	} {
		if code, _ := call(t, "POST", srv.URL+"/v1/push", g, in); code != http.StatusBadRequest && code != http.StatusRequestEntityTooLarge {
			t.Fatalf("bad push %+v: %d", in.CollapseID, code)
		}
	}
	if len(f.sent) != 0 {
		t.Fatalf("a refused push was sent")
	}
}

func TestBurstLimit(t *testing.T) {
	srv, _, _ := newTestRelay(t)
	_, out := call(t, "POST", srv.URL+"/v1/grants", "", grantInput{APNsToken: token, Environment: "sandbox"})
	in := pushInput{Ciphertext: base64.StdEncoding.EncodeToString([]byte("x")), Installation: install}
	for i := 0; i < burst; i++ {
		if code, _ := call(t, "POST", srv.URL+"/v1/push", out["grant"], in); code != http.StatusAccepted {
			t.Fatalf("push %d: %d", i, code)
		}
	}
	if code, _ := call(t, "POST", srv.URL+"/v1/push", out["grant"], in); code != http.StatusTooManyRequests {
		t.Fatalf("over the burst: %d", code)
	}
}

func TestDailyLimit(t *testing.T) {
	_, _, st := newTestRelay(t)
	ctx := context.Background()
	if err := st.create(ctx, "g", grant{Token: token, Env: "sandbox"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if ok, err := st.count(ctx, "g", 3); !ok || err != nil {
			t.Fatalf("count %d: %v %v", i, ok, err)
		}
	}
	if ok, _ := st.count(ctx, "g", 3); ok {
		t.Fatal("the fourth push of a day of three went through")
	}
}

func TestGoneForgetsGrant(t *testing.T) {
	srv, f, st := newTestRelay(t)
	_, out := call(t, "POST", srv.URL+"/v1/grants", "", grantInput{APNsToken: token, Environment: "sandbox"})
	f.err = errGone
	code, _ := call(t, "POST", srv.URL+"/v1/push", out["grant"], pushInput{Ciphertext: base64.StdEncoding.EncodeToString([]byte("x")), Installation: install})
	if code != http.StatusGone {
		t.Fatalf("gone: %d", code)
	}
	if _, err := st.get(context.Background(), out["grant"]); err != errNoGrant {
		t.Fatalf("the grant of a gone token stayed: %v", err)
	}
}

func TestSweep(t *testing.T) {
	_, _, st := newTestRelay(t)
	ctx := context.Background()
	_ = st.create(ctx, "old", grant{Token: token, Env: "sandbox"})
	_ = st.create(ctx, "new", grant{Token: token, Env: "sandbox"})
	_, _ = st.db.Exec(`UPDATE grants SET used_at=? WHERE hash=?`, time.Now().Add(-100*24*time.Hour).Unix(), hashGrant("old"))
	if n, err := st.sweep(ctx, 90*24*time.Hour); n != 1 || err != nil {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if _, err := st.get(ctx, "new"); err != nil {
		t.Fatal("the sweep removed a grant in use")
	}
}

// TestAPNsRequest checks what goes to Apple: the path, the headers, and a JWT Apple's key verifies.
func TestAPNsRequest(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(t.TempDir(), "AuthKey.p8")
	_ = os.WriteFile(path, pemKey, 0o600)
	loaded, err := loadAPNsKey(path)
	if err != nil {
		t.Fatal(err)
	}
	inline, err := loadAPNsKey(string(pemKey))
	if err != nil || !inline.Equal(loaded) {
		t.Fatalf("the key given as a variable: %v", err)
	}

	var got *http.Request
	var body []byte
	apple := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, body = r, must(io.ReadAll(r.Body))
		if strings.HasSuffix(r.URL.Path, "/gone") {
			w.WriteHeader(http.StatusGone)
			w.Write([]byte(`{"reason":"Unregistered"}`))
		}
	}))
	apple.EnableHTTP2 = true
	apple.StartTLS()
	defer apple.Close()

	c := newAPNs(loaded, "KEY123", "TEAM45", map[string]string{appIOS: "build.servera.app", appMac: "build.servera.mac"})
	c.hosts["sandbox"] = apple.URL
	c.http = apple.Client()
	if err := c.send(context.Background(), message{Env: "sandbox", Token: token, Payload: []byte(`{"aps":{}}`), CollapseID: "c1", Urgent: true}); err != nil {
		t.Fatal(err)
	}
	if got.ProtoMajor != 2 || got.URL.Path != "/3/device/"+token || got.Header.Get("apns-topic") != "build.servera.app" ||
		got.Header.Get("apns-priority") != "10" || got.Header.Get("apns-collapse-id") != "c1" || got.Header.Get("apns-push-type") != "alert" ||
		string(body) != `{"aps":{}}` {
		t.Fatalf("request %s %s %v %s", got.Proto, got.URL.Path, got.Header, body)
	}
	jwt := strings.TrimPrefix(got.Header.Get("authorization"), "bearer ")
	parts := strings.Split(jwt, ".")
	head, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&key.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the JWT's signature does not verify")
	}
	if !strings.Contains(string(head), `"kid":"KEY123"`) || !strings.Contains(string(claims), `"iss":"TEAM45"`) {
		t.Fatalf("jwt %s %s", head, claims)
	}
	if err := c.send(context.Background(), message{Env: "sandbox", Token: token, Payload: []byte(`{}`), Activity: true}); err != nil {
		t.Fatal(err)
	}
	if got.Header.Get("apns-topic") != "build.servera.app.push-type.liveactivity" || got.Header.Get("apns-push-type") != "liveactivity" {
		t.Fatalf("activity request %v", got.Header)
	}
	// A Mac's token goes under the Mac app's topic.
	if err := c.send(context.Background(), message{Env: "sandbox", App: appMac, Token: token, Payload: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if got.Header.Get("apns-topic") != "build.servera.mac" || got.Header.Get("apns-push-type") != "alert" {
		t.Fatalf("mac request %v", got.Header)
	}
	if err := c.send(context.Background(), message{Env: "sandbox", Token: "gone", Payload: []byte(`{}`)}); err != errGone {
		t.Fatalf("410 gave %v", err)
	}
}

func must[T any](v T, _ error) T { return v }

// A Live Activity's update goes to the activity's own token as a liveactivity push; Apple
// saying the activity is gone ends that activity, not the phone's grant.
func TestActivity(t *testing.T) {
	srv, f, st := newTestRelay(t)
	_, out := call(t, "POST", srv.URL+"/v1/grants", "", grantInput{APNsToken: token, Environment: "sandbox"})
	g := out["grant"]
	activityToken := strings.Repeat("EF", 40)
	state := json.RawMessage(`{"phase":"building","since":1700000000}`)

	for name, in := range map[string]activityInput{
		"bad token": {Token: "not-hex", Event: "update", State: state},
		"bad event": {Token: activityToken, Event: "start", State: state},
		"no state":  {Token: activityToken, Event: "update"},
		"big state": {Token: activityToken, Event: "update", State: json.RawMessage(`{"x":"` + strings.Repeat("a", 1100) + `"}`)},
	} {
		if code, _ := call(t, "POST", srv.URL+"/v1/activity", g, in); code != http.StatusBadRequest {
			t.Fatalf("%s: %d", name, code)
		}
	}
	in := activityInput{Token: activityToken, Event: "end", State: state, DismissAt: 1700000900}
	if code, out := call(t, "POST", srv.URL+"/v1/activity", g, in); code != http.StatusAccepted {
		t.Fatalf("activity: %d %v", code, out)
	}
	m := f.sent[0]
	if !m.Activity || m.Token != strings.ToLower(activityToken) || m.Env != "sandbox" {
		t.Fatalf("message %+v", m)
	}
	var p struct {
		APS struct {
			Event     string          `json:"event"`
			State     json.RawMessage `json:"content-state"`
			Dismissal int64           `json:"dismissal-date"`
			Timestamp int64           `json:"timestamp"`
		} `json:"aps"`
	}
	if err := json.Unmarshal(m.Payload, &p); err != nil || p.APS.Event != "end" || string(p.APS.State) != string(state) ||
		p.APS.Dismissal != 1700000900 || p.APS.Timestamp == 0 {
		t.Fatalf("payload %s", m.Payload)
	}

	f.err = errGone
	if code, _ := call(t, "POST", srv.URL+"/v1/activity", g, in); code != http.StatusGone {
		t.Fatalf("a gone activity: %d", code)
	}
	if _, err := st.get(context.Background(), g); err != nil {
		t.Fatalf("a gone activity took the grant with it: %v", err)
	}
}

// A grant says which app its token is for: a Mac's notifications go under the Mac app's topic,
// a grant from an app that does not say is the iPhone's, and a Mac has no Live Activities.
func TestMacGrant(t *testing.T) {
	srv, f, st := newTestRelay(t)
	if code, _ := call(t, "POST", srv.URL+"/v1/grants", "", grantInput{APNsToken: token, Environment: "production", App: "watch"}); code != http.StatusBadRequest {
		t.Fatalf("unknown app: %d", code)
	}
	_, out := call(t, "POST", srv.URL+"/v1/grants", "", grantInput{APNsToken: token, Environment: "production", App: appMac})
	mac := out["grant"]
	_, out = call(t, "POST", srv.URL+"/v1/grants", "", grantInput{APNsToken: token, Environment: "production"})
	phone := out["grant"]
	if gr, _ := st.get(context.Background(), phone); gr.App != appIOS {
		t.Fatalf("a grant without an app is %q", gr.App)
	}

	ct := base64.StdEncoding.EncodeToString([]byte("sealed"))
	for _, g := range []string{mac, phone} {
		if code, out := call(t, "POST", srv.URL+"/v1/push", g, pushInput{Ciphertext: ct, Installation: install}); code != http.StatusAccepted {
			t.Fatalf("push: %d %v", code, out)
		}
	}
	if len(f.sent) != 2 || f.sent[0].App != appMac || f.sent[1].App != appIOS {
		t.Fatalf("sent %+v", f.sent)
	}

	// A new token keeps the grant the Mac's.
	if code, _ := call(t, "PUT", srv.URL+"/v1/grants", mac, grantInput{APNsToken: strings.Repeat("cd", 32), Environment: "production", App: appMac}); code != http.StatusNoContent {
		t.Fatalf("update: %d", code)
	}
	if gr, _ := st.get(context.Background(), mac); gr.App != appMac || gr.Token != strings.Repeat("cd", 32) {
		t.Fatalf("update kept %+v", gr)
	}

	state := json.RawMessage(`{"phase":"building"}`)
	if code, _ := call(t, "POST", srv.URL+"/v1/activity", mac, activityInput{Token: strings.Repeat("EF", 40), Event: "update", State: state}); code != http.StatusBadRequest {
		t.Fatalf("a Mac's activity: %d", code)
	}
}

// A database from before grants named their app opens, and its grants are the iPhone's.
func TestMigratesOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "push.db")
	st, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	// The table as the first relay made it.
	if _, err := st.db.Exec(`DROP TABLE grants; CREATE TABLE grants (hash BLOB PRIMARY KEY, apns_token TEXT NOT NULL, env TEXT NOT NULL,
		created_at INTEGER NOT NULL, used_at INTEGER NOT NULL, day INTEGER NOT NULL DEFAULT 0, day_count INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO grants (hash, apns_token, env, created_at, used_at) VALUES (?,?,?,0,0)`, hashGrant("old"), token, "production"); err != nil {
		t.Fatal(err)
	}
	st.db.Close()
	for range 2 { // opening it again finds the column already there
		st, err = openStore(path)
		if err != nil {
			t.Fatal(err)
		}
		gr, err := st.get(context.Background(), "old")
		if err != nil || gr.App != appIOS || gr.Token != token {
			t.Fatalf("old grant %+v %v", gr, err)
		}
		st.db.Close()
	}
}
