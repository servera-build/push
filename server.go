package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	maxPayload = 4096 // Apple's limit for an alert
	// A Live Activity's content-state; Apple allows the whole push 4 KB.
	maxActivityState = 1024
	burst            = 20 // pushes a grant may send at once
	refillEvery      = 6 * time.Second
	perDay           = 2000
	grantsPerHour    = 30 // new grants one address may ask for
	placeholderMsg   = "New notification"
)

var (
	apnsTokenRE = regexp.MustCompile(`^[0-9a-fA-F]{64,200}$`)
	collapseRE  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	idRE        = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)
	// A Live Activity's push token, as the phone reads it: hex.
	activityTokenRE = regexp.MustCompile(`^[0-9a-fA-F]{32,256}$`)
)

type relay struct {
	store  *store
	sender sender
	log    *slog.Logger

	mu      sync.Mutex
	buckets map[string]*bucket // per grant hash, for bursts
	signups map[string]*bucket // per client address, for new grants
}

type bucket struct {
	tokens float64
	at     time.Time
}

// take spends one token from the bucket, refilled at one per every, up to max.
func take(m map[string]*bucket, key string, max float64, every time.Duration) bool {
	now := time.Now()
	b, ok := m[key]
	if !ok {
		b = &bucket{tokens: max, at: now}
		m[key] = b
	}
	b.tokens = min(max, b.tokens+now.Sub(b.at).Seconds()/every.Seconds())
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func newRelay(st *store, s sender, log *slog.Logger) *relay {
	return &relay{store: st, sender: s, log: log, buckets: map[string]*bucket{}, signups: map[string]*bucket{}}
}

func (rl *relay) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("POST /v1/grants", rl.createGrant)
	mux.HandleFunc("PUT /v1/grants", rl.updateGrant)
	mux.HandleFunc("DELETE /v1/grants", rl.deleteGrant)
	mux.HandleFunc("POST /v1/push", rl.push)
	mux.HandleFunc("POST /v1/activity", rl.activity)
	return http.MaxBytesHandler(mux, 16<<10)
}

type grantInput struct {
	APNsToken   string `json:"apnsToken"`
	Environment string `json:"environment"`
	// App is the app the token belongs to: "ios" (the default, for apps from before the Mac had
	// notifications) or "mac". Apple delivers a token only under its own app's topic.
	App string `json:"app,omitempty"`
}

func (in grantInput) valid() (grant, error) {
	if !apnsTokenRE.MatchString(in.APNsToken) {
		return grant{}, errors.New("apnsToken must be the hex token Apple gave the app")
	}
	if in.Environment != "sandbox" && in.Environment != "production" {
		return grant{}, errors.New(`environment must be "sandbox" or "production"`)
	}
	app := in.App
	if app == "" {
		app = appIOS
	}
	if app != appIOS && app != appMac {
		return grant{}, errors.New(`app must be "ios" or "mac"`)
	}
	return grant{Token: strings.ToLower(in.APNsToken), Env: in.Environment, App: app}, nil
}

// The apps a grant can belong to.
const (
	appIOS = "ios"
	appMac = "mac"
)

// createGrant is called by the app: it gets a grant to hand to one installation.
func (rl *relay) createGrant(w http.ResponseWriter, r *http.Request) {
	rl.mu.Lock()
	ok := take(rl.signups, clientIP(r), grantsPerHour, time.Hour/grantsPerHour)
	rl.mu.Unlock()
	if !ok {
		fail(w, http.StatusTooManyRequests, "too many new grants from this address, try again later")
		return
	}
	var in grantInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "the body must be JSON")
		return
	}
	gr, err := in.valid()
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	g := base64.RawURLEncoding.EncodeToString(b)
	if err := rl.store.create(r.Context(), g, gr); err != nil {
		rl.internal(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"grant": g})
}

// updateGrant is called by the app when Apple gives it a new token.
func (rl *relay) updateGrant(w http.ResponseWriter, r *http.Request) {
	g, ok := bearer(w, r)
	if !ok {
		return
	}
	var in grantInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "the body must be JSON")
		return
	}
	gr, err := in.valid()
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	rl.grantResult(w, rl.store.update(r.Context(), g, gr), http.StatusNoContent)
}

// deleteGrant is called by the app when it unpairs, or by the installation when the phone is
// revoked there.
func (rl *relay) deleteGrant(w http.ResponseWriter, r *http.Request) {
	g, ok := bearer(w, r)
	if !ok {
		return
	}
	rl.grantResult(w, rl.store.delete(r.Context(), g), http.StatusNoContent)
}

type pushInput struct {
	Ciphertext   string `json:"ciphertext"`   // base64: HPKE encapsulated key, then the sealed notification
	Installation string `json:"installation"` // which of the phone's keys opens it
	Thread       string `json:"thread,omitempty"`
	CollapseID   string `json:"collapseId,omitempty"`
	Urgent       bool   `json:"urgent,omitempty"`
}

// push is called by an installation: it forwards a sealed notification to the grant's phone.
func (rl *relay) push(w http.ResponseWriter, r *http.Request) {
	g, ok := bearer(w, r)
	if !ok {
		return
	}
	var in pushInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "the body must be JSON")
		return
	}
	if _, err := base64.StdEncoding.DecodeString(in.Ciphertext); err != nil || in.Ciphertext == "" {
		fail(w, http.StatusBadRequest, "ciphertext must be base64")
		return
	}
	if !idRE.MatchString(in.Installation) {
		fail(w, http.StatusBadRequest, "installation must be the installation's id")
		return
	}
	if (in.CollapseID != "" && !collapseRE.MatchString(in.CollapseID)) || (in.Thread != "" && !collapseRE.MatchString(in.Thread)) {
		fail(w, http.StatusBadRequest, "collapseId and thread are up to 64 letters, digits and . _ : -")
		return
	}
	gr, err := rl.store.get(r.Context(), g)
	if err != nil {
		rl.grantResult(w, err, 0)
		return
	}
	rl.mu.Lock()
	ok = take(rl.buckets, string(hashGrant(g)), burst, refillEvery)
	rl.mu.Unlock()
	if !ok {
		fail(w, http.StatusTooManyRequests, "too many notifications for this phone, slow down")
		return
	}
	if within, err := rl.store.count(r.Context(), g, perDay); err != nil {
		rl.grantResult(w, err, 0)
		return
	} else if !within {
		fail(w, http.StatusTooManyRequests, "this phone has had its notifications for today")
		return
	}
	aps := map[string]any{
		"alert":           map[string]string{"title": "Servera", "body": placeholderMsg},
		"sound":           "default",
		"mutable-content": 1,
	}
	if in.Thread != "" {
		aps["thread-id"] = in.Thread
	}
	payload, _ := json.Marshal(map[string]any{"aps": aps, "e": in.Ciphertext, "i": strings.ToLower(in.Installation)})
	if len(payload) > maxPayload {
		fail(w, http.StatusRequestEntityTooLarge, "the notification is larger than Apple allows")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	err = rl.sender.send(ctx, message{Env: gr.Env, App: gr.App, Token: gr.Token, Payload: payload, CollapseID: in.CollapseID, Urgent: in.Urgent})
	if errors.Is(err, errGone) {
		_ = rl.store.delete(r.Context(), g)
		fail(w, http.StatusGone, "the phone no longer receives notifications; forget this grant")
		return
	}
	if err != nil {
		rl.log.Warn("push failed", "err", err)
		fail(w, http.StatusBadGateway, "apple did not take the notification, try again later")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

type activityInput struct {
	Token     string          `json:"token"` // the Live Activity's own push token (hex)
	Event     string          `json:"event"` // update or end
	State     json.RawMessage `json:"state"` // the activity's content-state, as the app decodes it
	DismissAt int64           `json:"dismissAt,omitempty"`
	StaleAt   int64           `json:"staleAt,omitempty"`
}

// activity is called by an installation: it updates or ends a Live Activity the grant's phone
// started (a deploy in progress). Unlike a notification, a Live Activity's state is not sealed:
// the system draws it without the app. The installation sends only a deploy's phase and times.
func (rl *relay) activity(w http.ResponseWriter, r *http.Request) {
	g, ok := bearer(w, r)
	if !ok {
		return
	}
	var in activityInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "the body must be JSON")
		return
	}
	var state map[string]any
	switch {
	case !activityTokenRE.MatchString(in.Token):
		fail(w, http.StatusBadRequest, "token must be the Live Activity's push token, in hex")
		return
	case in.Event != "update" && in.Event != "end":
		fail(w, http.StatusBadRequest, `event must be "update" or "end"`)
		return
	case len(in.State) > maxActivityState || json.Unmarshal(in.State, &state) != nil || state == nil:
		fail(w, http.StatusBadRequest, "state must be a JSON object of up to 1 KB")
		return
	}
	gr, err := rl.store.get(r.Context(), g)
	if err != nil {
		rl.grantResult(w, err, 0)
		return
	}
	if gr.App != appIOS {
		// Live Activities are the iPhone's: a Mac has none to update.
		fail(w, http.StatusBadRequest, "only the iPhone app has Live Activities")
		return
	}
	rl.mu.Lock()
	ok = take(rl.buckets, string(hashGrant(g)), burst, refillEvery)
	rl.mu.Unlock()
	if !ok {
		fail(w, http.StatusTooManyRequests, "too many notifications for this phone, slow down")
		return
	}
	if within, err := rl.store.count(r.Context(), g, perDay); err != nil {
		rl.grantResult(w, err, 0)
		return
	} else if !within {
		fail(w, http.StatusTooManyRequests, "this phone has had its notifications for today")
		return
	}
	aps := map[string]any{"timestamp": time.Now().Unix(), "event": in.Event, "content-state": in.State}
	if in.DismissAt > 0 {
		aps["dismissal-date"] = in.DismissAt
	}
	if in.StaleAt > 0 {
		aps["stale-date"] = in.StaleAt
	}
	payload, _ := json.Marshal(map[string]any{"aps": aps})
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	err = rl.sender.send(ctx, message{Env: gr.Env, Token: strings.ToLower(in.Token), Payload: payload, Urgent: true, Activity: true})
	if errors.Is(err, errGone) {
		// The activity ended or its token changed: the phone itself still receives.
		fail(w, http.StatusGone, "this Live Activity is over")
		return
	}
	if err != nil {
		rl.log.Warn("activity push failed", "err", err)
		fail(w, http.StatusBadGateway, "apple did not take the update, try again later")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (rl *relay) grantResult(w http.ResponseWriter, err error, okStatus int) {
	switch {
	case errors.Is(err, errNoGrant):
		fail(w, http.StatusGone, "unknown grant; the phone unpaired or was reset")
	case err != nil:
		rl.internal(w, err)
	default:
		w.WriteHeader(okStatus)
	}
}

func (rl *relay) internal(w http.ResponseWriter, err error) {
	rl.log.Error("request failed", "err", err)
	fail(w, http.StatusInternalServerError, "internal error")
}

func bearer(w http.ResponseWriter, r *http.Request) (string, bool) {
	g, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(g) < 40 {
		fail(w, http.StatusUnauthorized, "send the grant as a bearer token")
		return "", false
	}
	return g, true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// Behind the project's edge the address arrives in X-Forwarded-For; the edge sets it.
	if trustProxy {
		if f := r.Header.Get("X-Forwarded-For"); f != "" {
			parts := strings.Split(f, ",")
			host = strings.TrimSpace(parts[len(parts)-1])
		}
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
