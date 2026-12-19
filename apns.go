package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"strings"
)

// errGone means Apple no longer delivers to the token: the app was removed or the token replaced.
var errGone = errors.New("the phone's token is no longer valid")

type message struct {
	Env        string
	App        string // ios or mac: picks the topic
	Token      string
	Payload    []byte
	CollapseID string
	Urgent     bool
	// Activity sends to a Live Activity's own push token, as a liveactivity push.
	Activity bool
}

type sender interface {
	send(ctx context.Context, m message) error
}

// apnsClient sends to Apple over HTTP/2 with a token-based (.p8) key.
type apnsClient struct {
	keyID, teamID string
	topics        map[string]string // app → its bundle id, the topic Apple delivers under
	key           *ecdsa.PrivateKey
	hosts         map[string]string // env → base URL
	http          *http.Client

	mu        sync.Mutex
	jwt       string
	jwtIssued time.Time
}

// loadAPNsKey reads the key from a file, or takes it as it is when the value is the PEM itself:
// a platform that sets secrets as variables can hand the relay the key without a file.
func loadAPNsKey(spec string) (*ecdsa.PrivateKey, error) {
	raw := []byte(spec)
	if !strings.HasPrefix(strings.TrimSpace(spec), "-----BEGIN") {
		var err error
		if raw, err = os.ReadFile(spec); err != nil {
			return nil, err
		}
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("the APNs key is not a PEM file (.p8)")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("the APNs key is not an EC key")
	}
	return ec, nil
}

// newAPNs sends for both apps with the team's one key: an APNs key is not tied to an app.
func newAPNs(key *ecdsa.PrivateKey, keyID, teamID string, topics map[string]string) *apnsClient {
	return &apnsClient{
		keyID: keyID, teamID: teamID, topics: topics, key: key,
		hosts: map[string]string{
			"production": "https://api.push.apple.com",
			"sandbox":    "https://api.sandbox.push.apple.com",
		},
		// net/http speaks HTTP/2 to Apple on its own once TLS offers it.
		http: &http.Client{Timeout: 15 * time.Second},
	}
}

// token returns the provider JWT, made again every 40 minutes (Apple accepts 20 to 60).
func (c *apnsClient) token() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jwt != "" && time.Since(c.jwtIssued) < 40*time.Minute {
		return c.jwt, nil
	}
	enc := base64.RawURLEncoding
	head, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": c.keyID})
	now := time.Now()
	claims, _ := json.Marshal(map[string]any{"iss": c.teamID, "iat": now.Unix()})
	unsigned := enc.EncodeToString(head) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	c.jwt, c.jwtIssued = unsigned+"."+enc.EncodeToString(sig), now
	return c.jwt, nil
}

func (c *apnsClient) send(ctx context.Context, m message) error {
	base, ok := c.hosts[m.Env]
	if !ok {
		return fmt.Errorf("unknown environment %q", m.Env)
	}
	jwt, err := c.token()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+m.Token, bytes.NewReader(m.Payload))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "bearer "+jwt)
	app := m.App
	if app == "" {
		app = appIOS
	}
	appTopic, ok := c.topics[app]
	if !ok {
		return fmt.Errorf("no topic for the %s app", app)
	}
	topic, kind, keep := appTopic, "alert", 24*time.Hour
	if m.Activity {
		// A deploy's progress is stale within minutes.
		topic, kind, keep = appTopic+".push-type.liveactivity", "liveactivity", 10*time.Minute
	}
	req.Header.Set("apns-topic", topic)
	req.Header.Set("apns-push-type", kind)
	req.Header.Set("apns-expiration", strconv.FormatInt(time.Now().Add(keep).Unix(), 10))
	priority := "5"
	if m.Urgent {
		priority = "10"
	}
	req.Header.Set("apns-priority", priority)
	if m.CollapseID != "" {
		req.Header.Set("apns-collapse-id", m.CollapseID)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var body struct {
		Reason string `json:"reason"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = json.Unmarshal(raw, &body)
	switch {
	case resp.StatusCode == http.StatusGone, body.Reason == "BadDeviceToken", body.Reason == "Unregistered",
		body.Reason == "DeviceTokenNotForTopic":
		return errGone
	case body.Reason == "ExpiredProviderToken":
		c.mu.Lock()
		c.jwt = ""
		c.mu.Unlock()
	}
	return fmt.Errorf("apple refused the notification: %d %s", resp.StatusCode, body.Reason)
}

// outbox writes each notification to a folder instead of sending it, for development: a test
// delivers the file to a simulator with `xcrun simctl push`.
type outbox struct {
	dir string
	mu  sync.Mutex
	n   int
}

func (o *outbox) send(_ context.Context, m message) error {
	if m.Token == "gone" {
		return errGone
	}
	o.mu.Lock()
	o.n++
	name := fmt.Sprintf("%s-%04d.apns", time.Now().UTC().Format("20060102T150405"), o.n)
	o.mu.Unlock()
	return os.WriteFile(filepath.Join(o.dir, name), m.Payload, 0o600)
}
