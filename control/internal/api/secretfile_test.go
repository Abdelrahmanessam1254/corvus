package api

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"corvus/control/internal/alerts"
	"corvus/control/internal/auth"
	"corvus/control/internal/seal"
	"corvus/control/internal/sso"
	"corvus/control/internal/store"
	"corvus/control/internal/validate"
)

// secretsDir makes a temporary directory the directory secret files must be in.
func secretsDir(t *testing.T) (dir string, put func(name, v string) string) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("CORVUS_SECRETS_DIR", dir)
	return dir, func(name, v string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return "file:" + filepath.Join(dir, name)
	}
}

// The OIDC client secret can be a file reference: it is checked when saved, stored as
// entered and read at each sign-in, so replacing the file rotates the secret.
func TestSSOClientSecretFileReference(t *testing.T) {
	dir, put := secretsDir(t)
	ref := put("oidc", "s3cret-value")
	e := newSSOEnv(t, nil)
	sealed, err := seal.Seal(e.s.DataKey, ref)
	if err != nil {
		t.Fatal(err)
	}
	zaSSOSettings(t, e, func(c *sso.Settings) { c.ClientSecret = sealed })
	if loc := e.login(e.browser()); loc != "/" {
		t.Fatalf("sign-in with the secret from a file: %q", loc)
	}
	// the identity provider's secret is rotated, then the file: the next sign-in uses it
	e.idp.secret = "rotated-value"
	if loc := e.login(e.browser()); loc == "/" {
		t.Fatal("sign-in with the old secret succeeded")
	}
	put("oidc", "rotated-value")
	if loc := e.login(e.browser()); loc != "/" {
		t.Fatalf("sign-in after replacing the file: %q", loc)
	}
	// a missing file fails the sign-in; the audit entry names the file
	_ = os.Remove(filepath.Join(dir, "oidc"))
	wantErr(t, e.get(e.browser(), e.console.URL+"/api/auth/oidc/start").Header.Get("Location"), "config")
	list, _ := e.s.Store.ListAudit(context.Background(), 1)
	if len(list) != 1 || !strings.Contains(string(list[0].Detail), filepath.Join(dir, "oidc")+" cannot be read") {
		t.Fatalf("audit: %+v", list)
	}

	// saving: a reference is checked, then stored as entered
	root, _ := e.s.Store.UserByEmail(context.Background(), "root@example.com")
	tok := auth.RandomToken(32)
	if err := e.s.Store.CreateSession(context.Background(), auth.TokenHash(tok), root.ID, time.Hour, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	save := func(secret string) (int, map[string]any) {
		in := map[string]any{"enabled": false, "issuer": e.idp.srv.URL, "client_id": e.idp.clientID, "default_role": "viewer", "client_secret": secret}
		req, _ := http.NewRequest("PUT", e.console.URL+"/api/settings/sso", strings.NewReader(w2s(in)))
		req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: tok})
		req.Header.Set("X-Corvus-Request", "1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	for secret, want := range map[string]string{
		"file:/data/corvus.key":                 "secret files must be inside " + dir + " (CORVUS_SECRETS_DIR)",
		"file:" + filepath.Join(dir, "missing"): "the file " + filepath.Join(dir, "missing") + " cannot be read",
		"file:" + dir + "/../x.key":             "secret files must be inside",
	} {
		code, m := save(secret)
		if code != 422 || zaFields(m)["client_secret"] != "invalid" || !strings.Contains(m["message"].(string), want) {
			t.Fatalf("%s: %d %v", secret, code, m)
		}
	}
	ref = put("oidc", "s3cret-value")
	if code, m := save(ref); code != 200 || m["client_secret_set"] != true {
		t.Fatalf("valid reference: %d %v", code, m)
	}
	raw, _ := e.s.Store.GetMeta(context.Background(), sso.MetaKey)
	c, _ := sso.Parse(raw)
	if got, _ := seal.Open(e.s.DataKey, c.ClientSecret); got != ref {
		t.Fatalf("stored %q, want the reference", got)
	}
}

// Alert channel secrets can be file references: checked when the channel is saved
// (the destination they lead to too), stored as entered.
func TestAlertChannelSecretFileReference(t *testing.T) {
	dir, put := secretsDir(t)
	e := newTestEnv(t)
	e.s.DataKey = make([]byte, 32)
	fields := func(err error) map[string]string {
		t.Helper()
		var verr validate.Errors
		if err == nil || !errors.As(err, &verr) {
			t.Fatalf("want validation errors, got %v", err)
		}
		out := map[string]string{}
		for _, f := range verr {
			out[f.Field] = f.Message
		}
		return out
	}

	c := &store.AlertChannel{}
	in := channelInput{Name: "tg", Kind: "telegram", BotToken: put("bot", "123:abc"), ChatID: "42"}
	if err := e.s.buildChannel(in, c); err != nil {
		t.Fatal(err)
	}
	raw, _ := seal.Open(e.s.DataKey, c.Target)
	var tg alerts.Target
	_ = json.Unmarshal([]byte(raw), &tg)
	if tg.BotToken != in.BotToken || c.TargetHint != "chat 42" {
		t.Fatalf("stored %+v hint %q", tg, c.TargetHint)
	}

	// a token read from the file is checked like one entered directly
	put("bot", "bad/token")
	if f := fields(e.s.buildChannel(channelInput{Name: "tg", Kind: "telegram", BotToken: in.BotToken, ChatID: "42"}, &store.AlertChannel{})); f["bot_token"] != "invalid bot token" {
		t.Fatalf("bad token from a file: %v", f)
	}
	if f := fields(e.s.buildChannel(channelInput{Name: "h", Kind: "webhook", URL: "https://hooks.example.com/x", Secret: "file:/data/corvus.key"}, &store.AlertChannel{})); !strings.Contains(f["secret"], "must be inside "+dir) {
		t.Fatalf("secret outside the directory: %v", f)
	}
	if f := fields(e.s.buildChannel(channelInput{Name: "s", Kind: "slack", URL: "file:" + filepath.Join(dir, "missing")}, &store.AlertChannel{})); !strings.Contains(f["url"], filepath.Join(dir, "missing")+" cannot be read") {
		t.Fatalf("missing URL file: %v", f)
	}
	put("slack", "http://127.0.0.1/hook")
	if f := fields(e.s.buildChannel(channelInput{Name: "s", Kind: "slack", URL: "file:" + filepath.Join(dir, "slack")}, &store.AlertChannel{})); !strings.Contains(f["url"], "loopback") {
		t.Fatalf("loopback URL from a file: %v", f)
	}
	// a webhook URL from a file: the hint shows the reference, the secret counts as set
	put("slack", "https://hooks.slack.com/services/T0/B0/XYZ")
	c = &store.AlertChannel{}
	if err := e.s.buildChannel(channelInput{Name: "h", Kind: "webhook", URL: "file:" + filepath.Join(dir, "slack"), Secret: put("hmac", "k")}, c); err != nil {
		t.Fatal(err)
	}
	if v := e.s.channelView(*c); c.TargetHint != "file:"+filepath.Join(dir, "slack") || !v.HasSecret {
		t.Fatalf("hint %q view %+v", c.TargetHint, v)
	}
	// the file goes away: switching the channel off (no secrets in the request) still saves
	if err := os.Remove(filepath.Join(dir, "slack")); err != nil {
		t.Fatal(err)
	}
	c.ID = 1
	off := false
	if err := e.s.buildChannel(channelInput{Name: "h", Enabled: &off, MinSeverity: "warning"}, c); err != nil || c.Enabled {
		t.Fatalf("switching off with a missing kept file: %v enabled=%v", err, c.Enabled)
	}
	// entering a new reference to a missing file is still refused
	if f := fields(e.s.buildChannel(channelInput{Name: "h", URL: "file:" + filepath.Join(dir, "slack")}, c)); !strings.Contains(f["url"], "cannot be read") {
		t.Fatalf("new missing reference: %v", f)
	}
}

// A Telegram channel needs a token and a chat ID: each empty one is reported under its own field.
func TestTelegramChannelRequiredFields(t *testing.T) {
	e := newTestEnv(t)
	e.s.DataKey = make([]byte, 32)
	for _, c := range []struct {
		name, token, chat string
		want              map[string]string // field -> code
	}{
		{"no chat ID", "123:abc", "", map[string]string{"chat_id": "required"}},
		{"no token", "", "42", map[string]string{"bot_token": "required"}},
		{"blank values", " ", " ", map[string]string{"bot_token": "required", "chat_id": "required"}},
		{"invalid token", "bad/token", "42", map[string]string{"bot_token": "invalid"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := e.s.buildChannel(channelInput{Name: "tg", Kind: "telegram", BotToken: c.token, ChatID: c.chat}, &store.AlertChannel{})
			var verr validate.Errors
			if !errors.As(err, &verr) {
				t.Fatalf("want validation errors, got %v", err)
			}
			got := map[string]string{}
			for _, f := range verr {
				got[f.Field] = f.Code
			}
			if len(verr) != len(c.want) || !maps.Equal(got, c.want) {
				t.Fatalf("got %v, want %v", verr, c.want)
			}
		})
	}

	// an edit that leaves both out keeps the stored ones
	ch := &store.AlertChannel{}
	if err := e.s.buildChannel(channelInput{Name: "tg", Kind: "telegram", BotToken: "123:abc", ChatID: "42"}, ch); err != nil {
		t.Fatal(err)
	}
	ch.ID = 1
	if err := e.s.buildChannel(channelInput{Name: "renamed"}, ch); err != nil || ch.TargetHint != "chat 42" {
		t.Fatalf("edit without secrets: %v, hint %q", err, ch.TargetHint)
	}
}
