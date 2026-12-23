// Package session signs a scan in to the target, keeps it signed in, and
// notices when the target drops the session.
//
// The rule the scanner depends on is that a result only counts when the
// session was valid both before and after it was obtained. Every successful
// sign-in starts a new generation; work that spans two generations is repeated.
package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
)

// Sign-in modes.
const (
	ModeForm    = "form"    // fill in and submit an HTML login form
	ModeRequest = "request" // POST credentials to a login API
	ModeManual  = "manual"  // use a cookie or headers the tester copied from a browser
)

type Config struct {
	Enabled  bool   `json:"enabled"`
	Mode     string `json:"mode"`
	LoginURL string `json:"loginUrl"` // in manual mode, the site the session belongs to
	Username string `json:"username"`
	Password string `json:"password,omitempty"`

	// Form mode: field names, when they cannot be recognised automatically.
	UserField string `json:"userField"`
	PassField string `json:"passField"`

	// Request mode: a JSON or form body with {{username}} and {{password}},
	// and the dotted path of the token in the JSON reply, if there is one.
	Body       string `json:"body"`
	TokenField string `json:"tokenField"`

	// Manual mode.
	Cookie  string `json:"cookie,omitempty"`
	Headers string `json:"headers,omitempty"` // one "Name: value" per line

	// How to recognise a live session. All optional.
	CheckURL string `json:"checkUrl"`
	InText   string `json:"inText"`  // appears on the check page only when signed in
	OutText  string `json:"outText"` // appears on the check page only when signed out

	// Path fragments, one per line, that a signed-in scan must not request.
	Avoid string `json:"avoid"`
}

const defaultBody = `{"username":"{{username}}","password":"{{password}}"}`

// Redacted returns the config without its secrets, for the project file and
// the UI.
func (c Config) Redacted() Config {
	c.Password, c.Cookie, c.Headers = "", "", ""
	return c
}

// WithSecretsFrom keeps the secrets of old where c leaves them blank, so that
// the UI does not have to send them back. A secret is only carried over while
// it still belongs to the same account and login address: otherwise a changed
// address would receive a password that was typed for another one.
func (c Config) WithSecretsFrom(old Config) Config {
	if c.Password == "" && c.LoginURL == old.LoginURL && c.Username == old.Username {
		c.Password = old.Password
	}
	if c.Mode == ModeManual && old.Mode == ModeManual && c.LoginURL == old.LoginURL && c.Cookie == "" && c.Headers == "" {
		c.Cookie, c.Headers = old.Cookie, old.Headers
	}
	return c
}

func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	switch c.Mode {
	case ModeForm, ModeRequest:
		if _, _, err := sender.TargetFromURL(c.LoginURL); err != nil {
			return fmt.Errorf("login URL: %w", err)
		}
		if c.Username == "" || c.Password == "" {
			return errors.New("enter the username and password for the test account (the password is not saved, so it is needed again after a restart)")
		}
	case ModeManual:
		if _, _, err := sender.TargetFromURL(c.LoginURL); err != nil {
			return fmt.Errorf("the site the session is for: %w", err)
		}
		hs, err := parseHeaders(c.Headers)
		if err != nil {
			return err
		}
		if strings.TrimSpace(c.Cookie) == "" && len(hs) == 0 {
			return errors.New("paste a Cookie value or at least one header such as Authorization (they are not saved, so they are needed again after a restart)")
		}
		if strings.ContainsAny(c.Cookie, "\r\n") {
			return errors.New("the Cookie value must be a single line")
		}
	default:
		return fmt.Errorf("unknown sign-in mode %q", c.Mode)
	}
	if c.CheckURL != "" {
		if _, _, err := sender.TargetFromURL(c.CheckURL); err != nil {
			return fmt.Errorf("check URL: %w", err)
		}
	}
	return nil
}

func parseHeaders(s string) (httpmsg.Headers, error) {
	var out httpmsg.Headers
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		n, v, ok := strings.Cut(l, ":")
		n = strings.TrimSpace(n)
		if !ok || n == "" || strings.ContainsAny(n, " \t") {
			return nil, fmt.Errorf("bad header %q: use Name: value", n)
		}
		switch strings.ToLower(n) {
		case "host", "content-length", "transfer-encoding", "connection":
			return nil, fmt.Errorf("the %s header cannot be set for a session", n)
		case "cookie":
			return nil, errors.New("put cookies in the Cookie box, not in the headers")
		}
		out.Add(n, strings.TrimSpace(v))
	}
	return out, nil
}

// fillBody puts the credentials in the login body, escaped for its format.
func (c Config) fillBody() (body []byte, contentType string) {
	tmpl := strings.TrimSpace(c.Body)
	if tmpl == "" {
		tmpl = defaultBody
	}
	quote, contentType := url.QueryEscape, "application/x-www-form-urlencoded"
	if strings.HasPrefix(tmpl, "{") || strings.HasPrefix(tmpl, "[") {
		contentType = "application/json"
		quote = func(s string) string {
			b, _ := json.Marshal(s)
			return string(b[1 : len(b)-1])
		}
	}
	return []byte(strings.NewReplacer("{{username}}", quote(c.Username), "{{password}}", quote(c.Password)).Replace(tmpl)), contentType
}

// jsonField looks up a dotted path such as data.token.
func jsonField(b []byte, path string) string {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return ""
	}
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = m[k]
	}
	s, _ := v.(string)
	return s
}
