package shibboleth

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var passwordFormRe = regexp.MustCompile(`name="j_username"`)

type Options struct {
	Username string
	Password string

	// MFA completes a second factor, such as a Duo prompt, and returns the URL to resume at
	MFA func(ctx context.Context, client *http.Client, prompt *url.URL) (string, error)

	// Done reports whether the sign-in has reached its destination
	Done func(*http.Response) bool
}

// Login signs in to the site at serviceURL through its Shibboleth identity provider.
func Login(ctx context.Context, client *http.Client, serviceURL string, opts Options) error {
	page, resp, err := loadSignInPage(ctx, client, serviceURL)
	if err != nil {
		return fmt.Errorf("load sign-in page: %w", err)
	}

	idp := resp.Request.URL.Host

	resp, err = submitPassword(ctx, client, page, resp, opts.Username, opts.Password)
	if err != nil {
		return err
	}

	if opts.MFA != nil && resp.Request.URL.Host != idp {
		_ = resp.Body.Close()

		next, err := opts.MFA(ctx, client, resp.Request.URL)
		if err != nil {
			return fmt.Errorf("mfa: %w", err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return fmt.Errorf("build request after mfa: %w", err)
		}

		resp, err = client.Do(req)
		if err != nil {
			return fmt.Errorf("continue after mfa: %w", err)
		}
	}

	done := func(_ []byte, r *http.Response) bool { return opts.Done != nil && opts.Done(r) }

	_, _, err = relay(ctx, client, resp, done, opts.Done == nil)

	return err
}

// Probe reaches the password form without signing in.
func Probe(ctx context.Context, client *http.Client, serviceURL string) error {
	_, _, err := loadSignInPage(ctx, client, serviceURL)

	return err
}

func submitPassword(ctx context.Context, client *http.Client, page []byte, resp *http.Response, username, password string) (*http.Response, error) {
	form := parseForm(string(page))
	if form == nil || form.action == "" {
		return nil, fmt.Errorf("could not find Shibboleth password form")
	}

	action, err := resp.Request.URL.Parse(form.action)
	if err != nil {
		return nil, fmt.Errorf("bad password form action %q: %w", form.action, err)
	}

	vals := url.Values{}
	for k, v := range form.fields {
		vals.Set(k, v)
	}

	vals.Set("j_username", username)
	vals.Set("j_password", password)

	if vals.Get("_eventId_proceed") == "" {
		vals.Set("_eventId_proceed", "Login")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, action.String(), strings.NewReader(vals.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build password request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	r2, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("submit password: %w", err)
	}

	body, err := io.ReadAll(r2.Body)
	_ = r2.Body.Close()

	if err != nil {
		return nil, fmt.Errorf("read password response: %w", err)
	}

	if passwordFormRe.Match(body) {
		return nil, fmt.Errorf("identity provider rejected the username or password")
	}

	r2.Body = io.NopCloser(bytes.NewReader(body))

	return r2, nil
}

func loadSignInPage(ctx context.Context, client *http.Client, ssoURL string) ([]byte, *http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ssoURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("build sso request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("open sso url: %w", err)
	}

	return relay(ctx, client, resp, func(page []byte, _ *http.Response) bool {
		return passwordFormRe.Match(page)
	}, false)
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}

	return string(b)
}
