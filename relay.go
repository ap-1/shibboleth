package shibboleth

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var (
	formRe        = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	actionRe      = regexp.MustCompile(`(?is)\baction\s*=\s*["']([^"']*)["']`)
	methodRe      = regexp.MustCompile(`(?is)\bmethod\s*=\s*["']([^"']*)["']`)
	inputRe       = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	nameRe        = regexp.MustCompile(`(?is)\bname\s*=\s*["']([^"']*)["']`)
	valueRe       = regexp.MustCompile(`(?is)\bvalue\s*=\s*["']([^"']*)["']`)
	cookieLitRe   = regexp.MustCompile(`document\.cookie\s*=\s*["']([^"'=;]+)=([^"';]+)`)
	cookieCatRe   = regexp.MustCompile(`document\.cookie\s*=\s*["']([^"'=;]+)=["']\s*\+\s*["']([^"';]+)`)
	autoSubmitRe  = regexp.MustCompile(`(?is)onload\s*=|\.submit\s*\(`)
	metaRefreshRe = regexp.MustCompile(`(?is)<meta\s+http-equiv\s*=\s*["']refresh["'][^>]*content\s*=\s*["'][^;]*;\s*url=([^"']*)["']`)
)

type htmlForm struct {
	action string
	method string
	fields map[string]string
}

const maxHops = 12

func relay(ctx context.Context, client *http.Client, resp *http.Response,
	stop func(page []byte, resp *http.Response) bool, untilEnd bool) ([]byte, *http.Response, error) {
	for hop := range maxHops {
		body, err := io.ReadAll(resp.Body)

		_ = resp.Body.Close()

		if err != nil {
			return nil, resp, fmt.Errorf("read hop %d: %w", hop, err)
		}

		cur := resp.Request.URL

		if stop(body, resp) {
			return body, resp, nil
		}

		page := string(body)

		form := parseForm(page)
		if form == nil || form.action == "" {
			if m := metaRefreshRe.FindStringSubmatch(page); m != nil {
				next, err := cur.Parse(html.UnescapeString(m[1]))
				if err != nil {
					return body, resp, fmt.Errorf("hop %d: bad meta refresh url %q: %w", hop, m[1], err)
				}

				req, err := http.NewRequestWithContext(ctx, http.MethodGet, next.String(), nil)
				if err != nil {
					return nil, resp, fmt.Errorf("hop %d build meta refresh request: %w", hop, err)
				}

				resp, err = client.Do(req)
				if err != nil {
					return nil, resp, fmt.Errorf("hop %d follow meta refresh: %w", hop, err)
				}

				continue
			}

			if untilEnd {
				return body, resp, nil
			}

			return body, resp, fmt.Errorf("hop %d at %s: no forwarding form and stop condition unmet\n%s",
				hop, cur.Host+cur.Path, truncate(body, 300))
		}

		if !looksForwarding(form, page) {
			return body, resp, fmt.Errorf("hop %d at %s: form does not look like a forward (action=%q)\n%s",
				hop, cur.Host+cur.Path, form.action, truncate(body, 300))
		}

		applyInlineCookies(client.Jar, cur, page)

		actionURL, err := cur.Parse(form.action)
		if err != nil {
			return body, resp, fmt.Errorf("hop %d: bad form action %q: %w", hop, form.action, err)
		}

		var req *http.Request

		if form.method == http.MethodPost {
			vals := url.Values{}
			for k, v := range form.fields {
				vals.Set(k, v)
			}

			req, err = http.NewRequestWithContext(ctx, http.MethodPost, actionURL.String(), strings.NewReader(vals.Encode()))
			if err == nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		} else {
			req, err = http.NewRequestWithContext(ctx, http.MethodGet, actionURL.String(), nil)
		}

		if err != nil {
			return nil, resp, fmt.Errorf("hop %d build request to %s: %w", hop, actionURL.Host, err)
		}

		resp, err = client.Do(req)
		if err != nil {
			return nil, resp, fmt.Errorf("hop %d submit to %s: %w", hop, actionURL.Host, err)
		}
	}

	_ = resp.Body.Close()

	return nil, resp, fmt.Errorf("exceeded %d forwarding hops", maxHops)
}

func parseForm(page string) *htmlForm {
	fm := formRe.FindString(page)
	if fm == "" {
		return nil
	}

	f := &htmlForm{method: "GET", fields: map[string]string{}}
	if m := actionRe.FindStringSubmatch(fm); m != nil {
		f.action = html.UnescapeString(m[1])
	}

	if m := methodRe.FindStringSubmatch(fm); m != nil {
		f.method = strings.ToUpper(m[1])
	}

	for _, in := range inputRe.FindAllString(fm, -1) {
		nm := nameRe.FindStringSubmatch(in)
		if nm == nil {
			continue
		}

		val := ""
		if vm := valueRe.FindStringSubmatch(in); vm != nil {
			val = html.UnescapeString(vm[1])
		}

		f.fields[nm[1]] = val
	}

	return f
}

func looksForwarding(f *htmlForm, page string) bool {
	for _, k := range []string{"SAMLResponse", "RelayState", "SAMLRequest"} {
		if _, ok := f.fields[k]; ok {
			return true
		}
	}

	a := strings.ToLower(f.action)
	for _, s := range []string{"saml", "sso", "/+webvpn+/", "/idp/", "acs", "index.html"} {
		if strings.Contains(a, s) {
			return true
		}
	}

	return autoSubmitRe.MatchString(page)
}

func applyInlineCookies(jar http.CookieJar, pageURL *url.URL, page string) {
	if jar == nil {
		return
	}

	var cs []*http.Cookie
	for _, m := range cookieLitRe.FindAllStringSubmatch(page, -1) {
		cs = append(cs, &http.Cookie{Name: m[1], Value: m[2], Path: "/"}) //#nosec G124
	}

	for _, m := range cookieCatRe.FindAllStringSubmatch(page, -1) {
		cs = append(cs, &http.Cookie{Name: m[1], Value: m[2], Path: "/"}) //#nosec G124
	}

	if len(cs) > 0 {
		jar.SetCookies(pageURL, cs)
	}
}
