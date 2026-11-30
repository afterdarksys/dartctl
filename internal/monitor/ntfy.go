package monitor

// ntfy sink: push notifications through ntfy.sh or a self-hosted ntfy.
//
// Threats: on a public ntfy server the topic name is the only secret, so the
// full topic URL is read from a mode-600 file and never appears in errors or
// logs. The URL must be https with exactly one path segment (the topic), no
// query, fragment or credentials. An optional access token (self-hosted or
// reserved topics) is also file-based and sent as a Bearer header. Alert text
// goes into the Title header only after control characters are replaced, and
// non-ASCII is RFC 2047 encoded, so it cannot inject headers. Redirects are
// refused (shared sinkHTTP client). It does NOT stop anyone who learns the
// topic from reading or posting to it on a public server; use a long random
// topic or a token-protected one.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/afterdarksys/dartctl/internal/secretfile"
)

type ntfySink struct {
	url   string
	token string
}

var ntfyTopicRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func buildNtfySink(c SinkConfig) (Sink, error) {
	raw, err := secretfile.Read(c.URLFile)
	if err != nil {
		return nil, fmt.Errorf("ntfy sink: %w", err)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("ntfy sink: url_file must hold an https topic URL (https://<server>/<topic>) with no credentials, query or fragment")
	}
	topic := strings.Trim(u.Path, "/")
	if !ntfyTopicRE.MatchString(topic) {
		return nil, errors.New("ntfy sink: the URL path must be a single topic name (letters, digits, - and _)")
	}
	s := &ntfySink{url: u.Scheme + "://" + u.Host + "/" + topic}
	if c.TokenFile != "" {
		if s.token, err = secretfile.Read(c.TokenFile); err != nil {
			return nil, fmt.Errorf("ntfy sink: %w", err)
		}
	}
	return s, nil
}

func (n *ntfySink) Name() string { return "ntfy" }

// ntfy priorities: 5 urgent, 4 high, 3 default, 2 low.
func ntfyPriority(a Alert) (string, string) {
	if a.Resolved {
		return "2", "white_check_mark"
	}
	switch a.Severity {
	case Critical:
		return "5", "rotating_light"
	case Warning:
		return "4", "warning"
	}
	return "3", "information_source"
}

func headerText(s string) string {
	s = clip(s, 250) // replaces control characters, so no CR/LF reaches a header
	for _, r := range s {
		if r > 0x7e {
			return mime.QEncoding.Encode("utf-8", s)
		}
	}
	return s
}

func (n *ntfySink) Send(ctx context.Context, a Alert) error {
	prefix := strings.ToUpper(a.Severity.String())
	if a.Resolved {
		prefix = "RESOLVED"
	}
	body := a.Detail
	if body == "" {
		body = a.Title
	}
	body = strings.TrimSpace(body + "\n\nkey: " + a.Key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader([]byte(clipBody(body))))
	if err != nil {
		return errors.New("ntfy sink: build request")
	}
	prio, tag := ntfyPriority(a)
	req.Header.Set("Title", headerText("[dartctl "+prefix+"] "+a.Title))
	req.Header.Set("Priority", prio)
	req.Header.Set("Tags", tag)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("User-Agent", "dartctl-monitor")
	if n.token != "" {
		req.Header.Set("Authorization", "Bearer "+n.token)
	}
	resp, err := sinkHTTP.Do(req)
	if err != nil {
		// url.Error embeds the URL, and the topic is the secret: drop it.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return fmt.Errorf("ntfy sink: %v", uerr.Err)
		}
		return errors.New("ntfy sink: request failed")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("ntfy sink: HTTP %d", resp.StatusCode)
	}
	return nil
}

// clipBody bounds the message body; ntfy turns large bodies into attachments.
func clipBody(s string) string {
	const max = 3500
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
