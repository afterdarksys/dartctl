package monitor

// Email sink.
//
// Threats: the SMTP password is read from a mode-600 file and is never sent
// over cleartext: "starttls" (default) refuses a server that does not offer
// STARTTLS, "implicit" speaks TLS from the first byte, and "none" is accepted
// only for a loopback relay. Certificates are verified against the system
// roots with TLS 1.2+ and the same AEAD-only suites as the API client.
// Addresses are parsed with net/mail; the subject has control characters
// replaced and is then RFC 2047 Q-encoded, and the body is quoted-printable,
// so alert text cannot inject headers or recipients or break SMTP line limits. It does NOT authenticate the receiving mail server beyond TLS,
// sign the message, or guarantee delivery after the relay accepts it.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/afterdarksys/dartctl/internal/api"
	"github.com/afterdarksys/dartctl/internal/secretfile"
)

type emailSink struct {
	host, port string
	tlsMode    string // starttls, implicit, none
	from       *mail.Address
	to         []*mail.Address
	user, pass string
}

var smtpHostRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$|^\[[0-9A-Fa-f:.]+\]$`)

func buildEmailSink(c SinkConfig) (Sink, error) {
	host := strings.TrimSpace(c.SMTPHost)
	if !smtpHostRE.MatchString(host) {
		return nil, errors.New("email sink: smtp_host must be a hostname or address")
	}
	mode := strings.ToLower(c.TLS)
	if mode == "" {
		mode = "starttls"
	}
	port := c.SMTPPort
	switch mode {
	case "starttls":
		if port == 0 {
			port = 587
		}
	case "implicit":
		if port == 0 {
			port = 465
		}
	case "none":
		if !isLoopbackHost(strings.Trim(host, "[]")) {
			return nil, errors.New(`email sink: tls "none" is allowed only for a loopback relay (localhost, 127.0.0.1, ::1)`)
		}
		if port == 0 {
			port = 25
		}
	default:
		return nil, fmt.Errorf("email sink: tls must be starttls, implicit or none, not %q", c.TLS)
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("email sink: smtp_port out of range")
	}
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return nil, errors.New("email sink: from is not a valid address")
	}
	if len(c.To) == 0 || len(c.To) > 20 {
		return nil, errors.New("email sink: to needs 1 to 20 addresses")
	}
	var to []*mail.Address
	for _, t := range c.To {
		a, err := mail.ParseAddress(t)
		if err != nil {
			return nil, fmt.Errorf("email sink: to %q is not a valid address", clip(t, 80))
		}
		to = append(to, a)
	}
	s := &emailSink{host: strings.Trim(host, "[]"), port: strconv.Itoa(port), tlsMode: mode, from: from, to: to, user: c.Username}
	if (c.Username == "") != (c.PasswordFile == "") {
		return nil, errors.New("email sink: set username and password_file together")
	}
	if c.PasswordFile != "" {
		if s.pass, err = secretfile.Read(c.PasswordFile); err != nil {
			return nil, fmt.Errorf("email sink: %w", err)
		}
	}
	return s, nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (e *emailSink) Name() string { return "email" }

func (e *emailSink) tlsConfig() *tls.Config {
	return &tls.Config{ServerName: e.host, MinVersion: tls.VersionTLS12, CipherSuites: api.CipherSuites}
}

func (e *emailSink) Send(ctx context.Context, a Alert) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	addr := net.JoinHostPort(e.host, e.port)
	d := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if e.tlsMode == "implicit" {
		conn, err = (&tls.Dialer{NetDialer: d, Config: e.tlsConfig()}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("email sink: connect: %w", err)
	}
	dl, _ := ctx.Deadline()
	conn.SetDeadline(dl)
	c, err := smtp.NewClient(conn, e.host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("email sink: %w", err)
	}
	defer c.Close()
	if err := c.Hello(heloName()); err != nil {
		return fmt.Errorf("email sink: HELO: %w", err)
	}
	if e.tlsMode == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("email sink: server does not offer STARTTLS; refusing to send in cleartext")
		}
		if err := c.StartTLS(e.tlsConfig()); err != nil {
			return fmt.Errorf("email sink: STARTTLS: %w", err)
		}
	}
	if e.user != "" {
		// PlainAuth itself refuses to send credentials without TLS except to localhost.
		if err := c.Auth(smtp.PlainAuth("", e.user, e.pass, e.host)); err != nil {
			return fmt.Errorf("email sink: auth failed: %w", err)
		}
	}
	if err := c.Mail(e.from.Address); err != nil {
		return fmt.Errorf("email sink: MAIL FROM: %w", err)
	}
	for _, t := range e.to {
		if err := c.Rcpt(t.Address); err != nil {
			return fmt.Errorf("email sink: RCPT TO: %w", err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("email sink: DATA: %w", err)
	}
	if _, err := w.Write(e.message(a)); err != nil {
		w.Close()
		return fmt.Errorf("email sink: write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("email sink: server rejected message: %w", err)
	}
	return c.Quit()
}

func (e *emailSink) message(a Alert) []byte {
	prefix := strings.ToUpper(a.Severity.String())
	if a.Resolved {
		prefix = "RESOLVED"
	}
	subject := clip(fmt.Sprintf("[dartctl %s] %s", prefix, a.Title), 200)
	var to []string
	for _, t := range e.to {
		to = append(to, t.String())
	}
	id := make([]byte, 12)
	msgID := ""
	if _, err := rand.Read(id); err == nil {
		msgID = hex.EncodeToString(id)
	} else {
		// No randomness: a unique-enough id from the alert, never a zero id.
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%t", a.Key, a.Time.UnixNano(), a.Resolved)))
		msgID = hex.EncodeToString(sum[:12])
	}
	domain := e.from.Address[strings.LastIndex(e.from.Address, "@")+1:]
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", e.from.String())
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ",\r\n "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", a.Time.UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s.dartctl@%s>\r\n", msgID, domain)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nAuto-Submitted: auto-generated\r\n\r\n")
	text := strings.ReplaceAll(a.Text(), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text += fmt.Sprintf("\n\nkey: %s\nsource: %s\n", clip(a.Key, 200), a.Source)
	qp := quotedprintable.NewWriter(&b)
	for i, line := range strings.Split(text, "\n") {
		if i > 0 {
			b.WriteString("\r\n") // hard line break, outside the QP encoder
		}
		qp.Write([]byte(line))
		qp.Close() // flushes; a later Write starts a fresh soft-wrapped line
		qp = quotedprintable.NewWriter(&b)
	}
	return []byte(b.String())
}

func heloName() string {
	h, err := os.Hostname()
	if err != nil || !smtpHostRE.MatchString(h) || !strings.Contains(h, ".") {
		return "dartctl.localdomain"
	}
	return h
}
