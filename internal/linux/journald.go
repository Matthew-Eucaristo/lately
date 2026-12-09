package linux

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Matthew-Eucaristo/lately/internal/event"
	"github.com/Matthew-Eucaristo/lately/internal/source"
)

type Journald struct{}

func (Journald) ID() string        { return "journald" }
func (Journald) Tier() source.Tier { return source.TierUser }

func (Journald) Probe(ctx context.Context) source.Capability {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return source.Capability{Note: "journalctl not found (non-systemd Linux)"}
	}
	return source.Capability{Available: true}
}

func (Journald) History(ctx context.Context, since, until time.Time, emit func(event.Event)) error {
	bin, err := exec.LookPath("journalctl")
	if err != nil {
		return nil
	}
	args := []string{
		"--output=json",
		"--no-pager",
		"--since=" + since.Format("2006-01-02 15:04:05"),
		"--until=" + until.Format("2006-01-02 15:04:05"),
		"--priority=0..5",
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return err
	}
	return ParseJournal(bytes.NewReader(out), emit)
}

func (Journald) Follow(ctx context.Context, emit func(event.Event)) error {
	bin, err := exec.LookPath("journalctl")
	if err != nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, bin, "-f", "-n", "0", "--output=json", "--priority=0..5")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = ParseJournal(stdout, emit)
	_ = cmd.Wait()
	return nil
}

type journalEntry struct {
	RealtimeUS string `json:"__REALTIME_TIMESTAMP"`
	Unit       string `json:"_SYSTEMD_UNIT"`
	Comm       string `json:"_COMM"`
	Exe        string `json:"_EXE"`
	PID        string `json:"_PID"`
	SyslogID   string `json:"SYSLOG_IDENTIFIER"`
	Priority   string `json:"PRIORITY"`
	Message    any    `json:"MESSAGE"`
}

var (
	reOOMKill  = regexp.MustCompile(`Out of memory: Killed process (\d+) \(([^)]+)\)`)
	reUnitFail = regexp.MustCompile(`^([^:]+): Failed with result '([^']+)'`)
	reSudoFail = regexp.MustCompile(`(?i)(authentication failure|incorrect password|NOT in sudoers)`)
	reSSHDFail = regexp.MustCompile(`(?i)(Failed password|Invalid user|Connection closed by authenticating user)`)
)

func ParseJournal(r io.Reader, emit func(event.Event)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var je journalEntry
		if err := json.Unmarshal(line, &je); err != nil {
			continue
		}
		msg := journalMsg(je.Message)
		if msg == "" {
			continue
		}
		ts := parseJournalTS(je.RealtimeUS)
		name := je.Comm
		if name == "" {
			name = je.SyslogID
		}
		if name == "" {
			name = je.Unit
		}
		pid, _ := strconv.Atoi(je.PID)
		sub := event.Subject{Name: name, Path: je.Exe, PID: pid}

		switch {
		case reOOMKill.MatchString(msg):
			m := reOOMKill.FindStringSubmatch(msg)
			e := event.Event{TS: ts, Source: "journald", Kind: event.KindKernel, Subject: event.Subject{Name: m[2], PID: atoi(m[1])}, Raw: msg}
			e.Set("event", "oom")
			e.Set("detail", msg)
			emit(e)
		case strings.Contains(msg, "Kernel panic") || strings.Contains(msg, "BUG: unable to handle") || strings.Contains(msg, "Oops:"):
			e := event.Event{TS: ts, Source: "journald", Kind: event.KindPanic, Subject: event.Subject{Name: "kernel"}, Raw: msg}
			e.Set("evidence", "panic")
			e.Set("detail", shorten(msg, 140))
			emit(e)
		case strings.Contains(strings.ToLower(msg), "watchdog") && strings.Contains(strings.ToLower(msg), "reset"):
			e := event.Event{TS: ts, Source: "journald", Kind: event.KindPanic, Subject: event.Subject{Name: "kernel"}, Raw: msg}
			e.Set("evidence", "watchdog")
			e.Set("detail", shorten(msg, 140))
			emit(e)
		case reUnitFail.MatchString(msg):
			m := reUnitFail.FindStringSubmatch(msg)
			e := event.Event{TS: ts, Source: "journald", Kind: event.KindCrash, Subject: event.Subject{Name: m[1], PID: pid}, Raw: msg}
			e.Set("report_kind", "service_failed")
			e.Set("exception", m[2])
			emit(e)
		case (je.SyslogID == "sudo" || je.Comm == "sudo") && reSudoFail.MatchString(msg):
			e := event.Event{TS: ts, Source: "journald", Kind: event.KindAuth, Subject: sub, Raw: msg}
			e.Set("method", "sudo")
			e.Set("success", "no")
			e.Set("command", shorten(msg, 120))
			emit(e)
		case (je.SyslogID == "sshd" || je.Comm == "sshd") && reSSHDFail.MatchString(msg):
			e := event.Event{TS: ts, Source: "journald", Kind: event.KindAuth, Subject: sub, Raw: msg}
			e.Set("method", "ssh")
			e.Set("success", "no")
			e.Set("command", shorten(msg, 120))
			emit(e)
		}
	}
	return sc.Err()
}

func journalMsg(v any) string {
	switch m := v.(type) {
	case string:
		return m
	case []any:
		b := make([]byte, 0, len(m))
		for _, item := range m {
			if f, ok := item.(float64); ok {
				b = append(b, byte(f))
			}
		}
		return string(b)
	}
	return ""
}

func parseJournalTS(us string) time.Time {
	n, err := strconv.ParseInt(us, 10, 64)
	if err != nil || n <= 0 {
		return time.Now()
	}
	return time.UnixMicro(n)
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func shorten(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-1] + "…"
}
