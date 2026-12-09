package windows

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Matthew-Eucaristo/lately/internal/ancestry"
	"github.com/Matthew-Eucaristo/lately/internal/event"
	"github.com/Matthew-Eucaristo/lately/internal/restart"
	"github.com/Matthew-Eucaristo/lately/internal/source"
)

type EventLog struct{}

func (EventLog) ID() string        { return "winevent" }
func (EventLog) Tier() source.Tier { return source.TierUser }

func (EventLog) Probe(context.Context) source.Capability {
	if _, err := exec.LookPath("powershell"); err != nil {
		return source.Capability{Note: "PowerShell not available for Windows Event Log"}
	}
	return source.Capability{Available: true}
}

func (EventLog) History(ctx context.Context, since, until time.Time, emit func(event.Event)) error {
	ps, err := exec.LookPath("powershell")
	if err != nil {
		return nil
	}
	script := fmt.Sprintf(`
$start = [datetime]::Parse('%s').ToLocalTime()
$end = [datetime]::Parse('%s').ToLocalTime()
$out = @()
foreach ($spec in @(
  @{LogName='System'; Id=@(41,1001,1074,6008,7045)},
  @{LogName='Application'; Id=@(1000,1002)},
  @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=@(1116,1117)}
)) {
  try {
    $evts = Get-WinEvent -FilterHashtable @{LogName=$spec.LogName; Id=$spec.Id; StartTime=$start; EndTime=$end} -MaxEvents 200 -ErrorAction Stop
    foreach ($e in $evts) {
      $out += [PSCustomObject]@{
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('o')
        Id = $e.Id
        LogName = $e.LogName
        ProviderName = $e.ProviderName
        Message = $e.Message
      }
    }
  } catch {}
}
$out | ConvertTo-Json -Compress
`, since.UTC().Format(time.RFC3339), until.UTC().Format(time.RFC3339))

	out, err := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	return ParseWinEvents(bytes.NewReader(out), emit)
}

type winEvent struct {
	TimeCreated  string `json:"TimeCreated"`
	ID           int    `json:"Id"`
	LogName      string `json:"LogName"`
	ProviderName string `json:"ProviderName"`
	Message      string `json:"Message"`
}

func ParseWinEvents(r io.Reader, emit func(event.Event)) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	var rows []winEvent
	if raw[0] == '{' {
		var single winEvent
		if err := json.Unmarshal(raw, &single); err == nil {
			rows = []winEvent{single}
		}
	} else {
		_ = json.Unmarshal(raw, &rows)
	}
	for _, row := range rows {
		ts, err := time.Parse(time.RFC3339Nano, row.TimeCreated)
		if err != nil {
			ts = time.Now()
		}
		firstLine := firstNonEmpty(row.Message)
		switch row.ID {
		case 1001:
			e := event.Event{TS: ts, Source: "winevent", Kind: event.KindPanic, Subject: event.Subject{Name: "Windows"}, Raw: row.Message}
			e.Set("evidence", "bugcheck")
			e.Set("detail", shorten(firstLine, 140))
			emit(e)
		case 41, 6008:
			e := event.Event{TS: ts, Source: "winevent", Kind: event.KindBoot, Subject: event.Subject{Name: "Windows"}, Raw: row.Message}
			e.Set("verdict", "unknown")
			e.Set("explain", shorten(firstLine, 140))
			emit(e)
		case 1074:
			e := event.Event{TS: ts, Source: "winevent", Kind: event.KindBoot, Subject: event.Subject{Name: "Windows"}, Raw: row.Message}
			e.Set("verdict", "clean")
			e.Set("verdict_title", "Clean Windows restart or shutdown")
			e.Set("explain", shorten(firstLine, 140))
			emit(e)
		case 7045:
			svc := extractField(row.Message, "Service Name:")
			if svc == "" {
				svc = row.ProviderName
			}
			e := event.Event{TS: ts, Source: "winevent", Kind: event.KindPersist, Subject: event.Subject{Name: svc, Path: extractField(row.Message, "Service File Name:")}, Raw: row.Message}
			e.Set("persist", "windows_service")
			e.Set("change", "added")
			emit(e)
		case 1000, 1002:
			app := extractField(row.Message, "Faulting application name:")
			if app == "" {
				app = "application"
			}
			e := event.Event{TS: ts, Source: "winevent", Kind: event.KindCrash, Subject: event.Subject{Name: strings.TrimSuffix(strings.SplitN(app, ",", 2)[0], ",")}, Raw: row.Message}
			if row.ID == 1002 {
				e.Set("report_kind", "hang")
			} else {
				e.Set("report_kind", "crash")
			}
			e.Set("exception", shorten(firstLine, 120))
			emit(e)
		case 1116, 1117:
			e := event.Event{TS: ts, Source: "winevent", Kind: event.KindMalware, Subject: event.Subject{Name: "Windows Defender"}, Raw: row.Message}
			e.Set("status", "ThreatDetected")
			e.Set("threat", "yes")
			e.Set("detail", shorten(firstLine, 140))
			emit(e)
		}
	}
	return nil
}

// --- Persistence: Startup folder & HKCU Run keys ---

type Persistence struct{ Home string }

func (*Persistence) ID() string        { return "persist" }
func (*Persistence) Tier() source.Tier { return source.TierUser }
func (*Persistence) Probe(context.Context) source.Capability {
	return source.Capability{Available: true}
}

func (p *Persistence) startupDir() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		appData = filepath.Join(p.Home, "AppData", "Roaming")
	}
	return filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
}

func (p *Persistence) History(_ context.Context, since, until time.Time, emit func(event.Event)) error {
	dir := p.startupDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, ent := range entries {
		if ent.IsDir() || strings.EqualFold(ent.Name(), "desktop.ini") {
			continue
		}
		fi, err := ent.Info()
		if err != nil || fi.ModTime().Before(since) || fi.ModTime().After(until) {
			continue
		}
		full := filepath.Join(dir, ent.Name())
		e := event.Event{TS: fi.ModTime(), Source: "persist", Kind: event.KindPersist, Subject: event.Subject{Name: ent.Name(), Path: full}}
		e.Set("persist", "autostart")
		e.Set("change", "added")
		emit(e)
	}
	return nil
}

func (p *Persistence) Snapshot(ctx context.Context) ([]source.Item, []string) {
	var items []source.Item
	if entries, err := os.ReadDir(p.startupDir()); err == nil {
		for _, ent := range entries {
			if ent.IsDir() || strings.EqualFold(ent.Name(), "desktop.ini") {
				continue
			}
			full := filepath.Join(p.startupDir(), ent.Name())
			b, err := os.ReadFile(full)
			if err != nil {
				continue
			}
			h := sha256.Sum256(b)
			items = append(items, source.Item{
				Group: "startup", Key: full, Hash: hex.EncodeToString(h[:8]),
				Kind: event.KindPersist, Subject: event.Subject{Name: ent.Name(), Path: full},
				Fields: map[string]string{"persist": "autostart"},
			})
		}
	}
	if reg, err := exec.LookPath("reg"); err == nil {
		if out, err := exec.CommandContext(ctx, reg, "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).Output(); err == nil {
			items = append(items, ParseRegRun(bytes.NewReader(out))...)
		}
	}
	return items, nil
}

func ParseRegRun(r io.Reader) []source.Item {
	var items []source.Item
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "HKEY_") {
			continue
		}
		parts := strings.SplitN(line, "REG_SZ", 2)
		if len(parts) != 2 {
			parts = strings.SplitN(line, "REG_EXPAND_SZ", 2)
		}
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		if name == "" {
			continue
		}
		h := sha256.Sum256([]byte(val))
		items = append(items, source.Item{
			Group: "run_keys", Key: "HKCU\\Run\\" + name, Hash: hex.EncodeToString(h[:8]),
			Kind: event.KindPersist, Subject: event.Subject{Name: name, Path: val},
			Fields: map[string]string{"persist": "run_key"},
		})
	}
	return items
}

// --- Boot / why-restart ---

func BootTimes(ctx context.Context) ([]time.Time, error) {
	ps, err := exec.LookPath("powershell")
	if err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command",
		"(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')").Output()
	if err != nil {
		return nil, err
	}
	ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(out)))
	if err != nil {
		return nil, err
	}
	return []time.Time{ts.Local()}, nil
}

func RestartEvidence(ctx context.Context) (restart.Evidence, error) {
	var ev restart.Evidence
	if boots, err := BootTimes(ctx); err == nil && len(boots) > 0 {
		ev.Boot = boots[0]
		ev.WtmpKnown = true
	}
	since := time.Now().Add(-7 * 24 * time.Hour)
	_ = (EventLog{}).History(ctx, since, time.Now(), func(e event.Event) {
		switch {
		case e.Kind == event.KindPanic && e.Field("evidence") == "bugcheck":
			ev.PanicLogLines++
		case e.Kind == event.KindBoot && e.Field("verdict") == "clean":
			if ev.Boot.IsZero() || e.TS.Before(ev.Boot.Add(2*time.Minute)) {
				t := e.TS
				ev.ShutdownBefore = &t
			}
		}
	})
	return ev, nil
}

// --- Live network & ancestry ---

type NetConn struct {
	Command string
	PID     int
	Proto   string
	Name    string
	State   string
}

const NetLimit = "Connection history needs a firewall/ETW logger; lately shows live connections via netstat only."

func LiveNet(ctx context.Context) ([]NetConn, error) {
	out, err := exec.CommandContext(ctx, "netstat", "-ano").Output()
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return ParseNetstat(bytes.NewReader(out)), nil
}

func ParseNetstat(r io.Reader) []NetConn {
	var out []NetConn
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || (f[0] != "TCP" && f[0] != "UDP") {
			continue
		}
		c := NetConn{Proto: f[0], Name: f[1] + "->" + f[2]}
		if f[0] == "TCP" && len(f) >= 5 {
			c.State = f[3]
			c.PID, _ = strconv.Atoi(f[4])
		} else {
			c.PID, _ = strconv.Atoi(f[3])
		}
		out = append(out, c)
	}
	return out
}

func LiveTree(ctx context.Context) (*ancestry.Tree, error) {
	tree := ancestry.New("current Windows process table (CIM)")
	ps, err := exec.LookPath("powershell")
	if err != nil {
		return tree, err
	}
	out, err := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command",
		"Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress").Output()
	if err != nil {
		return tree, err
	}
	var rows []struct {
		PID  int    `json:"ProcessId"`
		PPID int    `json:"ParentProcessId"`
		Name string `json:"Name"`
		Path string `json:"ExecutablePath"`
		Args string `json:"CommandLine"`
	}
	if json.Unmarshal(out, &rows) == nil {
		now := time.Now()
		for _, r := range rows {
			ev := event.Event{TS: now, Kind: event.KindExec, Subject: event.Subject{Name: r.Name, Path: r.Path, PID: r.PID, PPID: r.PPID}}
			if r.Args != "" {
				ev.Set("args", r.Args)
			}
			tree.Add(ev)
		}
	}
	return tree, nil
}

func Sources(home string) []source.Source {
	return []source.Source{
		EventLog{},
		&Persistence{Home: home},
	}
}

func firstNonEmpty(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

func extractField(msg, prefix string) string {
	for _, l := range strings.Split(msg, "\n") {
		l = strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(l, prefix); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func shorten(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-1] + "…"
}
