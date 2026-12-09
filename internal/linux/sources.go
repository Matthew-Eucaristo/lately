package linux

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Matthew-Eucaristo/lately/internal/ancestry"
	"github.com/Matthew-Eucaristo/lately/internal/event"
	"github.com/Matthew-Eucaristo/lately/internal/restart"
	"github.com/Matthew-Eucaristo/lately/internal/source"
)

// --- Coredumpctl crash reports ---

type Coredumps struct{}

func (Coredumps) ID() string        { return "coredumps" }
func (Coredumps) Tier() source.Tier { return source.TierUser }

func (Coredumps) Probe(context.Context) source.Capability {
	if _, err := exec.LookPath("coredumpctl"); err != nil {
		return source.Capability{Note: "coredumpctl not installed"}
	}
	return source.Capability{Available: true}
}

func (Coredumps) History(ctx context.Context, since, until time.Time, emit func(event.Event)) error {
	bin, err := exec.LookPath("coredumpctl")
	if err != nil {
		return nil
	}
	out, err := exec.CommandContext(ctx, bin, "list", "--json=short", "--since="+since.Format("2006-01-02 15:04:05")).Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	return ParseCoredumps(bytes.NewReader(out), since, until, emit)
}

func ParseCoredumps(r io.Reader, since, until time.Time, emit func(event.Event)) error {
	var rows []struct {
		Time int64  `json:"time"`
		PID  int    `json:"pid"`
		Sig  int    `json:"sig"`
		Exe  string `json:"exe"`
		Core string `json:"corefile"`
	}
	if err := json.NewDecoder(r).Decode(&rows); err != nil {
		return nil
	}
	for _, row := range rows {
		ts := time.UnixMicro(row.Time)
		if ts.Before(since) || ts.After(until) {
			continue
		}
		e := event.Event{
			TS:      ts,
			Source:  "coredumps",
			Kind:    event.KindCrash,
			Subject: event.Subject{Name: filepath.Base(row.Exe), Path: row.Exe, PID: row.PID},
		}
		e.Set("report_kind", "crash")
		e.Set("exception", "signal "+strconv.Itoa(row.Sig))
		e.Set("report_path", row.Core)
		emit(e)
	}
	return nil
}

// --- Package install logs (dpkg, pacman, dnf) ---

type Installs struct{}

func (Installs) ID() string        { return "installs" }
func (Installs) Tier() source.Tier { return source.TierUser }
func (Installs) Probe(context.Context) source.Capability {
	return source.Capability{Available: true}
}

func (Installs) History(_ context.Context, since, until time.Time, emit func(event.Event)) error {
	if f, err := os.Open("/var/log/dpkg.log"); err == nil {
		defer f.Close()
		_ = ParseDpkgLog(f, since, until, emit)
	}
	if f, err := os.Open("/var/log/pacman.log"); err == nil {
		defer f.Close()
		_ = ParsePacmanLog(f, since, until, emit)
	}
	return nil
}

var (
	reDpkg   = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (install|upgrade) ([^ ]+) [^ ]+ ([^ ]+)`)
	rePacman = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\]]*)\] \[ALPM\] (installed|upgraded) ([^ ]+) \(([^)]+)\)`)
)

func ParseDpkgLog(r io.Reader, since, until time.Time, emit func(event.Event)) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		m := reDpkg.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		ts, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], time.Local)
		if err != nil || ts.Before(since) || ts.After(until) {
			continue
		}
		e := event.Event{TS: ts, Source: "dpkg", Kind: event.KindInstall, Subject: event.Subject{Name: m[3]}, Raw: sc.Text()}
		e.Set("version", m[4])
		e.Set("by", "dpkg/apt")
		e.Set("via", "/var/log/dpkg.log")
		emit(e)
	}
	return sc.Err()
}

func ParsePacmanLog(r io.Reader, since, until time.Time, emit func(event.Event)) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		m := rePacman.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		ts, err := time.Parse("2006-01-02T15:04:05-0700", m[1])
		if err != nil {
			ts, err = time.Parse(time.RFC3339, m[1])
			if err != nil {
				continue
			}
		}
		if ts.Before(since) || ts.After(until) {
			continue
		}
		e := event.Event{TS: ts, Source: "pacman", Kind: event.KindInstall, Subject: event.Subject{Name: m[3]}, Raw: sc.Text()}
		e.Set("version", m[4])
		e.Set("by", "pacman")
		e.Set("via", "/var/log/pacman.log")
		emit(e)
	}
	return sc.Err()
}

// --- Persistence & snapshots ---

type Persistence struct{ Home string }

func (*Persistence) ID() string        { return "persist" }
func (*Persistence) Tier() source.Tier { return source.TierUser }
func (*Persistence) Probe(context.Context) source.Capability {
	return source.Capability{Available: true}
}

func (p *Persistence) History(_ context.Context, since, until time.Time, emit func(event.Event)) error {
	for _, spec := range p.unitDirs() {
		entries, err := os.ReadDir(spec.dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), spec.ext) {
				continue
			}
			full := filepath.Join(spec.dir, ent.Name())
			fi, err := ent.Info()
			if err != nil || fi.ModTime().Before(since) || fi.ModTime().After(until) {
				continue
			}
			e := event.Event{
				TS:      fi.ModTime(),
				Source:  "persist",
				Kind:    event.KindPersist,
				Subject: event.Subject{Name: ent.Name(), Path: full},
			}
			e.Set("persist", spec.kind)
			e.Set("change", "added")
			emit(e)
		}
	}
	for _, name := range []string{".bashrc", ".zshrc", ".profile", ".bash_profile", filepath.Join(".ssh", "authorized_keys")} {
		full := filepath.Join(p.Home, name)
		fi, err := os.Stat(full)
		if err != nil || fi.ModTime().Before(since) || fi.ModTime().After(until) {
			continue
		}
		e := event.Event{TS: fi.ModTime(), Source: "persist", Kind: event.KindPersist, Subject: event.Subject{Name: filepath.Base(full), Path: full}}
		if strings.HasSuffix(name, "authorized_keys") {
			e.Set("persist", "ssh_keys")
		} else {
			e.Set("persist", "shell_rc")
		}
		e.Set("change", "modified")
		emit(e)
	}
	return nil
}

func (p *Persistence) Snapshot(_ context.Context) ([]source.Item, []string) {
	var items []source.Item
	for _, spec := range p.unitDirs() {
		entries, err := os.ReadDir(spec.dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), spec.ext) {
				continue
			}
			full := filepath.Join(spec.dir, ent.Name())
			b, err := os.ReadFile(full)
			if err != nil {
				continue
			}
			h := sha256.Sum256(b)
			items = append(items, source.Item{
				Group:   spec.group,
				Key:     full,
				Hash:    hex.EncodeToString(h[:8]),
				Kind:    event.KindPersist,
				Subject: event.Subject{Name: ent.Name(), Path: full},
				Fields:  map[string]string{"persist": spec.kind},
			})
		}
	}
	return items, nil
}

type unitDir struct{ dir, ext, kind, group string }

func (p *Persistence) unitDirs() []unitDir {
	return []unitDir{
		{filepath.Join(p.Home, ".config", "systemd", "user"), ".service", "systemd_unit", "systemd"},
		{"/etc/systemd/system", ".service", "systemd_unit", "systemd"},
		{filepath.Join(p.Home, ".config", "autostart"), ".desktop", "autostart", "autostart"},
	}
}

// --- Boot / why-restart ---

func BootTimes(ctx context.Context) ([]time.Time, error) {
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if secs, err := strconv.ParseFloat(f[0], 64); err == nil && secs > 0 {
				return []time.Time{time.Now().Add(-time.Duration(secs * float64(time.Second)))}, nil
			}
		}
	}
	return nil, os.ErrNotExist
}

func RestartEvidence(ctx context.Context) (restart.Evidence, error) {
	var ev restart.Evidence
	if boots, err := BootTimes(ctx); err == nil && len(boots) > 0 {
		ev.Boot = boots[0]
	}
	if out, err := exec.CommandContext(ctx, "last", "-x", "-F", "-n", "10", "reboot", "shutdown").Output(); err == nil {
		ev.WtmpKnown = true
		parseLastLinux(bytes.NewReader(out), &ev)
	}
	return ev, nil
}

func parseLastLinux(r io.Reader, ev *restart.Evidence) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "shutdown ") {
			if ts := extractLastTime(line); !ts.IsZero() && (ev.Boot.IsZero() || ts.Before(ev.Boot)) {
				t := ts
				ev.ShutdownBefore = &t
				return
			}
		}
	}
}

var reLastDate = regexp.MustCompile(`[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4}`)

func extractLastTime(line string) time.Time {
	m := reLastDate.FindString(line)
	if m == "" {
		return time.Time{}
	}
	t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", m, time.Local)
	if err != nil {
		return time.Time{}
	}
	return t
}

// --- Live network & process ancestry ---

type NetConn struct {
	Command string
	PID     int
	Proto   string
	Name    string
	State   string
}

const NetLimit = "Connection history needs an audit/eBPF logger; lately shows live connections via ss only."

func LiveNet(ctx context.Context) ([]NetConn, error) {
	bin, err := exec.LookPath("ss")
	if err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, bin, "-tunap").Output()
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return ParseSS(bytes.NewReader(out)), nil
}

var reSSProc = regexp.MustCompile(`"([^"]+)",pid=(\d+)`)

func ParseSS(r io.Reader) []NetConn {
	var out []NetConn
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[0] == "Netid" {
			continue
		}
		c := NetConn{Proto: strings.ToUpper(f[0]), State: f[1], Name: f[4] + "->" + f[5]}
		if m := reSSProc.FindStringSubmatch(sc.Text()); m != nil {
			c.Command = m[1]
			c.PID, _ = strconv.Atoi(m[2])
		}
		out = append(out, c)
	}
	return out
}

func LiveTree() (*ancestry.Tree, error) {
	tree := ancestry.New("current Linux process table (/proc)")
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return tree, err
	}
	for _, ent := range entries {
		pid, err := strconv.Atoi(ent.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join("/proc", ent.Name())
		comm, _ := os.ReadFile(filepath.Join(dir, "comm"))
		exe, _ := os.Readlink(filepath.Join(dir, "exe"))
		cmdline, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
		ppid := readProcPPID(filepath.Join(dir, "stat"))
		ev := event.Event{
			TS:      time.Now(),
			Kind:    event.KindExec,
			Subject: event.Subject{Name: strings.TrimSpace(string(comm)), Path: exe, PID: pid, PPID: ppid},
		}
		if len(cmdline) > 0 {
			ev.Set("args", strings.TrimSpace(string(bytes.ReplaceAll(cmdline, []byte{0}, []byte{' '}))))
		}
		tree.Add(ev)
	}
	return tree, nil
}

func readProcPPID(statPath string) int {
	b, err := os.ReadFile(statPath)
	if err != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 >= len(s) {
		return 0
	}
	f := strings.Fields(s[i+2:])
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

func Sources(home string) []source.Source {
	return []source.Source{
		Journald{},
		Coredumps{},
		Installs{},
		&Persistence{Home: home},
	}
}

func Followers(srcs []source.Source) []source.Follower {
	var out []source.Follower
	for _, s := range srcs {
		if f, ok := s.(source.Follower); ok {
			out = append(out, f)
		}
	}
	return out
}
