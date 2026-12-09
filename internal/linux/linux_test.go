package linux

import (
	"strings"
	"testing"
	"time"

	"github.com/Matthew-Eucaristo/lately/internal/event"
	"github.com/Matthew-Eucaristo/lately/internal/restart"
)

func TestParseJournalOOMPanicAndAuth(t *testing.T) {
	input := strings.Join([]string{
		`{"__REALTIME_TIMESTAMP":"1760000000000000","_COMM":"kernel","MESSAGE":"Out of memory: Killed process 4210 (python3) total-vm:16GB"}`,
		`{"__REALTIME_TIMESTAMP":"1760000001000000","_COMM":"systemd","MESSAGE":"nginx.service: Failed with result 'exit-code'."}`,
		`{"__REALTIME_TIMESTAMP":"1760000002000000","SYSLOG_IDENTIFIER":"sudo","_PID":"99","MESSAGE":"pam_unix(sudo:auth): authentication failure; user=matt"}`,
		`{"__REALTIME_TIMESTAMP":"1760000003000000","SYSLOG_IDENTIFIER":"sshd","_PID":"101","MESSAGE":"Failed password for invalid user admin from 1.2.3.4"}`,
	}, "\n")
	var got []event.Event
	if err := ParseJournal(strings.NewReader(input), func(e event.Event) { got = append(got, e) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("expected 4 events, got %d: %+v", len(got), got)
	}
	if got[0].Kind != event.KindKernel || got[0].Field("event") != "oom" || got[0].Subject.Name != "python3" {
		t.Fatalf("oom event: %+v", got[0])
	}
	if got[1].Kind != event.KindCrash || got[1].Field("report_kind") != "service_failed" {
		t.Fatalf("service failed: %+v", got[1])
	}
	if got[2].Kind != event.KindAuth || got[2].Field("method") != "sudo" || got[3].Field("method") != "ssh" {
		t.Fatalf("auth events: %+v %+v", got[2], got[3])
	}
}

func TestParseDpkgPacmanSSAndLast(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.Local)
	var installs []event.Event
	dpkg := "2026-12-10 11:30:00 install ripgrep:amd64 <none> 14.1.0-1\n"
	_ = ParseDpkgLog(strings.NewReader(dpkg), now.Add(-time.Hour), now, func(e event.Event) { installs = append(installs, e) })
	pac := "[2026-12-10T11:45:00+0000] [ALPM] upgraded go (1.27.3-1 -> 1.27.4-1)\n"
	_ = ParsePacmanLog(strings.NewReader(pac), now.Add(-24*time.Hour), now.Add(24*time.Hour), func(e event.Event) { installs = append(installs, e) })
	if len(installs) != 2 {
		t.Fatalf("expected 2 installs, got %+v", installs)
	}

	ssOut := "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp ESTAB 0 0 127.0.0.1:43210 1.1.1.1:443 users:((\"curl\",pid=555,fd=3))\n"
	conns := ParseSS(strings.NewReader(ssOut))
	if len(conns) != 1 || conns[0].Command != "curl" || conns[0].PID != 555 {
		t.Fatalf("ss parse: %+v", conns)
	}

	var ev restart.Evidence
	ev.Boot = time.Date(2026, 12, 10, 10, 0, 0, 0, time.Local)
	parseLastLinux(strings.NewReader("shutdown system down  6.12.0 Thu Dec 10 09:58:00 2026 - Thu Dec 10 10:00:00 2026\n"), &ev)
	if ev.ShutdownBefore == nil {
		t.Fatal("expected clean shutdown parsed from last -x")
	}
}
