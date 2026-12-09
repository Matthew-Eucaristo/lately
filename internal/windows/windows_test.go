package windows

import (
	"strings"
	"testing"

	"github.com/Matthew-Eucaristo/lately/internal/event"
)

func TestParseWinEvents(t *testing.T) {
	input := `[
		{"TimeCreated":"2026-12-10T10:00:00Z","Id":1001,"LogName":"System","ProviderName":"BugCheck","Message":"The computer has rebooted from a bugcheck. Code 0x0000001e"},
		{"TimeCreated":"2026-12-10T10:05:00Z","Id":7045,"LogName":"System","ProviderName":"Service Control Manager","Message":"A service was installed.\nService Name: EvilUpdater\nService File Name: C:\\Temp\\up.exe"},
		{"TimeCreated":"2026-12-10T10:06:00Z","Id":1000,"LogName":"Application","ProviderName":"Application Error","Message":"Faulting application name: code.exe, version: 1.99.0"},
		{"TimeCreated":"2026-12-10T10:07:00Z","Id":1116,"LogName":"Microsoft-Windows-Windows Defender/Operational","ProviderName":"Windows Defender","Message":"Windows Defender has detected malware."}
	]`
	var got []event.Event
	if err := ParseWinEvents(strings.NewReader(input), func(e event.Event) { got = append(got, e) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("expected 4 events, got %d", len(got))
	}
	if got[0].Kind != event.KindPanic || got[0].Field("evidence") != "bugcheck" {
		t.Fatalf("bugcheck: %+v", got[0])
	}
	if got[1].Kind != event.KindPersist || got[1].Field("persist") != "windows_service" || got[1].Subject.Name != "EvilUpdater" {
		t.Fatalf("service: %+v", got[1])
	}
	if got[2].Kind != event.KindCrash || got[2].Subject.Name != "code.exe" {
		t.Fatalf("crash: %+v", got[2])
	}
	if got[3].Kind != event.KindMalware || got[3].Field("threat") != "yes" {
		t.Fatalf("defender: %+v", got[3])
	}
}

func TestParseRegRunAndNetstat(t *testing.T) {
	reg := `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
    Discord    REG_SZ    "C:\Users\matt\AppData\Local\Discord\Update.exe" --processStart Discord.exe
`
	items := ParseRegRun(strings.NewReader(reg))
	if len(items) != 1 || items[0].Subject.Name != "Discord" {
		t.Fatalf("reg run: %+v", items)
	}
	ns := "  TCP    127.0.0.1:51234    1.1.1.1:443    ESTABLISHED    4412\n"
	conns := ParseNetstat(strings.NewReader(ns))
	if len(conns) != 1 || conns[0].PID != 4412 || conns[0].State != "ESTABLISHED" {
		t.Fatalf("netstat: %+v", conns)
	}
}
