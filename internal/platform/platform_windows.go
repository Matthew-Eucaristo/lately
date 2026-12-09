//go:build windows

package platform

import (
	"context"
	"time"

	"github.com/Matthew-Eucaristo/lately/internal/ancestry"
	"github.com/Matthew-Eucaristo/lately/internal/redact"
	"github.com/Matthew-Eucaristo/lately/internal/restart"
	"github.com/Matthew-Eucaristo/lately/internal/source"
	win "github.com/Matthew-Eucaristo/lately/internal/windows"
)

func Identity(_ context.Context, home string) redact.Identity {
	return defaultIdentity(home)
}

func Sources(home string, _ time.Duration) []source.Source {
	return win.Sources(home)
}

func Followers(_ []source.Source) []source.Follower { return nil }

func BootTimes(ctx context.Context) ([]time.Time, error) {
	return win.BootTimes(ctx)
}

func RestartEvidence(ctx context.Context, _ string) (restart.Evidence, error) {
	return win.RestartEvidence(ctx)
}

func LogReach() (time.Time, bool) { return time.Time{}, false }

func LiveNet(ctx context.Context) ([]Conn, []Traffic, error) {
	cs, err := win.LiveNet(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := make([]Conn, len(cs))
	for i, c := range cs {
		out[i] = Conn{Command: c.Command, PID: c.PID, Proto: c.Proto, Name: c.Name, State: c.State}
	}
	return out, nil, nil
}

func NetLimit() string { return win.NetLimit }

func LiveTree(ctx context.Context) (*ancestry.Tree, error) {
	return win.LiveTree(ctx)
}
