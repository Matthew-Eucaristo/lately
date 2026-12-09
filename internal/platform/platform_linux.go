//go:build linux

package platform

import (
	"context"
	"time"

	"github.com/Matthew-Eucaristo/lately/internal/ancestry"
	"github.com/Matthew-Eucaristo/lately/internal/linux"
	"github.com/Matthew-Eucaristo/lately/internal/redact"
	"github.com/Matthew-Eucaristo/lately/internal/restart"
	"github.com/Matthew-Eucaristo/lately/internal/source"
)

func Identity(_ context.Context, home string) redact.Identity {
	return defaultIdentity(home)
}

func Sources(home string, _ time.Duration) []source.Source {
	return linux.Sources(home)
}

func Followers(srcs []source.Source) []source.Follower {
	return linux.Followers(srcs)
}

func BootTimes(ctx context.Context) ([]time.Time, error) {
	return linux.BootTimes(ctx)
}

func RestartEvidence(ctx context.Context, _ string) (restart.Evidence, error) {
	return linux.RestartEvidence(ctx)
}

func LogReach() (time.Time, bool) { return time.Time{}, false }

func LiveNet(ctx context.Context) ([]Conn, []Traffic, error) {
	cs, err := linux.LiveNet(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := make([]Conn, len(cs))
	for i, c := range cs {
		out[i] = Conn{Command: c.Command, PID: c.PID, Proto: c.Proto, Name: c.Name, State: c.State}
	}
	return out, nil, nil
}

func NetLimit() string { return linux.NetLimit }

func LiveTree(_ context.Context) (*ancestry.Tree, error) {
	return linux.LiveTree()
}
