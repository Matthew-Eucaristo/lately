//go:build darwin

package platform

import (
	"context"
	"time"

	"github.com/Matthew-Eucaristo/lately/internal/ancestry"
	"github.com/Matthew-Eucaristo/lately/internal/darwin"
	"github.com/Matthew-Eucaristo/lately/internal/redact"
	"github.com/Matthew-Eucaristo/lately/internal/restart"
	"github.com/Matthew-Eucaristo/lately/internal/source"
)

func Identity(ctx context.Context, home string) redact.Identity {
	return darwin.Identity(ctx, home)
}

func Sources(home string, window time.Duration) []source.Source {
	return darwin.Sources(home, window)
}

func Followers(srcs []source.Source) []source.Follower {
	return darwin.Followers(srcs)
}

func BootTimes(ctx context.Context) ([]time.Time, error) {
	return darwin.BootTimes(ctx)
}

func RestartEvidence(ctx context.Context, home string) (restart.Evidence, error) {
	b := &darwin.Boots{Home: home, Reports: darwin.NewReports(home), Install: darwin.NewInstalls(home)}
	boots, err := darwin.BootTimes(ctx)
	if err != nil {
		return restart.Evidence{}, err
	}
	return b.Evidence(ctx, boots, 0, true), nil
}

func LogReach() (time.Time, bool) {
	return darwin.LogReach()
}

func LiveNet(ctx context.Context) ([]Conn, []Traffic, error) {
	cs, ts, err := darwin.LiveNet(ctx)
	if err != nil {
		return nil, nil, err
	}
	outC := make([]Conn, len(cs))
	for i, c := range cs {
		outC[i] = Conn{Command: c.Command, PID: c.PID, Proto: c.Proto, Name: c.Name, State: c.State}
	}
	outT := make([]Traffic, len(ts))
	for i, t := range ts {
		outT[i] = Traffic{Process: t.Process, PID: t.PID, BytesIn: t.BytesIn, BytesOut: t.BytesOut}
	}
	return outC, outT, nil
}

func NetLimit() string { return darwin.NetLimit }

func LiveTree(ctx context.Context) (*ancestry.Tree, error) {
	return darwin.LiveTree(ctx)
}
