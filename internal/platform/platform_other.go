//go:build !darwin && !linux && !windows

package platform

import (
	"context"
	"errors"
	"time"

	"github.com/Matthew-Eucaristo/lately/internal/ancestry"
	"github.com/Matthew-Eucaristo/lately/internal/redact"
	"github.com/Matthew-Eucaristo/lately/internal/restart"
	"github.com/Matthew-Eucaristo/lately/internal/source"
)

func Identity(_ context.Context, home string) redact.Identity { return defaultIdentity(home) }
func Sources(string, time.Duration) []source.Source           { return nil }
func Followers([]source.Source) []source.Follower             { return nil }
func BootTimes(context.Context) ([]time.Time, error)          { return nil, errors.New("unsupported OS") }
func RestartEvidence(context.Context, string) (restart.Evidence, error) {
	return restart.Evidence{}, errors.New("unsupported OS")
}
func LogReach() (time.Time, bool) { return time.Time{}, false }
func LiveNet(context.Context) ([]Conn, []Traffic, error) {
	return nil, nil, errors.New("unsupported OS")
}
func NetLimit() string                                 { return "live connections are unsupported on this OS" }
func LiveTree(context.Context) (*ancestry.Tree, error) { return ancestry.New("unsupported"), nil }
