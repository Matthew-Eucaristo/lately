package platform

import (
	"context"
	"os"
	"os/user"
	"time"

	"github.com/Matthew-Eucaristo/lately/internal/ancestry"
	"github.com/Matthew-Eucaristo/lately/internal/redact"
	"github.com/Matthew-Eucaristo/lately/internal/restart"
	"github.com/Matthew-Eucaristo/lately/internal/source"
)

type Conn struct {
	Command string `json:"command"`
	PID     int    `json:"pid"`
	Proto   string `json:"proto"`
	Name    string `json:"name"`
	State   string `json:"state"`
}

type Traffic struct {
	Process  string `json:"process"`
	PID      int    `json:"pid"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
}

func defaultIdentity(home string) redact.Identity {
	id := redact.Identity{Home: home}
	if u, err := user.Current(); err == nil {
		id.User = u.Username
	}
	if h, err := os.Hostname(); err == nil {
		id.Hosts = []string{h}
	}
	return id
}

var (
	_ func(context.Context, string) redact.Identity           = Identity
	_ func(string, time.Duration) []source.Source             = Sources
	_ func([]source.Source) []source.Follower                 = Followers
	_ func(context.Context) ([]time.Time, error)              = BootTimes
	_ func(context.Context, string) (restart.Evidence, error) = RestartEvidence
	_ func() (time.Time, bool)                                = LogReach
	_ func(context.Context) ([]Conn, []Traffic, error)        = LiveNet
	_ func() string                                           = NetLimit
	_ func(context.Context) (*ancestry.Tree, error)           = LiveTree
)
