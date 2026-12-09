package digest

import (
	"context"
	"strings"
	"time"

	arkv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/ark/v1"
	"github.com/arkade-os/arkd/pkg/client-lib/client"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/status"
)

const (
	mismatchName   = "DIGEST_MISMATCH"
	refreshTimeout = 5 * time.Second
)

func IsMismatch(err error) bool {
	if err == nil {
		return false
	}
	if st, ok := status.FromError(err); ok {
		for _, detail := range st.Details() {
			if d, ok := detail.(*arkv1.ErrorDetails); ok && d.GetName() == mismatchName {
				return true
			}
		}
	}
	return strings.Contains(err.Error(), mismatchName)
}

func Refresh(ctx context.Context, c client.Client, err error) {
	if c == nil || !IsMismatch(err) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, refreshTimeout)
	defer cancel()
	if _, infoErr := c.GetInfo(ctx); infoErr != nil {
		log.WithError(infoErr).Warn("failed to refresh server digest")
	}
}

// RelayBatchEvents forwards batch events and refreshes the digest when one
// carries DIGEST_MISMATCH. client-lib reconnects that stream without GetInfo.
func RelayBatchEvents(
	ctx context.Context, c client.Client, in <-chan client.BatchEventChannel,
) <-chan client.BatchEventChannel {
	if in == nil {
		return nil
	}
	out := make(chan client.BatchEventChannel)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-in:
				if !ok {
					return
				}
				Refresh(ctx, c, ev.Err)
				if ev.Connection != nil {
					Refresh(ctx, c, ev.Connection.Err)
				}
				select {
				case <-ctx.Done():
					return
				case out <- ev:
				}
			}
		}
	}()
	return out
}
