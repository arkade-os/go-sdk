// Package digest notices DIGEST_MISMATCH on ArkService streams and refreshes
// the transport client's cached server digest.
//
// client-lib attaches x-digest from the last GetInfo response. GetInfo is
// exempt from the server guard and is the only call that updates that cache.
// Stream reconnects retry DIGEST_MISMATCH (a FailedPrecondition) about every
// 5s without calling GetInfo, so a stale or empty cache retries until
// something else fetches server info.
package digest

import (
	"context"
	"strings"
	"time"

	arkv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/ark/v1"
	"github.com/arkade-os/arkd/pkg/client-lib/client"
	"github.com/arkade-os/arkd/pkg/client-lib/types"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	mismatchName   = "DIGEST_MISMATCH"
	refreshTimeout = 5 * time.Second
)

// IsMismatch reports whether err is the server's DIGEST_MISMATCH status.
func IsMismatch(err error) bool {
	if err == nil {
		return false
	}
	if st, ok := status.FromError(err); ok {
		for _, detail := range st.Details() {
			d, ok := detail.(*arkv1.ErrorDetails)
			if ok && d.GetName() == mismatchName {
				return true
			}
		}
		if st.Code() == codes.FailedPrecondition && strings.Contains(
			strings.ToLower(st.Message()), "digest",
		) {
			return true
		}
	}
	return strings.Contains(err.Error(), mismatchName)
}

// Refresh calls GetInfo when err is a digest mismatch. GetInfo updates the
// x-digest value the client-lib interceptor sends on the next RPC, including
// a stream reconnect that is already in its backoff sleep.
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

// RelayBatchEvents forwards batch-stream events and refreshes the server
// digest when one of them carries DIGEST_MISMATCH. The returned channel
// closes when in closes or ctx is cancelled.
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
				refreshEvent(ctx, c, ev.Err, ev.Connection)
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

func refreshEvent(
	ctx context.Context, c client.Client, err error, conn *types.StreamConnectionEvent,
) {
	Refresh(ctx, c, err)
	if conn != nil {
		Refresh(ctx, c, conn.Err)
	}
}
