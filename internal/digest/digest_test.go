package digest

import (
	"context"
	"errors"
	"testing"
	"time"

	arkv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/ark/v1"
	"github.com/arkade-os/arkd/pkg/client-lib/client"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestIsMismatch(t *testing.T) {
	t.Parallel()

	st, err := status.New(codes.FailedPrecondition, "invalid digest header").WithDetails(
		&arkv1.ErrorDetails{Name: mismatchName, Message: "invalid digest header"},
	)
	require.NoError(t, err)

	other, err := status.New(codes.FailedPrecondition, "forfeit closure locked").WithDetails(
		&arkv1.ErrorDetails{Name: "FORFEIT_CLOSURE_LOCKED"},
	)
	require.NoError(t, err)

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "structured status", err: st.Err(), want: true},
		{
			name: "message only",
			err:  status.Error(codes.FailedPrecondition, "invalid digest header"),
			want: false,
		},
		{name: "other precondition", err: other.Err(), want: false},
		{
			name: "plain text",
			err:  errors.New("DIGEST_MISMATCH (49): invalid digest header"),
			want: true,
		},
		{name: "unrelated", err: errors.New("connection reset"), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, IsMismatch(tc.err))
		})
	}
}

func TestRefreshUsesCallerDeadline(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	c := &blockingClient{}
	Refresh(ctx, c, errors.New("DIGEST_MISMATCH"))
	require.Equal(t, 1, c.calls)
}

func TestRefreshSkipsUnrelatedErrors(t *testing.T) {
	t.Parallel()

	c := &countingClient{}
	Refresh(context.Background(), c, errors.New("connection reset"))
	Refresh(context.Background(), nil, errors.New("DIGEST_MISMATCH"))
	require.Equal(t, 0, c.calls)

	Refresh(context.Background(), c, errors.New("DIGEST_MISMATCH: invalid digest header"))
	require.Equal(t, 1, c.calls)
}

func TestRelayBatchEventsRefreshesAndForwards(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	in := make(chan client.BatchEventChannel, 1)
	c := &countingClient{}
	out := RelayBatchEvents(ctx, c, in)

	in <- client.BatchEventChannel{Err: errors.New("DIGEST_MISMATCH")}
	got := <-out
	require.Error(t, got.Err)
	require.Equal(t, 1, c.calls)

	close(in)
	_, ok := <-out
	require.False(t, ok)
}

type countingClient struct {
	client.Client
	calls int
}

func (c *countingClient) GetInfo(context.Context) (*client.Info, error) {
	c.calls++
	return &client.Info{Digest: "abc"}, nil
}

type blockingClient struct {
	client.Client
	calls int
}

func (c *blockingClient) GetInfo(ctx context.Context) (*client.Info, error) {
	c.calls++
	<-ctx.Done()
	return nil, ctx.Err()
}
