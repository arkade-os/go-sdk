package arksdk

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	arklib "github.com/arkade-os/arkd/pkg/ark-lib"
	clientwallet "github.com/arkade-os/arkd/pkg/client-lib"
	"github.com/arkade-os/arkd/pkg/client-lib/client"
	grpcclient "github.com/arkade-os/arkd/pkg/client-lib/client/grpc"
	mempoolexplorer "github.com/arkade-os/arkd/pkg/client-lib/explorer/mempool"
	"github.com/arkade-os/go-sdk/contract"
	"github.com/arkade-os/go-sdk/types"
	log "github.com/sirupsen/logrus"
)

// HeaderVersion is the x-sdk-version metadata sent on every ArkService call
// from this process. It follows Version, so a binary that imported the SDK
// at v0.11.0 advertises go-sdk/0.11.0 instead of a hardcoded older tag.
func HeaderVersion() string {
	return formatClientVersion(Version)
}

var (
	defaultExplorerUrl = map[string]string{
		arklib.Bitcoin.Name:          "https://mempool.arkade.sh/api",
		arklib.BitcoinRegTest.Name:   "http://127.0.0.1:3000",
		arklib.BitcoinTestNet.Name:   "https://mempool.space/testnet/api",
		arklib.BitcoinSigNet.Name:    "https://mempool.signet.arkade.sh/api",
		arklib.BitcoinMutinyNet.Name: "https://mempool.mutinynet.arkade.sh/api",
	}
)

func (w *wallet) Init(
	ctx context.Context, serverUrl, seed, password string, opts ...InitOption,
) error {
	identitySvc := w.Identity()
	if identitySvc == nil {
		return ErrNotInitialized
	}

	transportClient, err := grpcclient.NewClient(serverUrl, HeaderVersion())
	if err != nil {
		return err
	}
	defer transportClient.Close()
	info, err := transportClient.GetInfo(ctx)
	if err != nil {
		return err
	}
	network := networkFromString(info.Network)

	initOpts, err := applyInitOptions(opts...)
	if err != nil {
		return fmt.Errorf("invalid options: %v", err)
	}

	explorerUrl := initOpts.explorerUrl
	if initOpts.explorerUrl == "" {
		explorerUrl = defaultExplorerUrl[info.Network]
	}
	explorerOpts := []mempoolexplorer.Option{mempoolexplorer.WithTracker(true)}
	if info.Network == arklib.BitcoinRegTest.Name {
		explorerOpts = append(explorerOpts, mempoolexplorer.WithPollInterval(2*time.Second))
	}
	explorer, err := mempoolexplorer.NewExplorer(
		explorerUrl, network, explorerOpts...,
	)
	if err != nil {
		return fmt.Errorf("failed to init explorer: %v", err)
	}

	if err := w.client.Init(ctx, clientwallet.InitArgs{
		ServerUrl: serverUrl,
		Seed:      seed,
		Password:  password,
		Explorer:  explorer,
	}); err != nil {
		return err
	}

	w.network = network
	w.dustAmount = info.Dust
	w.lastSignerSet = signerSet(info)

	return nil
}

func (w *wallet) Unlock(ctx context.Context, password string) error {
	if w.client == nil {
		return ErrNotInitialized
	}

	// If already unlocked, nothing to do
	if id := w.Identity(); id != nil && !id.IsLocked() && w.contractManager != nil {
		return nil
	}

	if err := w.client.Unlock(ctx, password); err != nil {
		return err
	}

	// LoadWallet builds the transport client without calling GetInfo, so its
	// x-digest cache is empty until something fetches server info. Do that
	// before any other ArkService call. An empty digest is rejected once the
	// server requires the header, and a stream that then reconnects retries
	// the mismatch about every 5s. A failure here is not fatal: Unlock must
	// still succeed when arkd is briefly unreachable, and the transaction
	// stream refreshes again before it dials.
	if err := w.refreshServerDigest(ctx); err != nil {
		log.WithError(err).Warn("failed to refresh server digest during unlock")
	}

	cfgData, err := w.client.GetConfigData(ctx)
	if err != nil {
		return err
	}

	w.logMu.Lock()
	log.SetLevel(log.DebugLevel)
	if !w.verbose {
		log.SetLevel(log.ErrorLevel)
	}
	w.logMu.Unlock()

	mgrOpts := make([]contract.ManagerOption, 0, len(w.customHandlers))
	for t, h := range w.customHandlers {
		mgrOpts = append(mgrOpts, contract.WithHandler(t, h))
	}
	mgr, err := contract.NewManager(contract.Args{
		Store:       w.store.ContractStore(),
		KeyProvider: w.Identity(),
		Client:      w.Client(),
		Indexer:     w.Indexer(),
		Explorer:    w.Explorer(),
		Network:     w.network,
	}, mgrOpts...)
	if err != nil {
		if lockErr := w.Identity().Lock(ctx); lockErr != nil {
			return fmt.Errorf(
				"unlock: init contract manager: %w (rollback lock failed: %v)", err, lockErr,
			)
		}
		return fmt.Errorf("failed to init contract manager: %w", err)
	}

	deprecatedSigners := make([]client.DeprecatedSigner, 0, len(cfgData.DeprecatedSigners))
	for _, signer := range cfgData.DeprecatedSigners {
		var cutoff int64
		if !signer.CutoffDate.IsZero() {
			cutoff = signer.CutoffDate.Unix()
		}
		deprecatedSigners = append(deprecatedSigners, client.DeprecatedSigner{
			PubKey:     hex.EncodeToString(signer.PubKey.SerializeCompressed()),
			CutoffDate: cutoff,
		})
	}
	serverParams := &client.Info{
		SignerPubKey:            hex.EncodeToString(cfgData.SignerPubKey.SerializeCompressed()),
		DeprecatedSignerPubKeys: deprecatedSigners,
	}

	w.dustAmount = cfgData.Dust
	w.network = cfgData.Network
	w.lastSignerSet = signerSet(serverParams)
	w.contractManager = mgr
	w.resetSyncStateForUnlock()
	w.utxoBroadcaster = newBroadcaster[types.UtxoEvent]()
	w.vtxoBroadcaster = newBroadcaster[types.VtxoEvent]()
	w.txBroadcaster = newBroadcaster[types.TransactionEvent]()

	go func() {
		err := <-w.syncCh
		w.setRestored(err)
	}()

	bgCtx, cancel := context.WithCancel(context.Background())
	w.stopFn = cancel
	w.stopCtx = bgCtx
	w.txHandler = newTxHandler()

	w.bgWg.Go(func() {
		w.Explorer().Start()
		if w.scheduler != nil {
			w.scheduler.Start()
		}

		ctx := bgCtx

		// Look for missing contracts to track: the wallet restores at every unlock.
		if err := w.contractManager.ScanContracts(ctx, w.hdGapLimit); err != nil {
			w.syncCh <- err
			close(w.syncCh)
			return
		}

		// Finalize any pending txs that were submitted before this restore.
		// Call client-lib directly (not the go-sdk wrapper) to avoid a second
		// refreshDb before the primary one below runs.
		// TODO: For this is a best-effort attempt to finalize any pending txs. Find a way to let
		// the user aware of this so he can proceed with a manual finalization
		if _, err := w.finalizePendingTxs(ctx, nil); err != nil {
			log.WithError(err).Warn("failed to finalize pending txs")
		} else {
			// TODO: drop me and handle wait in finalizePendingTxs
			time.Sleep(time.Second)
		}

		err := w.refreshDb(ctx)
		if err == nil {
			w.scheduleNextSettlement()
			w.detectAndHandleSignerRotation(ctx)
		}
		w.syncCh <- err
		close(w.syncCh)

		w.bgWg.Go(func() { w.listenForArkTxs(ctx) })
		w.bgWg.Go(func() { w.listenForOnchainTxs(ctx, w.network) })
		w.bgWg.Go(func() { w.listenDbEvents(ctx) })
		w.bgWg.Go(func() { w.periodicRefreshDb(ctx) })
	})

	return nil
}

func (w *wallet) Lock(ctx context.Context) error {
	if err := w.client.Lock(ctx); err != nil {
		return err
	}

	w.Explorer().Stop()
	if w.scheduler != nil {
		w.scheduler.Stop()
	}

	// Abort any queued tx operations before tearing down shared state, so a
	// waiter can't resume and run against a nil contractManager / stopCtx.
	if w.txHandler != nil {
		w.txHandler.stop()
	}

	if w.stopFn != nil {
		w.stopFn()
	}
	w.stopCtx = nil

	if w.contractManager != nil {
		w.contractManager.Close()
		w.contractManager = nil
	}

	w.syncMu.Lock()
	w.syncDone = false
	w.syncErr = nil
	w.syncMu.Unlock()
	if w.syncListeners != nil {
		w.syncListeners.broadcast(fmt.Errorf("wallet locked while restoring"))
		w.syncListeners.clear()
	}
	return nil
}

func (w *wallet) IsLocked(_ context.Context) bool {
	if w.client == nil {
		return true
	}
	return w.client.Identity().IsLocked()
}

func (w *wallet) scheduleNextSettlement() {
	// If auto-settle is disabled, nothing to do
	if w.scheduler == nil {
		return
	}

	nextSettlement := w.scheduler.GetTaskScheduledAt()

	vtxos, err := w.store.VtxoStore().GetSpendableOrRecoverableVtxos(context.Background())
	if err != nil {
		log.WithError(err).Warn("failed to get spendable vtxos while scheduling next settlement")
		return
	}

	// Nothing to do
	if len(vtxos) <= 0 {
		return
	}

	sort.SliceStable(vtxos, func(i, j int) bool {
		return vtxos[i].ExpiresAt.Before(vtxos[j].ExpiresAt)
	})

	// Reduce the real vtxo expiration date of 10%
	expiry := time.Until(vtxos[0].ExpiresAt)
	nextExpiration := time.Now().Add(expiry * 9 / 10)
	if nextSettlement.IsZero() || nextExpiration.Before(nextSettlement) {
		task := func() {
			if _, err := w.Settle(context.Background()); err != nil {
				if errors.Is(err, ErrNoFundsToSettle) {
					log.Debugf("no vtxos to auto-settle, skipping")
					return
				}
				log.WithError(err).Error("failed to auto-settle vtxos close to expiration")
			}
		}
		if err := w.scheduler.ScheduleTask(task, nextExpiration); err != nil {
			log.WithError(err).Warn("failed to schedule next settlement")
			return
		}
		log.Debugf("scheduled next settlement at %s", nextExpiration.Format(time.RFC3339))
	}
}
