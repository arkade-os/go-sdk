package swap

import (
	"strings"
	"testing"

	"github.com/arkade-os/arkd/pkg/ark-lib/txutils"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/stretchr/testify/require"
)

func TestSetConditionWitnessReplacesExistingField(t *testing.T) {
	ptx, err := psbt.New(
		[]*wire.OutPoint{{Hash: chainhash.Hash{}, Index: 0}},
		[]*wire.TxOut{{Value: 1, PkScript: []byte{0x51}}},
		wire.TxVersion,
		0,
		[]uint32{wire.MaxTxInSequenceNum},
	)
	require.NoError(t, err)

	require.NoError(t, setConditionWitness(ptx, 0, wire.TxWitness{{0x01}}))
	require.NoError(t, setConditionWitness(ptx, 0, wire.TxWitness{{0x02}}))

	encoded, err := ptx.B64Encode()
	require.NoError(t, err)
	parsed, err := psbt.NewFromRawBytes(strings.NewReader(encoded), true)
	require.NoError(t, err)

	fields, err := txutils.GetArkPsbtFields(parsed, 0, txutils.ConditionWitnessField)
	require.NoError(t, err)
	require.Equal(t, []wire.TxWitness{{{0x02}}}, fields)
}
