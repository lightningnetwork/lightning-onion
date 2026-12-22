package sphinx

import (
	"bytes"
	"testing"
	"testing/iotest"

	"github.com/btcsuite/btcd/btcec/v2"
)

func TestCircuitDecodeShortReads(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub1 := priv.PubKey()
	orig := &Circuit{
		SessionKey:  priv,
		PaymentPath: []*btcec.PublicKey{pub1},
	}

	var buf bytes.Buffer
	if err := orig.Encode(&buf); err != nil {
		t.Fatal(err)
	}

	// 1. Chunked 1-byte reader must decode identical Circuit
	var decoded Circuit
	if err := decoded.Decode(iotest.OneByteReader(bytes.NewReader(buf.Bytes()))); err != nil {
		t.Fatalf("Decode failed on OneByteReader: %v", err)
	}
	if !bytes.Equal(decoded.SessionKey.Serialize(), orig.SessionKey.Serialize()) {
		t.Fatalf("SessionKey mismatch after OneByteReader decode")
	}
	if len(decoded.PaymentPath) != 1 || !decoded.PaymentPath[0].IsEqual(pub1) {
		t.Fatalf("PaymentPath mismatch after OneByteReader decode")
	}

	// 2. Truncated sessionKey payload must return an error instead of zero-padding
	truncated := buf.Bytes()[:10]
	var bad Circuit
	if err := bad.Decode(bytes.NewReader(truncated)); err == nil {
		t.Fatalf("expected error decoding truncated Circuit, got nil")
	}
}
