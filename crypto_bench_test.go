package sphinx

import (
	"bytes"
	"crypto/sha256"
	"strconv"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

// benchRoute builds a deterministic route of numHops hops and an onion
// failure message that originates from failureHop.
func benchRoute(numHops, failureHop int) (*Circuit, []byte) {
	paymentPath := make([]*btcec.PublicKey, numHops)
	for i := range paymentPath {
		var keyBytes [32]byte

		keyBytes[31] = byte(i + 1)
		key, _ := btcec.PrivKeyFromBytes(keyBytes[:])
		paymentPath[i] = key.PubKey()
	}

	var sessionBytes [32]byte

	sessionBytes[31] = 42
	sessionKey, _ := btcec.PrivKeyFromBytes(sessionBytes[:])

	sharedSecrets, _, err := generateSharedSecrets(
		paymentPath, sessionKey,
	)
	if err != nil {
		panic(err)
	}

	message := bytes.Repeat([]byte{'A'}, minOnionErrorLength-sha256.Size)

	failure, err := (&OnionErrorEncrypter{
		sharedSecret: sharedSecrets[failureHop-1],
	}).EncryptError(true, message)
	if err != nil {
		panic(err)
	}

	for i := failureHop - 2; i >= 0; i-- {
		failure, err = (&OnionErrorEncrypter{
			sharedSecret: sharedSecrets[i],
		}).EncryptError(false, failure)
		if err != nil {
			panic(err)
		}
	}

	return &Circuit{
		SessionKey:  sessionKey,
		PaymentPath: paymentPath,
	}, failure
}

// failurePositions returns the failure hop positions worth measuring for a
// route of the given length: the first hop, the last hop, and the midpoint
// when it is distinct.
func failurePositions(numHops int) []int {
	if numHops == 1 {
		return []int{1}
	}

	positions := []int{1, numHops}
	if numHops > 2 {
		positions = append(positions, numHops/2+1)
	}

	return positions
}

// BenchmarkOnionFailureDecrypt measures the cost of decrypting an onion
// failure across route lengths and failure positions.
func BenchmarkOnionFailureDecrypt(b *testing.B) {
	for _, numHops := range []int{1, 5, 20} {
		for _, failureHop := range failurePositions(numHops) {
			name := "route" + strconv.Itoa(numHops) +
				"/hop" + strconv.Itoa(failureHop)

			b.Run(name, func(b *testing.B) {
				circuit, failure := benchRoute(
					numHops, failureHop,
				)
				decrypter := NewOnionErrorDecrypter(circuit)

				b.ReportAllocs()
				b.ResetTimer()

				for b.Loop() {
					_, err := decrypter.DecryptError(
						failure,
					)
					if err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkOnionFailureEncrypt measures the cost of the per-hop failure
// obfuscation applied by forwarding nodes.
func BenchmarkOnionFailureEncrypt(b *testing.B) {
	message := bytes.Repeat([]byte{'A'}, minOnionErrorLength-sha256.Size)

	var secret Hash256
	for i := range secret {
		secret[i] = byte(i)
	}

	encrypter := &OnionErrorEncrypter{sharedSecret: secret}

	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		_, err := encrypter.EncryptError(false, message)
		if err != nil {
			b.Fatal(err)
		}
	}
}
