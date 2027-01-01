package identity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// newKeyPair returns an RSA private key and the PEM-encoded public key.
func newKeyPair(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return key, string(pemBytes)
}

// signToken signs claims with RS256.
func signToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(claims))
	s, err := tok.SignedString(key)
	require.NoError(t, err)
	return s
}

func newJWK(t *testing.T, pub, kid string) jsonWebKey {
	t.Helper()
	key, err := jwt.ParseRSAPublicKeyFromPEM([]byte(pub))
	require.NoError(t, err)
	return jsonWebKey{
		ID:       kid,
		Type:     "RSA",
		Use:      "sig",
		Modulus:  base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		Exponent: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

func newKeySet(keys ...jsonWebKey) jsonWebKeySet { return jsonWebKeySet{Keys: keys} }
