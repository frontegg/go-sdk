package identity

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"

	"github.com/golang-jwt/jwt/v5"
)

const minExponent = 3

type publicKey struct {
	id  string
	pem string
}

type jsonWebKeySet struct {
	Keys []jsonWebKey `json:"keys"`
}

type jsonWebKey struct {
	ID       string `json:"kid"`
	Type     string `json:"kty"`
	Use      string `json:"use"`
	Modulus  string `json:"n"`
	Exponent string `json:"e"`
}

func (s jsonWebKeySet) publicKeys() ([]publicKey, error) {
	var keys []publicKey
	for _, key := range s.Keys {
		if key.Type != "RSA" || key.Use == "enc" {
			continue
		}
		encoded, err := key.toPEM()
		if err != nil {
			return nil, err
		}
		keys = append(keys, publicKey{id: key.ID, pem: encoded})
	}
	if len(keys) == 0 {
		return nil, errPublicKeysMissing
	}
	return keys, nil
}

func (k jsonWebKey) toPEM() (string, error) {
	modulus, err := base64.RawURLEncoding.DecodeString(k.Modulus)
	if err != nil {
		return "", fmt.Errorf("invalid public key modulus: %w", err)
	}
	exponent, err := base64.RawURLEncoding.DecodeString(k.Exponent)
	if err != nil {
		return "", fmt.Errorf("invalid public key exponent: %w", err)
	}

	key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(new(big.Int).SetBytes(exponent).Int64())}
	if key.N.Sign() == 0 || key.E < minExponent {
		return "", errMalformedPublicKey
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// selectPublicKeys returns every key when none has the key ID of the token.
func selectPublicKeys(keys []publicKey, token string) []publicKey {
	tokenKeyID := keyID(token)
	var matching []publicKey
	for _, key := range keys {
		if tokenKeyID != "" && key.id == tokenKeyID {
			matching = append(matching, key)
		}
	}
	if len(matching) == 0 {
		return keys
	}
	return matching
}

func keyID(token string) string {
	parsed, _, err := jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return ""
	}
	id, _ := parsed.Header["kid"].(string)
	return id
}
