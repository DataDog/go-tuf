package keys

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/DataDog/go-tuf/data"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func init() {
	SignerMap.Store(data.KeyTypeMLDSA65, NewMldsa65Signer)
	VerifierMap.Store(data.KeyTypeMLDSA65, NewMldsa65Verifier)
}

func NewMldsa65Signer() Signer {
	return &mldsa65Signer{}
}

func NewMldsa65Verifier() Verifier {
	return &mldsa65Verifier{}
}

type mldsa65Verifier struct {
	PublicKey data.HexBytes `json:"public"`
	pub       mldsa65.PublicKey
	key       *data.PublicKey
}

func (m *mldsa65Verifier) Public() string {
	return string(m.PublicKey)
}

func (m *mldsa65Verifier) Verify(msg, sig []byte) error {
	if !mldsa65.Verify(&m.pub, msg, nil, sig) {
		return errors.New("tuf: ml-dsa-65 signature verification failed")
	}
	return nil
}

func (m *mldsa65Verifier) MarshalPublicKey() *data.PublicKey {
	return m.key
}

func (m *mldsa65Verifier) UnmarshalPublicKey(key *data.PublicKey) error {
	m.key = key

	dec := json.NewDecoder(io.LimitReader(bytes.NewReader(key.Value), MaxJSONKeySize))
	if err := dec.Decode(m); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("tuf: the public key is truncated or too large: %w", err)
		}
		return err
	}
	if n := len(m.PublicKey); n != mldsa65.PublicKeySize {
		return fmt.Errorf("tuf: unexpected public key length for ml-dsa-65 key, expected %d, got %d", mldsa65.PublicKeySize, n)
	}
	if err := m.pub.UnmarshalBinary(m.PublicKey); err != nil {
		return fmt.Errorf("tuf: invalid ml-dsa-65 public key: %w", err)
	}
	return nil
}

type Mldsa65PrivateKeyValue struct {
	Public  data.HexBytes `json:"public"`
	Private data.HexBytes `json:"private"`
}

type mldsa65Signer struct {
	privateKey *mldsa65.PrivateKey
}

func GenerateMldsa65Key() (*mldsa65Signer, error) {
	_, private, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &mldsa65Signer{
		privateKey: private,
	}, nil
}

func (m *mldsa65Signer) SignMessage(message []byte) ([]byte, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(m.privateKey, message, nil, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func (m *mldsa65Signer) MarshalPrivateKey() (*data.PrivateKey, error) {
	pubBytes, err := m.privateKey.Public().(*mldsa65.PublicKey).MarshalBinary()
	if err != nil {
		return nil, err
	}
	privBytes, err := m.privateKey.MarshalBinary()
	if err != nil {
		return nil, err
	}
	valueBytes, err := json.Marshal(Mldsa65PrivateKeyValue{
		Public:  data.HexBytes(pubBytes),
		Private: data.HexBytes(privBytes),
	})
	if err != nil {
		return nil, err
	}
	return &data.PrivateKey{
		Type:       data.KeyTypeMLDSA65,
		Scheme:     data.KeySchemeMLDSA65,
		Algorithms: data.HashAlgorithms,
		Value:      valueBytes,
	}, nil
}

func (m *mldsa65Signer) UnmarshalPrivateKey(key *data.PrivateKey) error {
	keyValue := &Mldsa65PrivateKeyValue{}

	dec := json.NewDecoder(io.LimitReader(bytes.NewReader(key.Value), MaxJSONKeySize))
	if err := dec.Decode(keyValue); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("tuf: the private key is truncated or too large: %w", err)
		}
		return err
	}

	if n := len(keyValue.Private); n != mldsa65.PrivateKeySize {
		return fmt.Errorf("tuf: invalid ml-dsa-65 private key length, expected %d, got %d", mldsa65.PrivateKeySize, n)
	}

	priv := new(mldsa65.PrivateKey)
	if err := priv.UnmarshalBinary(keyValue.Private); err != nil {
		return fmt.Errorf("tuf: unable to unmarshal ml-dsa-65 private key: %w", err)
	}

	pubBytes, err := priv.Public().(*mldsa65.PublicKey).MarshalBinary()
	if err != nil {
		return fmt.Errorf("tuf: unable to derive public key from private key: %w", err)
	}
	if subtle.ConstantTimeCompare(keyValue.Public, pubBytes) != 1 {
		return errors.New("tuf: public and private keys don't match")
	}

	m.privateKey = priv
	return nil
}

func (m *mldsa65Signer) PublicData() *data.PublicKey {
	pubBytes := m.privateKey.Public().(*mldsa65.PublicKey).Bytes()
	keyValBytes, _ := json.Marshal(mldsa65Verifier{PublicKey: data.HexBytes(pubBytes)})
	return &data.PublicKey{
		Type:       data.KeyTypeMLDSA65,
		Scheme:     data.KeySchemeMLDSA65,
		Algorithms: data.HashAlgorithms,
		Value:      keyValBytes,
	}
}
