package keys

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"

	"github.com/DataDog/go-tuf/data"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	fuzz "github.com/google/gofuzz"
	. "gopkg.in/check.v1"
)

type Mldsa65Suite struct{}

var _ = Suite(&Mldsa65Suite{})

func (Mldsa65Suite) TestSignVerify(c *C) {
	signer, err := GenerateMldsa65Key()
	c.Assert(err, IsNil)

	msg := []byte("remote config payload")
	sig, err := signer.SignMessage(msg)
	c.Assert(err, IsNil)

	pubData := signer.PublicData()
	c.Assert(pubData.Type, Equals, data.KeyTypeMLDSA65)
	c.Assert(pubData.Scheme, Equals, data.KeySchemeMLDSA65)

	// Confirm keyval.public is standard base64 encoding of the raw FIPS 204 public key.
	var rawVal map[string]string
	c.Assert(json.Unmarshal(pubData.Value, &rawVal), IsNil)
	decodedPub, err := base64.StdEncoding.DecodeString(rawVal["public"])
	c.Assert(err, IsNil)
	c.Assert(len(decodedPub), Equals, mldsa65.PublicKeySize)

	verifier, err := GetVerifier(pubData)
	c.Assert(err, IsNil)
	c.Assert(verifier.Verify(msg, sig), IsNil)

	// Wrong message fails verification.
	c.Assert(verifier.Verify([]byte("tampered"), sig), NotNil)

	// Tampered signature fails verification.
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0xff
	c.Assert(verifier.Verify(msg, badSig), NotNil)

	// Different key fails verification.
	otherSigner, err := GenerateMldsa65Key()
	c.Assert(err, IsNil)
	otherVerifier, err := GetVerifier(otherSigner.PublicData())
	c.Assert(err, IsNil)
	c.Assert(otherVerifier.Verify(msg, sig), NotNil)
}

func (Mldsa65Suite) TestMarshalUnmarshalPrivateKey(c *C) {
	signer, err := GenerateMldsa65Key()
	c.Assert(err, IsNil)

	privData, err := signer.MarshalPrivateKey()
	c.Assert(err, IsNil)
	c.Assert(privData.Type, Equals, data.KeyTypeMLDSA65)
	c.Assert(privData.Scheme, Equals, data.KeySchemeMLDSA65)

	loaded, err := GetSigner(privData)
	c.Assert(err, IsNil)

	msg := []byte("round-trip message")
	sig, err := loaded.SignMessage(msg)
	c.Assert(err, IsNil)

	verifier, err := GetVerifier(signer.PublicData())
	c.Assert(err, IsNil)
	c.Assert(verifier.Verify(msg, sig), IsNil)
	c.Assert(loaded.PublicData().IDs(), DeepEquals, signer.PublicData().IDs())
}

func (Mldsa65Suite) TestUnmarshalPublicKey_Invalid(c *C) {
	badJSON, err := json.Marshal(true)
	c.Assert(err, IsNil)
	_, err = GetVerifier(&data.PublicKey{
		Type:       data.KeyTypeMLDSA65,
		Scheme:     data.KeySchemeMLDSA65,
		Algorithms: data.HashAlgorithms,
		Value:      badJSON,
	})
	c.Assert(err, ErrorMatches, ".*json: cannot unmarshal.*")

	// Invalid base64.
	badB64, err := json.Marshal(map[string]string{"public": "not!valid!base64"})
	c.Assert(err, IsNil)
	_, err = GetVerifier(&data.PublicKey{
		Type:       data.KeyTypeMLDSA65,
		Scheme:     data.KeySchemeMLDSA65,
		Algorithms: data.HashAlgorithms,
		Value:      badB64,
	})
	c.Assert(err, ErrorMatches, ".*illegal base64 data.*")

	// Wrong public key length.
	shortKey, err := json.Marshal(map[string]string{"public": base64.StdEncoding.EncodeToString([]byte("short"))})
	c.Assert(err, IsNil)
	_, err = GetVerifier(&data.PublicKey{
		Type:       data.KeyTypeMLDSA65,
		Scheme:     data.KeySchemeMLDSA65,
		Algorithms: data.HashAlgorithms,
		Value:      shortKey,
	})
	c.Assert(err, ErrorMatches, ".*unexpected public key length.*")
}

func (Mldsa65Suite) TestUnmarshalPublicKey_TooLongContent(c *C) {
	randomBytes := make([]byte, MaxJSONKeySize)
	_, err := io.ReadFull(rand.Reader, randomBytes)
	c.Assert(err, IsNil)

	tooLongPayload, err := json.Marshal(&mldsa65Verifier{
		PublicKey: randomBytes,
	})
	c.Assert(err, IsNil)

	verifier := NewMldsa65Verifier()
	err = verifier.UnmarshalPublicKey(&data.PublicKey{
		Type:       data.KeyTypeMLDSA65,
		Scheme:     data.KeySchemeMLDSA65,
		Algorithms: data.HashAlgorithms,
		Value:      tooLongPayload,
	})
	c.Assert(errors.Is(err, io.ErrUnexpectedEOF), Equals, true)
}

func (Mldsa65Suite) TestUnmarshalPrivateKey_MismatchedPublic(c *C) {
	signerA, err := GenerateMldsa65Key()
	c.Assert(err, IsNil)
	signerB, err := GenerateMldsa65Key()
	c.Assert(err, IsNil)

	privA, err := signerA.MarshalPrivateKey()
	c.Assert(err, IsNil)
	privB, err := signerB.MarshalPrivateKey()
	c.Assert(err, IsNil)

	var valA, valB Mldsa65PrivateKeyValue
	c.Assert(json.Unmarshal(privA.Value, &valA), IsNil)
	c.Assert(json.Unmarshal(privB.Value, &valB), IsNil)

	valA.Public = valB.Public
	mismatchedBytes, err := json.Marshal(valA)
	c.Assert(err, IsNil)

	privA.Value = mismatchedBytes
	_, err = GetSigner(privA)
	c.Assert(err, ErrorMatches, ".*public and private keys don't match.*")
}

func (Mldsa65Suite) TestUnmarshalPublicKey_FastFuzz(c *C) {
	verifier := NewMldsa65Verifier()
	for i := 0; i < 50; i++ {
		f := fuzz.New()
		var publicData data.PublicKey
		f.Fuzz(&publicData)
		_ = verifier.UnmarshalPublicKey(&publicData)
	}
}
