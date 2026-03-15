package bisign

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
)

type PrivateKey struct {
	metadata
	key *rsa.PrivateKey
}

func GeneratePrivateKey(authority string, keySizeBits int) (*PrivateKey, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, keySizeBits)
	if err != nil {
		return nil, err
	}

	return &PrivateKey{
		metadata: metadata{
			Authority: authority,
			biHeader: biHeader{
				Type:     TYPE_PRIVATE,
				Version:  2,
				Reserved: 0,
				Purpose:  PURPOSE_RSA_SIGN,
			},
			keyHeader: keyHeader{
				Algorithm: RSA2_ALGORITHM,
				KeySize:   uint32(keySizeBits),
			},
		},
		key: privateKey,
	}, nil
}

func NewPrivateKey(in io.Reader) (*PrivateKey, error) {
	meta, length, err := loadMetadata(in)
	if err != nil {
		return nil, err
	}

	if meta.Type != TYPE_PRIVATE {
		return nil, fmt.Errorf("not a private key")
	}

	if meta.Algorithm != RSA2_ALGORITHM {
		return nil, fmt.Errorf("unsupported algorithm: 0x%x", meta.Algorithm)
	}

	if meta.Purpose != PURPOSE_RSA_SIGN {
		return nil, fmt.Errorf("unsupported key purpose: 0x%x", meta.Purpose)
	}

	keySizeBytes := uint32(meta.KeySize / 8)

	if keySizeBytes*4+(keySizeBytes/2)+headersLength != length {
		return nil, fmt.Errorf("invalid data length: %d", length)
	}

	pk := &PrivateKey{
		metadata: *meta,
	}

	publicKey, err := readRsaPublicKey(in, meta.KeySize)
	if err != nil {
		return nil, err
	}

	P := make([]byte, keySizeBytes/2)
	_, err = in.Read(P)
	if err != nil {
		return nil, err
	}
	P = reverse(P)

	Q := make([]byte, keySizeBytes/2)
	_, err = in.Read(Q)
	if err != nil {
		return nil, err
	}
	Q = reverse(Q)

	Dp := make([]byte, keySizeBytes/2)
	_, err = in.Read(Dp)
	if err != nil {
		return nil, err
	}
	Dp = reverse(Dp)

	Dq := make([]byte, keySizeBytes/2)
	_, err = in.Read(Dq)
	if err != nil {
		return nil, err
	}
	Dq = reverse(Dq)

	Qinv := make([]byte, keySizeBytes/2)
	_, err = in.Read(Qinv)
	if err != nil {
		return nil, err
	}
	Qinv = reverse(Qinv)

	D := make([]byte, keySizeBytes)
	_, err = in.Read(D)
	if err != nil {
		return nil, err
	}
	D = reverse(D)

	pk.key = &rsa.PrivateKey{
		PublicKey: *publicKey,
		D:         big.NewInt(0),
		Primes: []*big.Int{
			big.NewInt(0),
			big.NewInt(0),
		},
		Precomputed: rsa.PrecomputedValues{
			Dp:   big.NewInt(0),
			Dq:   big.NewInt(0),
			Qinv: big.NewInt(0),
		},
	}

	pk.key.D.SetBytes(D)

	pk.key.Primes[0].SetBytes(P)
	pk.key.Primes[1].SetBytes(Q)

	pk.key.Precomputed.Dp.SetBytes(Dp)
	pk.key.Precomputed.Dq.SetBytes(Dq)
	pk.key.Precomputed.Qinv.SetBytes(Qinv)

	err = pk.key.Validate()
	if err != nil {
		return nil, err
	}

	return pk, nil
}

func (p *PrivateKey) Write(out io.Writer) error {
	keySizeBytes := uint32(p.KeySize / 8)

	err := p.metadata.Write(out, keySizeBytes*4+(keySizeBytes/2))
	if err != nil {
		return err
	}

	err = writeRsaPublicKey(out, &p.key.PublicKey)
	if err != nil {
		return err
	}

	err = binary.Write(
		out,
		binary.LittleEndian,
		p.key.Primes[0].FillBytes(make([]byte, keySizeBytes/2)),
	)
	if err != nil {
		return err
	}

	err = binary.Write(
		out,
		binary.LittleEndian,
		p.key.Primes[1].FillBytes(make([]byte, keySizeBytes/2)),
	)
	if err != nil {
		return err
	}

	err = binary.Write(
		out,
		binary.LittleEndian,
		p.key.Precomputed.Dp.FillBytes(make([]byte, keySizeBytes/2)),
	)
	if err != nil {
		return err
	}

	err = binary.Write(
		out,
		binary.LittleEndian,
		p.key.Precomputed.Dq.FillBytes(make([]byte, keySizeBytes/2)),
	)
	if err != nil {
		return err
	}

	err = binary.Write(
		out,
		binary.LittleEndian,
		p.key.Precomputed.Qinv.FillBytes(make([]byte, keySizeBytes/2)),
	)
	if err != nil {
		return err
	}

	err = binary.Write(
		out,
		binary.LittleEndian,
		p.key.D.FillBytes(make([]byte, keySizeBytes)),
	)
	if err != nil {
		return err
	}
	return nil
}

func (p *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{
		metadata: metadata{
			Authority: p.Authority,
			biHeader: biHeader{
				Type:     TYPE_PUBLIC,
				Version:  2,
				Reserved: 0,
				Purpose:  PURPOSE_RSA_SIGN,
			},
			keyHeader: keyHeader{
				Algorithm: RSA1_ALGORITHM,
				KeySize:   uint32(p.key.PublicKey.Size() * 8),
			},
		},
		key: &p.key.PublicKey,
	}
}

func (p *PrivateKey) Sign(data []byte) ([]byte, error) {
	hashed := sha1.Sum(data)
	return rsa.SignPKCS1v15(nil, p.key, crypto.SHA1, hashed[:])
}
