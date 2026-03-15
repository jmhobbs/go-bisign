package bisign

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
)

type PublicKey struct {
	metadata
	key *rsa.PublicKey
}

func NewPublicKey(in io.Reader) (*PublicKey, error) {
	meta, length, err := loadMetadata(in)
	if err != nil {
		return nil, err
	}

	if meta.Type != TYPE_PUBLIC {
		return nil, fmt.Errorf("not a public key")
	}

	if meta.Algorithm != RSA1_ALGORITHM {
		return nil, fmt.Errorf("unsupported algorithm: 0x%x", meta.Algorithm)
	}

	if meta.Purpose != PURPOSE_RSA_SIGN {
		return nil, fmt.Errorf("unsupported key purpose: 0x%x", meta.Purpose)
	}

	if meta.KeySize/8+headersLength != length {
		return nil, fmt.Errorf("invalid data length: %d", length)
	}

	key, err := readRsaPublicKey(in, meta.KeySize)
	if err != nil {
		return nil, err
	}

	return &PublicKey{
		metadata: *meta,
		key:      key,
	}, nil
}

func (p *PublicKey) Write(out io.Writer) error {
	err := p.metadata.Write(out, uint32((p.KeySize / 8)))
	if err != nil {
		return err
	}

	return writeRsaPublicKey(out, p.key)
}

func (p *PublicKey) Verify(data []byte, signature []byte) error {
	hashed := sha1.Sum(data)
	return rsa.VerifyPKCS1v15(p.key, crypto.SHA1, hashed[:], signature)
}

func readRsaPublicKey(in io.Reader, keySize uint32) (*rsa.PublicKey, error) {
	var E uint32
	err := binary.Read(in, binary.LittleEndian, &E)
	if err != nil {
		return nil, err
	}

	N := make([]byte, keySize/8)
	_, err = in.Read(N)
	if err != nil {
		return nil, err
	}
	N = reverse(N)

	key := rsa.PublicKey{
		E: int(E),
		N: big.NewInt(0),
	}
	key.N.SetBytes(N)

	return &key, nil
}

func writeRsaPublicKey(out io.Writer, key *rsa.PublicKey) error {
	err := binary.Write(out, binary.LittleEndian, uint32(key.E))
	if err != nil {
		return err
	}

	return binary.Write(
		out,
		binary.LittleEndian,
		key.N.FillBytes(make([]byte, key.Size())),
	)
}
