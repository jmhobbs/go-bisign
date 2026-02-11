package bisign

import (
	"bytes"
	"crypto/rsa"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
)

type PublicKey struct {
	Authority string
	Length    uint32
	key       *rsa.PublicKey
}

// string  - Authority
// 1 byte  - Key Type
// 1 byte  - Version
// 2 bytes - Reserved
// 4 bytes - Purpose
// 4 bytes - Algorithm
// 4 bytes - Key Length
// 4 bytes - RSA Exponent
// N bytes - RSA Modulus

func LoadPublicKey(in io.Reader) (*PublicKey, error) {
	pk := &PublicKey{}

	authority, err := readUntilNullByte(in)
	if err != nil {
		return nil, err
	}
	pk.Authority = string(authority)

	var header struct {
		Length   uint32
		Type     byte
		Version  byte
		Reserved uint16
		Purpose  uint32
	}

	err = binary.Read(in, binary.LittleEndian, &header)
	if err != nil {
		return nil, err
	}

	if header.Type != TYPE_PUBLIC {
		return nil, fmt.Errorf("not a public key")
	}

	var keyHeader struct {
		Algorithm [4]byte
		KeyLength uint32
	}

	err = binary.Read(in, binary.LittleEndian, &keyHeader)
	if err != nil {
		return nil, err
	}

	if !bytes.Equal(keyHeader.Algorithm[:], RSA1_ALGORITHM) {
		return nil, fmt.Errorf("unsupported algorithm: 0x%x", keyHeader.Algorithm)
	}
	pk.Length = keyHeader.KeyLength

	exponent := make([]byte, 4)
	_, err = in.Read(exponent)
	if err != nil {
		return nil, err
	}

	modulus := make([]byte, keyHeader.KeyLength/8)
	_, err = in.Read(modulus)
	if err != nil {
		return nil, err
	}

	pk.key = &rsa.PublicKey{
		E: int(binary.LittleEndian.Uint32(exponent)),
		N: big.NewInt(0),
	}
	pk.key.N.SetBytes(modulus)

	return pk, nil
}
