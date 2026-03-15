package bisign

import (
	"encoding/binary"
	"io"
)

type metadata struct {
	Authority string
	biHeader
	keyHeader
}

type biHeader struct {
	Type     byte
	Version  byte
	Reserved uint16
	Purpose  uint32
}

type keyHeader struct {
	Algorithm uint32
	KeySize   uint32
}

// len(biHeader + keyHeader)
const headersLength = 20

func loadMetadata(in io.Reader) (*metadata, uint32, error) {
	k := &metadata{}

	authority, err := readUntilNullByte(in)
	if err != nil {
		return nil, 0, err
	}
	k.Authority = string(authority)

	var length uint32

	err = binary.Read(in, binary.LittleEndian, &length)
	if err != nil {
		return nil, 0, err
	}

	err = binary.Read(in, binary.LittleEndian, &k.biHeader)
	if err != nil {
		return nil, 0, err
	}

	err = binary.Read(in, binary.LittleEndian, &k.keyHeader)
	if err != nil {
		return nil, 0, err
	}

	return k, length, nil
}

func (m *metadata) Write(out io.Writer, dataSize uint32) error {
	_, err := out.Write([]byte(m.Authority))
	if err != nil {
		return err
	}
	_, err = out.Write([]byte{0})
	if err != nil {
		return err
	}

	err = binary.Write(out, binary.LittleEndian, dataSize+headersLength)
	if err != nil {
		return err
	}

	err = binary.Write(out, binary.LittleEndian, m.biHeader)
	if err != nil {
		return err
	}

	err = binary.Write(out, binary.LittleEndian, m.keyHeader)
	if err != nil {
		return err
	}

	return nil
}
