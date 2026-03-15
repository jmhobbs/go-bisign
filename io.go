package bisign

import (
	"encoding/binary"
	"io"
)

func readUntilNullByte(in io.Reader) ([]byte, error) {
	var err error
	out := []byte{}
	buf := make([]byte, 1)
	for {
		_, err = in.Read(buf)
		if err != nil {
			return nil, err
		}
		if buf[0] == 0 {
			break
		}
		out = append(out, buf[0])
	}
	return out, nil
}

func readBlob(in io.Reader) ([]byte, error) {
	var length uint32
	err := binary.Read(in, binary.LittleEndian, &length)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, length)
	_, err = in.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf, nil
}

func writeBlob(out io.Writer, data []byte) error {
	err := binary.Write(out, binary.LittleEndian, uint32(len(data)))
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	return err
}

func reverse(buf []byte) []byte {
	out := make([]byte, len(buf))
	for i := range len(buf) {
		out[i] = buf[len(buf)-1-i]
	}
	return out
}
