package bisign

import "io"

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
