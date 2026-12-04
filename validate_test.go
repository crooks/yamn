package main

import (
	"encoding/binary"
	"testing"
)

// TestFinalValidate ensures attacker-controlled Final slot fields are rejected
// before they can be used to index slices.
func TestFinalValidate(t *testing.T) {
	encode := func(chunkNum, numChunks uint8, bodyLen uint32) []byte {
		b := make([]byte, encDataBytes)
		b[16] = chunkNum
		b[17] = numChunks
		binary.LittleEndian.PutUint32(b[34:38], bodyLen)
		return b
	}
	tests := []struct {
		name      string
		chunkNum  uint8
		numChunks uint8
		bodyLen   uint32
		wantErr   bool
	}{
		{"valid single", 1, 1, 100, false},
		{"valid max body", 2, 3, bodyBytes, false},
		{"body too long", 1, 1, bodyBytes + 1, true},
		{"body huge", 1, 1, 0xffffffff, true},
		{"zero chunks", 0, 0, 100, true},
		{"chunk zero", 0, 2, 100, true},
		{"chunk exceeds count", 3, 2, 100, true},
	}
	for _, tc := range tests {
		f := decodeFinal(encode(tc.chunkNum, tc.numChunks, tc.bodyLen))
		err := f.validate()
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: validate() err=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}
