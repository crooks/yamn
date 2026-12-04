package crandom

import (
	urand "crypto/rand"
	"encoding/binary"
	"fmt"
	"math/rand"
)

// The following section defines crypto/rand as a source for functions in
// math/rand.  This means we can use many of the math/rand functions with
// a cryptographically random source.

// cryptoRandSource is an empty struct for creating a new random source in the
// rand package.
type cryptoRandSource struct{}

// newCryptoRandSource returns a new instance of cryptoRandSource.
func newCryptoRandSource() cryptoRandSource {
	return cryptoRandSource{}
}

func (cryptoRandSource) Int63() int64 {
	var b [8]byte
	if _, err := urand.Read(b[:]); err != nil {
		panic(err)
	}
	return int64(binary.LittleEndian.Uint64(b[:]) & (1<<63 - 1))
}

func (cryptoRandSource) Seed(_ int64) {}

// And so ends the random magic section

// Randbytes returns n Bytes of random data
func Randbytes(n int) (b []byte) {
	b = make([]byte, n)
	read, err := urand.Read(b)
	if err != nil {
		panic(err)
	}
	if read != n {
		err = fmt.Errorf(
			"Insufficient entropy.  Wanted=%d, Got=%d",
			n,
			read,
		)
		panic(err)
	}
	return
}

// Dice returns a random integer of range 0-255
func Dice() int {
	var b [1]byte
	if _, err := urand.Read(b[:]); err != nil {
		panic(err)
	}
	return int(b[0])
}

// RandomInt returns an integer between 0 and max
func RandomInt(max int) int {
	r := rand.New(newCryptoRandSource())
	return r.Intn(max)
}

// RandInts returns a randomly ordered slice of ints
func RandInts(n int) (m []int) {
	r := rand.New(newCryptoRandSource())
	m = make([]int, n)
	var j int
	for i := 0; i < n; i++ {
		// Inside-out Fisher-Yates: j must be in the range [0, i]
		j = r.Intn(i + 1)
		m[i] = m[j]
		m[j] = i
	}
	return
}

// Shuffle performs an inline Fisher-Yates Shuffle of a string slice
func Shuffle(slice []string) {
	// Swapping each element with any random position (the naive shuffle)
	// produces a biased permutation.  Fisher-Yates swaps with a position in
	// [0, i] only.
	r := rand.New(newCryptoRandSource())
	for i := len(slice) - 1; i > 0; i-- {
		j := r.Intn(i + 1)
		slice[i], slice[j] = slice[j], slice[i]
	}
}
