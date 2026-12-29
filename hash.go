// package hq
package hq

// import
import (
	"crypto/sha256"
	sha30 "crypto/sha3"
	"crypto/sha512"
	"hash"
	"io"
	"os"

	// waiting for upstream fix for hash.Hash interface
	// blake3f "github.com/zeebo/blake3"

	blake3f "paepcke.de/hq/blake3"
)

const _hashBlockSize = 1024 * 32

// hashPadded preserves the legacy block-padded hashing format.
func hashPadded(h hash.Hash, r io.Reader) {
	block := make([]byte, _hashBlockSize)
	for {
		l, _ := r.Read(block)
		h.Write(block)
		if l < _hashBlockSize {
			break
		}
	}
}

// message -> sphincs msg input hash
func getMSGHash(filename string) [HashSize]byte {
	file, err := os.Open(filename)
	if err != nil {
		errExit("unable to read file [" + filename + "]")
	}
	defer file.Close()
	h := blake3New512()
	hashPadded(h, file)
	return setByte64(h.Sum(nil))
}

// hashFile256 hashes with the legacy format; broken symlinks return nil,true.
func hashFile256(filename string) ([]byte, bool) {
	file, err := os.Open(filename)
	if err != nil {
		if isBrokenSymlink(filename) {
			return nil, true
		}
		errExit("unable to read file [" + filename + "] [" + err.Error() + "]")
	}
	defer file.Close()
	h := blake3New256()
	hashPadded(h, file)
	return h.Sum(nil), false
}

// blake3New256 wrapper
func blake3New256() hash.Hash {
	return blake3f.New()
}

// blake3New512 wrapper
func blake3New512() hash.Hash {
	return blake3f.New512()
}

// blake3fix fixed [64]byte return
func blake3fix(in []byte) [HashSize]byte {
	return blake3f.Sum512(in)
}

// sha3fix fixed [64]byte return
func sha3fix(in []byte) [HashSize]byte {
	return sha30.Sum512(in)
}

// generic simple sha512/sha3-512 sandwich wrap
func hashWrap512(in []byte) [HashSize]byte {
	h := sha512.Sum512(in)
	return sha30.Sum512(h[:])
}

// generic simple sha512/sha3-256 sandwich wrap slice
func hashWrap256S(in []byte) []byte {
	h := sha512.Sum512(in)
	hsum := sha30.Sum256(h[:])
	return hsum[:]
}

// preconfigured simplified api compatible/exchangeable[input/output] functions (alphabetical)
func sha2(message []byte) []byte   { return sha2E(message, nil, 512) }
func sha3(message []byte) []byte   { return sha3E(message, nil, 512) }
func blake3(message []byte) []byte { return blake3E(message, nil, 512) }

//
// [E]xtended interfaces
// including hmac/kmac and standard fixed size & interface definition
//

func sha2E(message, kmac []byte, size int) []byte {
	data := kmac
	data = append(data, message...)
	switch size {
	case 224:
		t := sha256.Sum224(data)
		return t[:]
	case 256:
		t := sha256.Sum256(data)
		return t[:]
	case 512:
		t := sha512.Sum512(data)
		return t[:]
	case 5224:
		t := sha512.Sum512_224(data)
		return t[:]
	case 5256:
		t := sha512.Sum512_256(data)
		return t[:]
	}
	panic("HASH SIZE ERROR [sha2]")
}

func sha3E(message, kmac []byte, size int) []byte {
	data := kmac
	data = append(data, message...)
	switch size {
	case 224:
		t := sha30.Sum224(data)
		return t[:]
	case 256:
		t := sha30.Sum256(data)
		return t[:]
	case 512:
		t := sha30.Sum512(data)
		return t[:]
	}
	panic("HASH ERROR [Sha3]")
}

func blake3E(message, kmac []byte, size int) []byte {
	data := kmac
	data = append(data, message...)
	switch size {
	case 256:
		t := blake3f.Sum256(data)
		return t[:]
	case 512:
		t := blake3f.Sum512(data)
		return t[:]
	}
	panic("HASH ERROR [Blake3]")
}
