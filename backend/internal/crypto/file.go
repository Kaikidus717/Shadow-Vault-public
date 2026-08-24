package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"shadow-vault/backend/internal/core/security"
)

// DeriveKey derives a 32-byte key from a secret and salt using Argon2id.
func DeriveKey(secret string, salt []byte) []byte {
	// Params: Time=1, Memory=32MB, Threads=4, KeyLen=32
	return argon2.IDKey([]byte(secret), salt, 1, 32*1024, 4, 32)
}

// Encrypt encrypts data using AES-GCM.
func Encrypt(plaintext []byte, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt decrypts data using AES-GCM.
func Decrypt(ciphertext []byte, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// Chunk-based streaming encryption constants
const (
	// ChunkSize is the size of each encrypted chunk (64KB)
	// Smaller chunks = lower memory usage, more overhead
	// Larger chunks = higher memory usage, less overhead
	ChunkSize = 64 * 1024 // 64KB chunks

	// ChunkHeaderSize is the size of the chunk header (nonce + length)
	// 12 bytes nonce + 4 bytes length = 16 bytes
	ChunkHeaderSize = 16

	// MaxFileSize is the maximum file size allowed (150GB)
	MaxFileSize int64 = 150 * 1024 * 1024 * 1024
)

// FileHeader contains metadata for the encrypted file
type FileHeader struct {
	Version  uint8   // Encryption version
	Reserved [7]byte // Reserved for future use
}

// EncryptStream encrypts an io.Reader to an io.Writer using chunk-based AES-GCM.
// This approach uses constant memory regardless of file size.
func EncryptStream(r io.Reader, w io.Writer, key []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonceSize := gcm.NonceSize()

	// Write file header (version 1)
	header := FileHeader{
		Version:  1,
		Reserved: [7]byte{},
	}
	if _, err := w.Write([]byte{header.Version}); err != nil {
		return err
	}
	if _, err := w.Write(header.Reserved[:]); err != nil {
		return err
	}

	// Process file in chunks
	chunk := make([]byte, ChunkSize)
	totalBytes := int64(0)
	chunkCount := uint64(0) // 0-based counter must match decrypt side

	for {
		n, err := io.ReadFull(r, chunk)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}

		if n == 0 {
			break
		}

		totalBytes += int64(n)
		if totalBytes > MaxFileSize {
			return errors.New("file exceeds maximum allowed size")
		}

		// Generate a fresh nonce for each chunk (critical for AES-GCM security)
		nonce := make([]byte, nonceSize)
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return fmt.Errorf("failed to generate nonce: %w", err)
		}

		// Generate AAD (Additional Authenticated Data) for chunk reordering protection
		// We use the 0-based chunk index to tie the chunk to its position in the file.
		// This MUST match the chunkCount counter in DecryptStream.
		aad := make([]byte, 8)
		binary.BigEndian.PutUint64(aad, chunkCount)

		// Encrypt the chunk data with AAD for reordering protection
		ciphertext := gcm.Seal(nil, nonce, chunk[:n], aad)

		// Write chunk header: nonce (12 bytes) + length (4 bytes)
		if _, err := w.Write(nonce); err != nil {
			return err
		}

		// Write chunk length as 4-byte big-endian
		lengthBuf := make([]byte, 4)
		binary.BigEndian.PutUint32(lengthBuf, uint32(len(ciphertext)))
		if _, err := w.Write(lengthBuf); err != nil {
			return err
		}

		// Write encrypted chunk
		if _, err := w.Write(ciphertext); err != nil {
			return err
		}

		chunkCount++

		// If we read less than a full chunk, this is the last chunk
		if n < ChunkSize {
			break
		}
	}

	return nil
}

// DecryptStream decrypts an io.Reader to an io.Writer using chunk-based AES-GCM.
func DecryptStream(r io.Reader, w io.Writer, key []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonceSize := gcm.NonceSize()

	// Read file header
	headerBuf := make([]byte, 8)
	if _, err := io.ReadFull(r, headerBuf); err != nil {
		return errors.New("invalid encrypted file: missing header")
	}

	version := headerBuf[0]
	if version != 1 {
		return errors.New("unsupported encryption version")
	}

	// Process chunks
	chunkCount := int64(0)
	for {
		// Read chunk header: nonce (12 bytes) + length (4 bytes)
		header := make([]byte, nonceSize+4)
		if _, err := io.ReadFull(r, header); err != nil {
			if err == io.EOF {
				break // End of file
			}
			return errors.New("invalid encrypted file: missing chunk header")
		}

		nonce := header[:nonceSize]
		chunkLen := binary.BigEndian.Uint32(header[nonceSize:])

		// Sanity check chunk length
		if chunkLen > uint32(ChunkSize+16+16) { // ChunkSize + GCM tag + some margin
			return errors.New("invalid encrypted file: chunk too large")
		}

		// Read encrypted chunk
		ciphertext := make([]byte, chunkLen)
		if _, err := io.ReadFull(r, ciphertext); err != nil {
			return errors.New("invalid encrypted file: missing chunk data")
		}

		// Verify chunk reordering protection (AAD)
		aad := make([]byte, 8)
		binary.BigEndian.PutUint64(aad, uint64(chunkCount))

		// Decrypt chunk with AAD verification
		plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			return errors.New("decryption failed: invalid chunk (corrupted or reordered)")
		}

		chunkCount++

		// Write decrypted data
		if _, err := w.Write(plaintext); err != nil {
			return err
		}
	}

	return nil
}

// HashFilename generates a deterministic but obfuscated filename.
func HashFilename(filename string, key []byte) string {
	h := sha256.New()
	h.Write(key)
	h.Write([]byte(filename))
	return hex.EncodeToString(h.Sum(nil))
}

// EncrowMasterKey encrypts the master key with an emergency password.
func EscrowMasterKey(masterKey []byte, password string, globalSalt []byte) (string, error) {
	// Derive a 32-byte key from the password for escrow
	escrowKey := argon2.IDKey([]byte(password), globalSalt, 1, 32*1024, 4, 32)
	defer security.SecureZero(escrowKey)

	cipherBytes, err := Encrypt(masterKey, escrowKey)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(cipherBytes), nil
}

// DecryptEscrowedKey decrypts the escrowed master key with the provided password.
func DecryptEscrowedKey(escrowHex string, password string, globalSalt []byte) ([]byte, error) {
	escrowBytes, err := hex.DecodeString(escrowHex)
	if err != nil {
		return nil, err
	}

	escrowKey := argon2.IDKey([]byte(password), globalSalt, 1, 32*1024, 4, 32)
	defer security.SecureZero(escrowKey)

	return Decrypt(escrowBytes, escrowKey)
}
