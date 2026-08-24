package security

import (
	"crypto/rand"
	"io/fs"
	"os"
	"path/filepath"
)

// SecureDeleteFile overwrites the file with random data before removing it.
// Performs a 3-pass overwrite (Random, Zeros, Random) for secure deletion.
//
// SECURITY ADVISORY: On SSDs/NVMe drives with Flash Translation Layers (FTL),
// overwriting a file does NOT guarantee the physical deletion of the original data blocks
// due to wear leveling. For absolute confidentiality on modern flash storage,
// the host system MUST use full-disk or partition-level encryption (e.g. LUKS).
func SecureDeleteFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	// Open file for writing
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}

	size := info.Size()

	// 3-pass overwrite for secure deletion
	// Pass 1: Random data
	if err := overwrite(f, size, true); err != nil {
		_ = f.Close()
		return err
	}
	// Pass 2: Zeros
	if err := overwrite(f, size, false); err != nil {
		_ = f.Close()
		return err
	}
	// Pass 3: Random data again
	if err := overwrite(f, size, true); err != nil {
		_ = f.Close()
		return err
	}

	_ = f.Sync()
	_ = f.Close()

	return os.Remove(path)
}

// SecureDeleteDir walks the directory and securely deletes every file.
func SecureDeleteDir(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return SecureDeleteFile(path)
		}
		return nil
	})
}

func overwrite(f *os.File, size int64, random bool) error {
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}

	bufSize := 4096
	buf := make([]byte, bufSize)
	cycles := int(size / int64(bufSize))
	if size%int64(bufSize) != 0 {
		cycles++
	}

	for i := 0; i < cycles; i++ {
		writeLen := bufSize
		if int64(i*bufSize)+int64(bufSize) > size {
			writeLen = int(size - int64(i*bufSize))
		}

		if random {
			_, _ = rand.Read(buf[:writeLen])
		} else {
			for j := 0; j < writeLen; j++ {
				buf[j] = 0
			}
		}
		if _, err := f.Write(buf[:writeLen]); err != nil {
			return err
		}
	}
	return nil
}
