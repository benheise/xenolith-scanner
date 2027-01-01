//go:build !unix

package unpack

import "os"

func owner(os.FileInfo) (uid, gid int) { return 0, 0 }
