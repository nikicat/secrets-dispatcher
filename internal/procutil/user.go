package procutil

import "strconv"

// The id of a user on this machine, as the kernel reports it.
type UID uint32

func (u UID) String() string { return strconv.FormatUint(uint64(u), 10) }
