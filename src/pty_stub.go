//go:build !linux

package main

import (
	"errors"
	"os"
)

type Winsize struct {
	Rows   uint16
	Cols   uint16
	Xpixel uint16
	Ypixel uint16
}

var errNoPTY = errors.New("PTY is only available on Linux")

func openPTY() (*os.File, *os.File, error) { return nil, nil, errNoPTY }

func setPTYSize(*os.File, *Winsize) error { return errNoPTY }
