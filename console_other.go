//go:build !windows

package main

import "syscall"

func enableUTF8Console() {}

func enableANSI() bool { return false }

func procAttr() *syscall.SysProcAttr { return nil }
