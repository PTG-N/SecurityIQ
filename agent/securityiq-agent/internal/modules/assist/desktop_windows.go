//go:build windows

package assist

import (
	"context"
	"fmt"
	"os"
	"sync"
	"syscall"
	"unsafe"
)

// The service runs in session 0, which has no access to the user's desktop.
// winDesktop starts the agent's OWN executable (os.Executable, the signed
// binary) as `<exe> assist-helper` in the active user's session with
// CreateProcessAsUserW on winsta0\default, its stdin and stdout on two
// anonymous pipes (REMOTE-ASSISTANCE.md 8.1). No other program is ever
// started and nothing in the command line comes from the server.

var (
	wtsapi32 = syscall.NewLazyDLL("wtsapi32.dll")
	userenv  = syscall.NewLazyDLL("userenv.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procWTSGetActiveConsoleSessionId = kernel32.NewProc("WTSGetActiveConsoleSessionId")
	procWTSQueryUserToken            = wtsapi32.NewProc("WTSQueryUserToken")
	procWTSEnumerateSessionsW        = wtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSFreeMemory                = wtsapi32.NewProc("WTSFreeMemory")
	procCreateEnvironmentBlock       = userenv.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock      = userenv.NewProc("DestroyEnvironmentBlock")
)

const (
	wtsActive                = 0
	noSession                = 0xFFFFFFFF
	createUnicodeEnvironment = 0x00000400
	createNoWindow           = 0x08000000
	startfUseStdHandles      = 0x00000100
)

type winDesktop struct{}

func platformDesktop() Desktop { return winDesktop{} }

func (winDesktop) Name() string { return "windows-user-session" }

type wtsSessionInfo struct {
	SessionID  uint32
	WinStation *uint16
	State      uint32
}

// userToken returns the primary token of the user at the console, or of
// the first active (Remote Desktop) session when the console shows the
// logon screen. ErrNoUser when nobody is logged on.
func userToken() (syscall.Token, uint32, error) {
	try := func(id uint32) (syscall.Token, bool) {
		var tok syscall.Token
		r, _, _ := procWTSQueryUserToken.Call(uintptr(id), uintptr(unsafe.Pointer(&tok)))
		return tok, r != 0
	}
	if id, _, _ := procWTSGetActiveConsoleSessionId.Call(); uint32(id) != noSession && uint32(id) != 0 {
		if tok, ok := try(uint32(id)); ok {
			return tok, uint32(id), nil
		}
	}
	var info unsafe.Pointer
	var count uint32
	if r, _, err := procWTSEnumerateSessionsW.Call(0, 0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&count))); r == 0 {
		return 0, 0, fmt.Errorf("WTSEnumerateSessionsW: %v", err)
	}
	defer procWTSFreeMemory.Call(uintptr(info))
	sessions := unsafe.Slice((*wtsSessionInfo)(info), count)
	for _, s := range sessions {
		if s.State == wtsActive && s.SessionID != 0 {
			if tok, ok := try(s.SessionID); ok {
				return tok, s.SessionID, nil
			}
		}
	}
	return 0, 0, ErrNoUser
}

type winHelper struct {
	stdin   *os.File
	stdout  *os.File
	process syscall.Handle
	once    sync.Once
}

func (h *winHelper) Read(p []byte) (int, error)  { return h.stdout.Read(p) }
func (h *winHelper) Write(p []byte) (int, error) { return h.stdin.Write(p) }

// Close closes stdin (the helper removes its bar and exits) and kills the
// process if it is still there after 5 s.
func (h *winHelper) Close() error {
	h.once.Do(func() {
		_ = h.stdin.Close()
		if ev, _ := syscall.WaitForSingleObject(h.process, 5000); ev != syscall.WAIT_OBJECT_0 {
			_ = syscall.TerminateProcess(h.process, 1)
		}
		_ = h.stdout.Close()
		_ = syscall.CloseHandle(h.process)
	})
	return nil
}

func inheritablePipe() (r, w syscall.Handle, err error) {
	sa := syscall.SecurityAttributes{InheritHandle: 1}
	sa.Length = uint32(unsafe.Sizeof(sa))
	err = syscall.CreatePipe(&r, &w, &sa, 0)
	return
}

func (winDesktop) Open(context.Context) (HelperConn, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	tok, sessionID, err := userToken()
	if err != nil {
		return nil, err
	}
	defer tok.Close()

	var env unsafe.Pointer
	if r, _, _ := procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&env)), uintptr(tok), 0); r == 0 {
		env = nil
	} else {
		defer procDestroyEnvironmentBlock.Call(uintptr(env))
	}

	exe16, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	cmdline, _ := syscall.UTF16PtrFromString(syscall.EscapeArg(exe) + " assist-helper")
	desktop, _ := syscall.UTF16PtrFromString(`winsta0\default`)

	// The same lock os/exec takes: no other goroutine creates a process
	// while our inheritable pipe ends exist.
	syscall.ForkLock.Lock()
	inR, inW, err := inheritablePipe()
	if err != nil {
		syscall.ForkLock.Unlock()
		return nil, err
	}
	outR, outW, err := inheritablePipe()
	if err != nil {
		syscall.CloseHandle(inR)
		syscall.CloseHandle(inW)
		syscall.ForkLock.Unlock()
		return nil, err
	}
	// Our ends must not be inherited.
	_ = syscall.SetHandleInformation(inW, syscall.HANDLE_FLAG_INHERIT, 0)
	_ = syscall.SetHandleInformation(outR, syscall.HANDLE_FLAG_INHERIT, 0)
	si := syscall.StartupInfo{Desktop: desktop, Flags: startfUseStdHandles, StdInput: inR, StdOutput: outW, StdErr: outW}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	flags := uint32(createNoWindow)
	var envp *uint16
	if env != nil {
		flags |= createUnicodeEnvironment
		envp = (*uint16)(env)
	}
	err = syscall.CreateProcessAsUser(tok, exe16, cmdline, nil, nil, true, flags, envp, nil, &si, &pi)
	syscall.CloseHandle(inR)
	syscall.CloseHandle(outW)
	syscall.ForkLock.Unlock()
	if err != nil {
		syscall.CloseHandle(inW)
		syscall.CloseHandle(outR)
		return nil, fmt.Errorf("start the helper in session %d: %w", sessionID, err)
	}
	_ = syscall.CloseHandle(pi.Thread)
	h := &winHelper{stdin: os.NewFile(uintptr(inW), "assist-helper-stdin"), stdout: os.NewFile(uintptr(outR), "assist-helper-stdout"),
		process: pi.Process}
	return h, nil
}
