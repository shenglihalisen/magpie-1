package frptunnel

import _ "embed"

// The embedded frpc binaries. The real official frp release is dropped into
// bin/ at build time (see README); these variables keep the plugin
// compiling without it (the self-check reports a missing binary).
//
//go:embed bin/frpc_linux_arm64
var frpcLinuxArm64 []byte

//go:embed bin/frpc_linux_amd64
var frpcLinuxAmd64 []byte

//go:embed bin/frpc_windows_amd64.exe
var frpcWindowsAmd64 []byte
