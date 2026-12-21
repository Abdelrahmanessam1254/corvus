package gateway

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The Lua engine of the embedded Valkey is a separate module in Alpine (valkey-lua):
// without --loadmodule every EVAL fails and no access queue queues (1.10.12 to 1.12.0).
// It is loaded when the file exists and left out when it does not (Lua built in).
func TestRedisArgsLuaModule(t *testing.T) {
	dir := t.TempDir()
	mod := filepath.Join(dir, "lua.so")
	if err := os.WriteFile(mod, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	with := func(module string) *Redis {
		return &Redis{Port: "6379", ACLFile: "/a/users.acl", Dir: "/d", MaxMemory: "64mb", LuaModule: module}
	}

	a := with(mod).args()
	if n := len(a); n < 2 || a[n-2] != "--loadmodule" || a[n-1] != mod {
		t.Fatalf("module present: args must end with --loadmodule %s: %v", mod, a)
	}
	// everything before it is what a server without the module gets
	if plain := with("").args(); !slices.Equal(a[:len(a)-2], plain) {
		t.Fatalf("other arguments changed:\n%v\n%v", a, plain)
	}

	for name, path := range map[string]string{
		"not set":     "",
		"missing":     filepath.Join(dir, "absent.so"),
		"a directory": dir,
	} {
		if a := with(path).args(); slices.Contains(a, "--loadmodule") {
			t.Errorf("%s: --loadmodule passed: %v", name, a)
		}
	}
}
