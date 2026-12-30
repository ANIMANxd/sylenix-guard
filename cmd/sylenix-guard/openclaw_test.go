// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestOpenClawPlugin(t *testing.T) {
	home := nativeHome(t)
	if err := os.Mkdir(filepath.Join(home, ".openclaw"), 0700); err != nil {
		t.Fatal(err)
	}
	c := &localConsole{binary: filepath.Join(home, "absent guard")}
	scan := func() nativeRoute {
		b, err := c.previewIntegration(home, "openclaw")
		var data clientPreview
		if err != nil || json.Unmarshal(b, &data) != nil {
			t.Fatal("preview")
		}
		return data.Native
	}
	r := scan()
	if r.Action != "connect" || !c.applyIntegration(home, r.Pin) || c.applyIntegration(home, r.Pin) {
		t.Fatal("installation")
	}
	dir := filepath.Join(home, ".openclaw", "sylenix-guard-plugin")
	if node, e := exec.LookPath("node"); e == nil {
		cmd := exec.Command(node, "--input-type=module", "-e", `import plugin from './index.js';let hook;plugin.register({on:(event,fn)=>{if(event==='before_tool_call')hook=fn}});if(!hook({toolName:'exec',params:{}},{}).block)process.exit(1)`)
		cmd.Dir = dir
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatal(e, string(out))
		}
	}
	undo := scan()
	extra := filepath.Join(dir, "keep.txt")
	if os.WriteFile(extra, []byte("keep"), 0600) != nil || c.applyIntegration(home, undo.Pin) || scan().Action != "" {
		t.Fatal("modified directory")
	}
	if os.Remove(extra) != nil || !c.applyIntegration(home, scan().Pin) {
		t.Fatal("disconnect")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("directory remains")
	}
}
