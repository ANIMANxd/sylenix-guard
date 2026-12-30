// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
)

// Local link only. The operator reviews and enables the plugin in OpenClaw.
// No host settings, credentials or install grants are written by this adapter.
func clawFiles(bin, id string) map[string]string {
	exe, _ := json.Marshal(bin)
	return map[string]string{
		"instance":             id,
		"package.json":         `{"name":"sylenix-guard","version":"0.4.0","type":"module","openclaw":{"extensions":["./index.js"]}}`,
		"openclaw.plugin.json": `{"id":"sylenix-guard","name":"Sylenix Guard","configSchema":{"type":"object","additionalProperties":false,"properties":{}}}`,
		"index.js": `// SPDX-License-Identifier: Apache-2.0
import {spawnSync} from 'node:child_process';
export default {
 id:'sylenix-guard', name:'Sylenix Guard',
 register(api){
  api.on('before_tool_call',(event,ctx)=>{
   const deny={block:true,blockReason:'Guard unavailable or invalid response'};
   try{
    const input=JSON.stringify({hook_event_name:'before_tool_call',tool_name:event.toolName,
     tool_input:event.params,session_id:ctx?.sessionKey??ctx?.sessionId});
    if(Buffer.byteLength(input)>1048576)return deny;
    const r=spawnSync(` + string(exe) + `,['native-hook','openclaw','` + id + `'],
     {input,encoding:'utf8',windowsHide:true,timeout:4000,maxBuffer:16384,shell:false});
    if(r.error||r.status!==0)return deny;
    const decision=JSON.parse(r.stdout);
    if(decision.block===false)return;
    if(decision.block===true&&typeof decision.blockReason==='string')return {block:true,blockReason:decision.blockReason};
   }catch{}
   return deny;
  });
 }
};
`,
	}
}

func clawPreview(home, bin, instance string) (nativeEdit, bool) {
	parent := filepath.Join(home, ".openclaw")
	if st, err := os.Lstat(parent); err != nil || !st.IsDir() || !filepath.IsAbs(bin) {
		return nativeEdit{}, false
	}
	dir := filepath.Join(parent, "sylenix-guard-plugin")
	e := nativeEdit{path: dir}
	st, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		e.route.Action = "connect"
	} else {
		if err != nil || !st.IsDir() {
			return e, false
		}
		raw, _, err := clientRead(filepath.Join(dir, "instance"))
		if err != nil || !nativeID.Match(raw) {
			return e, false
		}
		instance = string(raw)
		files := clawFiles(bin, instance)
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != len(files) {
			return e, false
		}
		for name, want := range files {
			got, _, err := clientRead(filepath.Join(dir, name))
			if err != nil || !bytes.Equal(got, []byte(want)) {
				return e, false
			}
		}
		e.route.Action = "disconnect"
		e.route.Audit = nativeName("openclaw", instance)
	}
	if !nativeID.MatchString(instance) {
		return e, false
	}
	e.next = []byte(instance)
	e.route.Pin = policyFingerprint([]byte(dir + "\x00" + bin + "\x00" + instance + "\x00" + e.route.Action))
	return e, true
}

func applyClaw(e nativeEdit, bin string) bool {
	files := clawFiles(bin, string(e.next))
	if e.route.Action == "disconnect" {
		_, v := readPermissions(e.route.Audit)
		if v != "missing" && !savePermissions(e.route.Audit, v, nativePermissions{}) {
			return false
		}
		for _, name := range []string{"index.js", "openclaw.plugin.json", "package.json", "instance"} {
			if os.Remove(filepath.Join(e.path, name)) != nil {
				return false
			}
		}
		return os.Remove(e.path) == nil
	}
	if os.Mkdir(e.path, 0700) != nil {
		return false
	}
	var created []string
	for name, content := range files {
		path := filepath.Join(e.path, name)
		if !saveNative(path, []byte(content)) {
			for _, p := range created {
				os.Remove(p)
			}
			os.Remove(e.path)
			return false
		}
		created = append(created, path)
	}
	return true
}
