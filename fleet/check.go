package fleet

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// identityKeys are per-node identity, never fleet state, so they are not compared.
var identityKeys = map[string]bool{"session": true}

// Drift lists every JSON path where a live exit config differs from the config the fleet generates for that node.
// An empty result means no drift. Identity (the session) is the only thing excluded.
func (f *Fleet) Drift(name string, live []byte) ([]string, error) {
	n, ok := f.Node(name)
	if !ok {
		return nil, fmt.Errorf("fleet: no node %q", name)
	}
	var liveMap map[string]any
	if err := json.Unmarshal(live, &liveMap); err != nil {
		return nil, fmt.Errorf("live config: %w", err)
	}
	session, _ := liveMap["session"].(string)
	want, err := f.RenderExit(n.Name, Identity{Session: session})
	if err != nil {
		return nil, err
	}
	var wantMap map[string]any
	if err := json.Unmarshal(want, &wantMap); err != nil {
		return nil, err
	}
	var out []string
	diff("", wantMap, liveMap, &out)
	sort.Strings(out)
	return out, nil
}

// ClientDrift lists the fleet-owned client keys whose value in a live client config differs from the fleet.
// Machine-local client settings are not examined.
func (f *Fleet) ClientDrift(live []byte) ([]string, error) {
	var liveMap map[string]any
	if err := json.Unmarshal(live, &liveMap); err != nil {
		return nil, fmt.Errorf("live client config: %w", err)
	}
	owned, err := f.ClientOwned()
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(owned)
	var wantMap map[string]any
	_ = json.Unmarshal(raw, &wantMap)
	var out []string
	for k, want := range wantMap {
		diff(k, want, liveMap[k], &out)
	}
	sort.Strings(out)
	return out, nil
}

func diff(path string, want, got any, out *[]string) {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			*out = append(*out, path+": want an object, live has "+describe(got))
			return
		}
		keys := map[string]bool{}
		for k := range w {
			keys[k] = true
		}
		for k := range g {
			keys[k] = true
		}
		for k := range keys {
			if path == "" && identityKeys[k] {
				continue
			}
			sub := k
			if path != "" {
				sub = path + "." + k
			}
			wv, wok := w[k]
			gv, gok := g[k]
			switch {
			case !wok:
				*out = append(*out, sub+": live has "+describe(gv)+", fleet has nothing")
			case !gok:
				*out = append(*out, sub+": missing in live (fleet: "+describe(wv)+")")
			default:
				diff(sub, wv, gv, out)
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			*out = append(*out, path+": want "+describe(want)+", live has "+describe(got))
			return
		}
		for i := range w {
			diff(fmt.Sprintf("%s[%d]", path, i), w[i], g[i], out)
		}
	default:
		if !reflect.DeepEqual(want, got) {
			*out = append(*out, path+": want "+describe(want)+", live has "+describe(got))
		}
	}
}

func describe(v any) string {
	if v == nil {
		return "null"
	}
	b, _ := json.Marshal(v)
	s := string(b)
	if len(s) > 80 {
		s = s[:77] + "..."
	}
	return strings.ReplaceAll(s, "\n", " ")
}
