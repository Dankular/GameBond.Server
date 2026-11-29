package edge

import (
	"encoding/json"
	"testing"
)

func TestRemoteAccessConfigSectionIsStrictAndOptional(t *testing.T) {
	decode := func(section any) error {
		input := configFixture()
		if section != nil {
			input["remote_access"] = section
		}
		data, _ := json.Marshal(input)
		_, _, _, _, err := DecodeConfig(data)
		return err
	}
	if err := decode(nil); err != nil {
		t.Fatalf("remote access is optional: %v", err)
	}
	if err := decode(map[string]any{"enabled": true, "endpoint": "vpn.example.com:51821"}); err != nil {
		t.Fatal(err)
	}
	if err := decode(map[string]any{"enabled": true, "endpoint": "vpn.example.com:51821", "typo": 1}); err == nil {
		t.Fatal("an unknown key must be refused")
	}
	if err := decode(map[string]any{"enabled": true}); err == nil {
		t.Fatal("an enabled section needs an endpoint")
	}
}
