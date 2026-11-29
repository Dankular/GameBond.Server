package adminportal

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Whole-setup backup and restore. The archive is one JSON document:
//
//	{"format":"gamebond-backup","version":1,"sha256":"<hex of payload bytes>","payload":"<JSON text>"}
//
// The payload is carried as a string so the hash covers exactly the bytes that are
// later parsed, whatever reformatting the archive goes through on the way. It holds
// the whole server config file (which includes the security and admin sections).

const (
	backupFormat  = "gamebond-backup"
	backupVersion = 1
	// redactedMarker replaces a secret string value in an archive made without include_secrets.
	redactedMarker = "***REDACTED***"
)

type backupArchive struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	SHA256  string `json:"sha256"`
	Payload string `json:"payload"`
}

type backupPayload struct {
	Created        string   `json:"created"`
	IncludeSecrets bool     `json:"include_secrets"`
	Redacted       []string `json:"redacted"`
	Config         string   `json:"config"`
}

var (
	secretKeyPattern = regexp.MustCompile(`(?i)(password|passwd|secret|psk|token|private_key|api_key|credential|_hash$|^hash$|^key$|_key$|key_hex$)`)
	// paths to key material, and public values, are not secrets themselves.
	plainKeyPattern = regexp.MustCompile(`(?i)(_file$|_path$|_url$|public_key|^tls_key$|^tls_cert$)`)
)

func isSecretKey(key string) bool {
	return secretKeyPattern.MatchString(key) && !plainKeyPattern.MatchString(key)
}

func childPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// redactSecrets replaces non-empty secret strings with the marker and returns their paths.
func redactSecrets(n *node, path, key string, found *[]string) {
	switch n.kind {
	case 'o':
		for i, k := range n.keys {
			redactSecrets(n.values[i], childPath(path, k), k, found)
		}
	case 'a':
		for i, v := range n.values {
			redactSecrets(v, path+"["+strconv.Itoa(i)+"]", key, found)
		}
	case 's':
		if strings.HasPrefix(n.raw, `"`) && n.raw != `""` && isSecretKey(key) {
			n.raw = pyString(redactedMarker)
			*found = append(*found, path)
		}
	}
}

// fillRedacted copies every marker leaf in cand from the same path in cur.
func fillRedacted(cand, cur *node, path string) error {
	switch cand.kind {
	case 'o':
		for i, k := range cand.keys {
			var c *node
			if cur != nil && cur.kind == 'o' {
				c = cur.get(k)
			}
			if err := fillRedacted(cand.values[i], c, childPath(path, k)); err != nil {
				return err
			}
		}
	case 'a':
		for i, v := range cand.values {
			var c *node
			if cur != nil && cur.kind == 'a' && i < len(cur.values) {
				c = cur.values[i]
			}
			if err := fillRedacted(v, c, path+"["+strconv.Itoa(i)+"]"); err != nil {
				return err
			}
		}
	case 's':
		if cand.raw == pyString(redactedMarker) {
			if cur == nil || cur.kind != 's' || cur.raw == pyString(redactedMarker) {
				return fmt.Errorf("the archive has a redacted value at %s with no counterpart in the current configuration; use a backup made with include_secrets=true", path)
			}
			cand.raw = cur.raw
		}
	}
	return nil
}

func flatten(n *node, path string, out map[string]string) {
	switch n.kind {
	case 'o':
		if len(n.values) == 0 {
			out[path] = "{}"
		}
		for i, k := range n.keys {
			flatten(n.values[i], childPath(path, k), out)
		}
	case 'a':
		if len(n.values) == 0 {
			out[path] = "[]"
		}
		for i, v := range n.values {
			flatten(v, path+"["+strconv.Itoa(i)+"]", out)
		}
	default:
		out[path] = n.raw
	}
}

func diffNodes(cur, fresh *node) (added, removed, changed []string, same int) {
	a, b := map[string]string{}, map[string]string{}
	flatten(cur, "", a)
	flatten(fresh, "", b)
	for k, v := range b {
		old, ok := a[k]
		switch {
		case !ok:
			added = append(added, k)
		case old != v:
			changed = append(changed, k)
		default:
			same++
		}
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			removed = append(removed, k)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	return
}

func encodeNode(n *node) string {
	var out bytes.Buffer
	n.encode(&out, 0)
	out.WriteByte('\n')
	return out.String()
}

// CreateBackup builds the archive. Secrets are included only when asked for; otherwise they are
// replaced by a marker and listed in the payload.
func (p *Portal) CreateBackup(includeSecrets bool) ([]byte, error) {
	p.mu.Lock()
	text, err := p.ReadConfig()
	p.mu.Unlock()
	if err != nil {
		return nil, err
	}
	doc, err := parseOrdered(text)
	if err != nil || doc.kind != 'o' {
		return nil, errors.New("the configuration file is not a JSON object")
	}
	pl := backupPayload{Created: time.Now().UTC().Format(time.RFC3339), IncludeSecrets: includeSecrets, Redacted: []string{}, Config: text}
	if !includeSecrets {
		redactSecrets(doc, "", "", &pl.Redacted)
		sort.Strings(pl.Redacted)
		pl.Config = encodeNode(doc)
	}
	payload, err := json.Marshal(pl)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	return json.MarshalIndent(backupArchive{Format: backupFormat, Version: backupVersion, SHA256: hex.EncodeToString(sum[:]), Payload: string(payload)}, "", "  ")
}

// openBackup checks format, version and integrity and returns the payload.
func openBackup(raw any) (*backupPayload, error) {
	var data []byte
	switch v := raw.(type) {
	case string:
		data = []byte(v)
	case nil:
		return nil, errors.New("archive required")
	default:
		var err error
		if data, err = json.Marshal(v); err != nil {
			return nil, errors.New("invalid archive")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var a backupArchive
	if err := dec.Decode(&a); err != nil {
		return nil, errors.New("not a GameBond backup archive")
	}
	if a.Format != backupFormat {
		return nil, errors.New("not a GameBond backup archive")
	}
	if a.Version != backupVersion {
		return nil, fmt.Errorf("unsupported backup version %d (this server reads version %d)", a.Version, backupVersion)
	}
	sum := sha256.Sum256([]byte(a.Payload))
	want, err := hex.DecodeString(a.SHA256)
	if err != nil || subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return nil, errors.New("integrity check failed: the archive was modified or damaged")
	}
	var pl backupPayload
	if err := json.Unmarshal([]byte(a.Payload), &pl); err != nil {
		return nil, errors.New("the archive payload is unreadable")
	}
	return &pl, nil
}

type restorePlan struct {
	text    string
	summary map[string]any
}

// planBackup turns an archive into the config text that would be applied plus a diff summary against the
// current configuration. The admin block is never taken from an archive (CheckConfig forbids it): it is
// kept as it is and any difference is reported.
func (p *Portal) planBackup(raw any) (*restorePlan, error) {
	pl, err := openBackup(raw)
	if err != nil {
		return nil, err
	}
	cand, err := parseOrdered(pl.Config)
	if err != nil || cand.kind != 'o' {
		return nil, errors.New("the archived configuration is not a JSON object")
	}
	p.mu.Lock()
	currentText, rerr := p.ReadConfig()
	p.mu.Unlock()
	if rerr != nil {
		return nil, errors.New("OSError: " + rerr.Error())
	}
	cur, err := parseOrdered(currentText)
	if err != nil || cur.kind != 'o' {
		return nil, errors.New("the current configuration is not a JSON object")
	}
	curAdmin := cur.get("admin")
	adminNote := "identical"
	if archAdmin := cand.get("admin"); curAdmin != nil {
		if archAdmin == nil {
			adminNote = "differs; the admin block is not restored (use the Administration page)"
		} else {
			add, rem, chg, _ := diffNodes(curAdmin, archAdmin)
			// markers stand for "unchanged" in a redacted archive
			n := len(add) + len(rem)
			flatA, flatC := map[string]string{}, map[string]string{}
			flatten(archAdmin, "", flatA)
			flatten(curAdmin, "", flatC)
			for _, k := range chg {
				if flatA[k] != pyString(redactedMarker) {
					n++
				}
			}
			if n > 0 {
				adminNote = "differs; the admin block is not restored (use the Administration page)"
			}
		}
		cand.set("admin", curAdmin)
	}
	if err := fillRedacted(cand, cur, ""); err != nil {
		return nil, err
	}
	text := encodeNode(cand)
	added, removed, changed, same := diffNodes(cur, cand)
	if added == nil {
		added = []string{}
	}
	if removed == nil {
		removed = []string{}
	}
	if changed == nil {
		changed = []string{}
	}
	return &restorePlan{text: text, summary: map[string]any{
		"created": pl.Created, "include_secrets": pl.IncludeSecrets, "redacted_values": len(pl.Redacted),
		"added": added, "removed": removed, "changed": changed, "unchanged": same,
		"admin_block": adminNote, "restart_required": len(added)+len(removed)+len(changed) > 0,
	}}, nil
}

// ValidateBackup checks an archive and reports what restoring it would change, writing nothing.
func (p *Portal) ValidateBackup(raw any) (map[string]any, string) {
	plan, err := p.planBackup(raw)
	if err != nil {
		return nil, err.Error()
	}
	if e := p.CheckConfig(plan.text); e != "" {
		return plan.summary, e
	}
	return plan.summary, ""
}

// RestoreBackup applies an archive through ApplyConfig. A refused configuration changes nothing; if the
// written file then fails verification the previous text is put back.
func (p *Portal) RestoreBackup(raw any) (map[string]any, string) {
	plan, err := p.planBackup(raw)
	if err != nil {
		p.Note("backup restore refused: " + err.Error())
		return nil, err.Error()
	}
	p.mu.Lock()
	previous, rerr := p.ReadConfig()
	p.mu.Unlock()
	if rerr != nil {
		return plan.summary, "OSError: " + rerr.Error()
	}
	if e := p.ApplyConfig(plan.text); e != "" {
		p.Note("backup restore refused: " + e)
		return plan.summary, e
	}
	if verr := p.o.Validate(p.o.ConfigPath); verr != nil {
		p.mu.Lock()
		p.restoreConfig(previous)
		p.mu.Unlock()
		p.Note("backup restore failed verification; previous configuration restored")
		return plan.summary, "ValueError: " + verr.Error() + "; the previous configuration was restored"
	}
	p.Note("backup restored (archive created " + fmt.Sprint(plan.summary["created"]) + "); restart required to apply")
	return plan.summary, ""
}
