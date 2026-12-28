// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package localcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/alibaba/open-code-review/internal/evidence"
)

type reportObject map[string]json.RawMessage
type objectRewrite func(reportObject) error
type rawRewrite func(json.RawMessage) (json.RawMessage, error)

func rewriteObject(raw json.RawMessage, visit objectRewrite) (json.RawMessage, error) {
	var object reportObject
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, err
	}
	if object == nil {
		return nil, errors.New("expected report object")
	}
	if err := visit(object); err != nil {
		return nil, err
	}
	return json.Marshal(object)
}

func rewriteArray(raw json.RawMessage, visit rawRewrite) (json.RawMessage, error) {
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, errors.New("expected report array")
	}
	for i := range rows {
		updated, err := visit(rows[i])
		if err != nil {
			return nil, err
		}
		rows[i] = updated
	}
	return json.Marshal(rows)
}

func objectField(object reportObject, key string, visit objectRewrite) error {
	raw, ok := object[key]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	updated, err := rewriteObject(raw, visit)
	if err != nil {
		return err
	}
	object[key] = updated
	return nil
}

func arrayField(object reportObject, key string, visit rawRewrite) error {
	raw, ok := object[key]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	updated, err := rewriteArray(raw, visit)
	if err != nil {
		return err
	}
	object[key] = updated
	return nil
}

func sandboxSourcePath(value string, uri bool) (string, error) {
	if value == "" || strings.ContainsAny(value, "?#") {
		return "", errors.New("invalid sandbox source path")
	}
	if uri || strings.HasPrefix(value, "file:") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Host != "" || parsed.User != nil || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.ForceQuery {
			return "", errors.New("unsupported sandbox source URI")
		}
		if parsed.Scheme != "" && (parsed.Scheme != "file" || !strings.HasPrefix(value, "file:///workspace/")) {
			return "", errors.New("source URI is outside the fixed Docker root")
		}
		p := parsed.Path
		absolute := strings.HasPrefix(p, "/")
		if absolute {
			if !strings.HasPrefix(parsed.EscapedPath(), "/workspace/") {
				return "", errors.New("absolute source URI is outside the fixed Docker root")
			}
			p = strings.TrimPrefix(p, "/workspace/")
		}
		if !safePath(p) || strings.ContainsAny(p, "?#") {
			return "", errors.New("unsafe sandbox source URI")
		}
		if uri {
			if !absolute && parsed.Scheme == "" {
				return value, nil
			}
			return (&url.URL{Path: p}).EscapedPath(), nil
		}
		return p, nil
	}
	p := value
	if strings.HasPrefix(value, "/workspace/") {
		p = strings.TrimPrefix(value, "/workspace/")
	}
	if !safePath(p) {
		return "", errors.New("source path is unsafe or outside the fixed Docker root")
	}
	return p, nil
}

func pathField(object reportObject, key string, uri bool) error {
	raw, ok := object[key]
	if !ok {
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	// SARIF permits an empty URI alongside an artifact index.
	if uri && value == "" {
		return nil
	}
	updated, err := sandboxSourcePath(value, uri)
	if err != nil {
		return err
	}
	object[key], err = json.Marshal(updated)
	return err
}

func pathRow(key string) rawRewrite {
	return func(raw json.RawMessage) (json.RawMessage, error) {
		return rewriteObject(raw, func(object reportObject) error { return pathField(object, key, false) })
	}
}

func rewriteSARIFRun(run reportObject) error {
	bases := map[string]bool{}
	if raw, ok := run["originalUriBaseIds"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		var mappings reportObject
		if err := json.Unmarshal(raw, &mappings); err != nil {
			return err
		}
		for id, location := range mappings {
			var fields reportObject
			if err := json.Unmarshal(location, &fields); err != nil {
				return err
			}
			var root string
			if err := json.Unmarshal(fields["uri"], &root); err != nil {
				return err
			}
			if root != "file:///workspace/" && root != "/workspace/" {
				return errors.New("declared SARIF source base is not the fixed Docker root")
			}
			if raw, exists := fields["uriBaseId"]; exists {
				var parent string
				if err := json.Unmarshal(raw, &parent); err != nil || parent != "" {
					return errors.New("chained SARIF URI bases are unsupported")
				}
			}
			if _, exists := fields["index"]; exists {
				return errors.New("indirect SARIF URI bases are unsupported")
			}
			bases[id] = true
		}
		delete(run, "originalUriBaseIds")
	}
	artifact := func(object reportObject) error {
		if raw, ok := object["uriBaseId"]; ok {
			var id string
			if err := json.Unmarshal(raw, &id); err != nil {
				return err
			}
			if bases[id] {
				delete(object, "uriBaseId")
			}
		}
		return pathField(object, "uri", true)
	}
	if err := arrayField(run, "artifacts", func(raw json.RawMessage) (json.RawMessage, error) {
		return rewriteObject(raw, func(object reportObject) error { return objectField(object, "location", artifact) })
	}); err != nil {
		return err
	}
	location := func(raw json.RawMessage) (json.RawMessage, error) {
		return rewriteObject(raw, func(object reportObject) error {
			return objectField(object, "physicalLocation", func(physical reportObject) error { return objectField(physical, "artifactLocation", artifact) })
		})
	}
	return arrayField(run, "results", func(raw json.RawMessage) (json.RawMessage, error) {
		return rewriteObject(raw, func(result reportObject) error {
			if err := arrayField(result, "locations", location); err != nil {
				return err
			}
			return arrayField(result, "relatedLocations", location)
		})
	})
}

func rewriteCargo(raw []byte) ([]byte, error) {
	var out bytes.Buffer
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		transformed, err := rewriteObject(line, func(event reportObject) error {
			var reason string
			if err := json.Unmarshal(event["reason"], &reason); err != nil {
				return err
			}
			if reason != "compiler-message" {
				return nil
			}
			return objectField(event, "message", func(message reportObject) error { return arrayField(message, "spans", pathRow("file_name")) })
		})
		if err != nil {
			return nil, err
		}
		if out.Len()+len(transformed)+1 > evidence.MaxBytes {
			return nil, errors.New("transformed native report exceeds 8 MiB")
		}
		out.Write(transformed)
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

// Only fields defined as source paths by the native report format are adapted.
// Unknown fields, messages and source snippets retain their original values.
func normalizeSandboxReport(format string, raw []byte) ([]evidence.Check, error) {
	if len(raw) > evidence.MaxBytes {
		return nil, errors.New("native report exceeds 8 MiB")
	}
	if format == "status" {
		return evidence.NormalizeReport(format, raw)
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("native report is not valid UTF-8")
	}
	if format == "tsc" {
		return evidence.NormalizeTypeScript(raw, func(path string) (string, error) { return sandboxSourcePath(path, false) })
	}
	var transformed []byte
	var err error
	switch format {
	case "eslint":
		transformed, err = rewriteArray(raw, pathRow("filePath"))
	case "ruff":
		transformed, err = rewriteArray(raw, pathRow("filename"))
	case "jscpd":
		transformed, err = rewriteObject(raw, func(report reportObject) error {
			return arrayField(report, "duplicates", func(row json.RawMessage) (json.RawMessage, error) {
				return rewriteObject(row, func(duplicate reportObject) error {
					for _, key := range []string{"firstFile", "secondFile"} {
						if err := objectField(duplicate, key, func(file reportObject) error { return pathField(file, "name", false) }); err != nil {
							return err
						}
					}
					return nil
				})
			})
		})
	case "knip":
		transformed, err = rewriteObject(raw, func(report reportObject) error {
			if err := arrayField(report, "files", func(row json.RawMessage) (json.RawMessage, error) {
				var path string
				if err := json.Unmarshal(row, &path); err != nil {
					return nil, err
				}
				mapped, err := sandboxSourcePath(path, false)
				if err != nil {
					return nil, err
				}
				return json.Marshal(mapped)
			}); err != nil {
				return err
			}
			for _, key := range []string{"issues", "suppressed"} {
				if err := arrayField(report, key, pathRow("file")); err != nil {
					return err
				}
			}
			return nil
		})
	case "dependency-cruiser":
		transformed, err = rewriteObject(raw, func(report reportObject) error {
			return objectField(report, "summary", func(summary reportObject) error {
				return arrayField(summary, "violations", func(row json.RawMessage) (json.RawMessage, error) {
					return rewriteObject(row, func(violation reportObject) error {
						if err := pathField(violation, "from", false); err != nil {
							return err
						}
						return pathField(violation, "to", false)
					})
				})
			})
		})
	case "sarif":
		transformed, err = rewriteObject(raw, func(report reportObject) error {
			return arrayField(report, "runs", func(row json.RawMessage) (json.RawMessage, error) { return rewriteObject(row, rewriteSARIFRun) })
		})
	case "cargo":
		transformed, err = rewriteCargo(raw)
	default:
		return evidence.NormalizeReport(format, raw)
	}
	if err != nil {
		return nil, err
	}
	if len(transformed) > evidence.MaxBytes {
		return nil, errors.New("transformed native report exceeds 8 MiB")
	}
	checks, err := evidence.NormalizeReport(format, transformed)
	if err != nil {
		return nil, err
	}
	for i := range checks {
		checks[i].ReportSHA256 = digest(raw)
	}
	return checks, nil
}
