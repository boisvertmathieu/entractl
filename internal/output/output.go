// Package output renders Graph objects as tables, key/value details, JSON,
// TSV or CSV.
package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Col is a table column bound to an object field (dotted paths allowed).
type Col struct {
	Header string
	Field  string
}

// Printer renders results.
type Printer struct {
	W         io.Writer
	Format    string // table, json, tsv, csv
	NoHeaders bool
	Width     int  // terminal width; 0 = unlimited
	Color     bool // bold table headers
	Pretty    bool // indent JSON
}

// Lookup resolves a dotted field path in an object.
func Lookup(o map[string]any, field string) any {
	var cur any = o
	for _, part := range strings.Split(field, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

// Format renders a value as a single line of text. When human is true,
// timestamps are shortened.
func Format(v any, human bool) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		if human {
			if ts, err := time.Parse(time.RFC3339, t); err == nil && len(t) >= 19 {
				if ts.Year() <= 1 {
					return ""
				}
				return ts.Local().Format("2006-01-02 15:04")
			}
		}
		return strings.ReplaceAll(strings.ReplaceAll(t, "\r", ""), "\n", " ")
	case bool:
		if t {
			return "true"
		}
		return "false"
	case json.Number:
		return t.String()
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			if s := Format(e, human); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	case map[string]any:
		for _, k := range []string{"displayName", "userPrincipalName", "name", "id"} {
			if s, ok := t[k].(string); ok && s != "" {
				return s
			}
		}
		b, _ := json.Marshal(t)
		return string(b)
	default:
		return fmt.Sprint(t)
	}
}

// clean removes computed fields (prefixed with "_") before JSON output.
func clean(o map[string]any) map[string]any {
	out := make(map[string]any, len(o))
	for k, v := range o {
		if !strings.HasPrefix(k, "_") {
			out[k] = v
		}
	}
	return out
}

func (p *Printer) json(v any) error {
	enc := json.NewEncoder(p.W)
	enc.SetEscapeHTML(false)
	if p.Pretty {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(v)
}

// JSON writes any value as JSON.
func (p *Printer) JSON(v any) error { return p.json(v) }

// List renders a collection. cols drive table output; fields drive TSV/CSV.
func (p *Printer) List(rows []map[string]any, cols []Col, fields []string) error {
	switch p.Format {
	case "json":
		out := make([]map[string]any, len(rows))
		for i, r := range rows {
			out[i] = clean(r)
		}
		return p.json(out)
	case "tsv", "csv":
		return p.delimited(rows, fieldCols(fields))
	default:
		return p.table(rows, cols)
	}
}

func fieldCols(fields []string) []Col {
	cols := make([]Col, len(fields))
	for i, f := range fields {
		cols[i] = Col{Header: f, Field: f}
	}
	return cols
}

func (p *Printer) delimited(rows []map[string]any, cols []Col) error {
	if p.Format == "csv" {
		w := csv.NewWriter(p.W)
		if !p.NoHeaders {
			h := make([]string, len(cols))
			for i, c := range cols {
				h[i] = c.Header
			}
			w.Write(h) //nolint:errcheck
		}
		for _, r := range rows {
			rec := make([]string, len(cols))
			for i, c := range cols {
				rec[i] = Format(Lookup(r, c.Field), false)
			}
			w.Write(rec) //nolint:errcheck
		}
		w.Flush()
		return w.Error()
	}
	var b strings.Builder
	if !p.NoHeaders {
		for i, c := range cols {
			if i > 0 {
				b.WriteByte('\t')
			}
			b.WriteString(c.Header)
		}
		b.WriteByte('\n')
	}
	for _, r := range rows {
		for i, c := range cols {
			if i > 0 {
				b.WriteByte('\t')
			}
			b.WriteString(strings.ReplaceAll(Format(Lookup(r, c.Field), false), "\t", " "))
		}
		b.WriteByte('\n')
	}
	_, err := io.WriteString(p.W, b.String())
	return err
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	if n <= 1 {
		return "…"
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func (p *Printer) table(rows []map[string]any, cols []Col) error {
	if len(rows) == 0 {
		return nil
	}
	cells := make([][]string, len(rows))
	widths := make([]int, len(cols))
	for i, c := range cols {
		widths[i] = utf8.RuneCountInString(c.Header)
	}
	for r, row := range rows {
		cells[r] = make([]string, len(cols))
		for i, c := range cols {
			s := Format(Lookup(row, c.Field), true)
			cells[r][i] = s
			if n := utf8.RuneCountInString(s); n > widths[i] {
				widths[i] = n
			}
		}
	}
	// Drop columns that are empty everywhere to save space.
	keep := make([]bool, len(cols))
	for i := range cols {
		for r := range cells {
			if cells[r][i] != "" {
				keep[i] = true
				break
			}
		}
	}
	if p.Width > 0 {
		shrink(widths, keep, p.Width)
	}
	var b strings.Builder
	writeRow := func(vals []string, header bool) {
		first := true
		line := strings.Builder{}
		for i, v := range vals {
			if !keep[i] {
				continue
			}
			if !first {
				line.WriteString("  ")
			}
			first = false
			v = truncate(v, widths[i])
			line.WriteString(v)
			line.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(v)))
		}
		s := strings.TrimRight(line.String(), " ")
		if header && p.Color {
			s = "\x1b[1m" + s + "\x1b[0m"
		}
		b.WriteString(s)
		b.WriteByte('\n')
	}
	if !p.NoHeaders {
		h := make([]string, len(cols))
		for i, c := range cols {
			h[i] = c.Header
		}
		writeRow(h, true)
	}
	for _, r := range cells {
		writeRow(r, false)
	}
	_, err := io.WriteString(p.W, b.String())
	return err
}

// shrink reduces the widest columns until the table fits in total.
func shrink(widths []int, keep []bool, total int) {
	sum := func() int {
		s, n := 0, 0
		for i, w := range widths {
			if keep[i] {
				s += w
				n++
			}
		}
		if n > 1 {
			s += 2 * (n - 1)
		}
		return s
	}
	for sum() > total {
		maxI := -1
		for i, w := range widths {
			if keep[i] && (maxI < 0 || w > widths[maxI]) {
				maxI = i
			}
		}
		if maxI < 0 || widths[maxI] <= 8 {
			return
		}
		widths[maxI]--
	}
}

// Field is a labelled field for a detail view.
type Field struct {
	Label string
	Field string
}

// Detail renders a single object as aligned "label: value" lines.
func (p *Printer) Detail(o map[string]any, fields []Field) error {
	switch p.Format {
	case "json":
		return p.json(clean(o))
	case "tsv", "csv":
		names := make([]string, len(fields))
		for i, f := range fields {
			names[i] = f.Field
		}
		return p.delimited([]map[string]any{o}, fieldCols(names))
	}
	if len(fields) == 0 {
		fields = AutoFields(o)
	}
	w := 0
	type kv struct{ k, v string }
	var lines []kv
	for _, f := range fields {
		v := Format(Lookup(o, f.Field), true)
		if v == "" {
			continue
		}
		lines = append(lines, kv{f.Label, v})
		if n := utf8.RuneCountInString(f.Label); n > w {
			w = n
		}
	}
	var b strings.Builder
	for _, l := range lines {
		label := l.k + ":" + strings.Repeat(" ", w-utf8.RuneCountInString(l.k))
		if p.Color {
			label = "\x1b[1m" + label + "\x1b[0m"
		}
		b.WriteString(label)
		b.WriteString(" ")
		b.WriteString(l.v)
		b.WriteByte('\n')
	}
	_, err := io.WriteString(p.W, b.String())
	return err
}

// AutoFields lists an object's fields in alphabetical order (id first).
func AutoFields(o map[string]any) []Field {
	keys := make([]string, 0, len(o))
	for k := range o {
		if k == "id" || strings.HasPrefix(k, "@odata.context") || strings.HasPrefix(k, "_") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []Field{}
	if _, ok := o["id"]; ok {
		out = append(out, Field{"id", "id"})
	}
	for _, k := range keys {
		out = append(out, Field{k, k})
	}
	return out
}

// AutoCols picks up to max scalar columns from the first rows of a result.
func AutoCols(rows []map[string]any, max int) []Col {
	seen := map[string]bool{}
	var keys []string
	pref := []string{"displayName", "userPrincipalName", "mail", "appId", "id"}
	for _, r := range rows {
		for _, k := range pref {
			if _, ok := r[k]; ok && !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	for _, r := range rows {
		var rest []string
		for k, v := range r {
			if seen[k] || strings.HasPrefix(k, "@") || strings.HasPrefix(k, "_") {
				continue
			}
			switch v.(type) {
			case map[string]any, []any:
				continue
			}
			rest = append(rest, k)
		}
		sort.Strings(rest)
		for _, k := range rest {
			seen[k] = true
			keys = append(keys, k)
		}
		if len(keys) >= max {
			break
		}
	}
	if len(keys) > max {
		keys = keys[:max]
	}
	cols := make([]Col, len(keys))
	for i, k := range keys {
		cols[i] = Col{Header: strings.ToUpper(k), Field: k}
	}
	return cols
}

// IsTerminal reports whether f is a character device (a TTY).
func IsTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
