package report

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/caelyx/pqsweep/internal/assess"
	"github.com/caelyx/pqsweep/internal/model"
	"github.com/caelyx/pqsweep/internal/probe"
)

// Writer receives results as they arrive. Flush is called once, at the end
// of the run or after an interrupt.
type Writer interface {
	Write(model.Result) error
	Flush(Finish) error
}

// Finish describes how the run ended.
type Finish struct {
	Elapsed     time.Duration
	Interrupted bool // a signal stopped the run: the results are partial
	Failed      bool // an error stopped the run: the results are partial
}

// --- JSON Lines: streamed ---

type jsonlWriter struct{ enc *json.Encoder }

// NewJSONL writes one record per line as each result arrives.
func NewJSONL(w io.Writer) Writer {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return jsonlWriter{enc}
}

func (j jsonlWriter) Write(r model.Result) error { return j.enc.Encode(r) }
func (jsonlWriter) Flush(Finish) error           { return nil }

// buffered collects results for the sorted writers.
type buffered struct{ rs []model.Result }

func (b *buffered) Write(r model.Result) error {
	b.rs = append(b.rs, r)
	return nil
}

// --- Terminal table: buffered, sorted ---

// TableOptions configures the terminal table.
type TableOptions struct {
	Colour bool
	AllIPs bool
	Order  Order
	// HideUnassessedEnumerated leaves NOT_ASSESSED rows for names found by
	// enumeration (not typed by the user) out of the table; the summary
	// still counts them.
	HideUnassessedEnumerated bool
	// FullOutputs names the CSV/JSON Lines files being written, if any, for
	// the hidden-rows note.
	FullOutputs string
	// QuickNote, if set, qualifies the summary line (e.g. what --quick
	// didn't check).
	QuickNote string
	// OpenSSL, with --openssl, is the openssl version that cross-checked
	// the served chains: the summary then says how the cross-checks went.
	OpenSSL string
	// Width is the terminal's width in columns when the table goes to a
	// terminal: reasons are cut to fit and the lines under the table wrap
	// between words. Zero (output that isn't a terminal, or a width that
	// isn't known) leaves every line whole.
	Width int
}

// Hides reports whether the table leaves r out: an endpoint found by
// enumeration that couldn't be assessed, unless --show-unassessed. This is the
// one statement of the rule.
func (o TableOptions) Hides(r model.Result) bool {
	return o.HideUnassessedEnumerated && r.Assessment.Tier == model.TierNotAssessed && r.Source.Enumerated()
}

type tableWriter struct {
	buffered
	w io.Writer
	o TableOptions
}

// NewTable writes the two-column Host/Result table at Flush.
func NewTable(w io.Writer, o TableOptions) Writer { return &tableWriter{w: w, o: o} }

var tierSGR = map[model.Tier]string{
	model.TierGood:        "32", // green
	model.TierReconfigure: "33", // yellow, standing in for amber
	model.TierUpgrade:     "31", // red
	model.TierNotAssessed: "2",  // dim
}

const tierWidth = len(model.TierNotAssessed) + 1

func (t *tableWriter) paint(tier model.Tier, s string) string { return paint(t.o.Colour, tier, s) }

// paint colours s for tier when colour is on.
func paint(colour bool, tier model.Tier, s string) string {
	if !colour {
		return s
	}
	return "\x1b[" + tierSGR[tier] + "m" + s + "\x1b[0m"
}

func (t *tableWriter) Flush(fin Finish) error {
	sortResults(t.rs, t.o.Order)
	var rows []model.Result
	hidden := 0
	for _, r := range t.rs {
		if t.o.Hides(r) {
			hidden++
			continue
		}
		rows = append(rows, r)
	}
	cells := make([]string, len(rows))
	width := runeWidth("HOST")
	for i, r := range rows {
		cells[i] = HostCell(r, t.o.AllIPs)
		width = max(width, runeWidth(cells[i]))
	}
	width += 2

	// On a terminal, lines stop one column short of the edge, so a full
	// line can't wrap on terminals that wrap at the last column.
	fit, limit := t.o.Width > 0, t.o.Width-1

	var b strings.Builder
	pad := func(s string, w int) string { return s + strings.Repeat(" ", max(0, w-runeWidth(s))) }
	b.WriteString(pad("HOST", width) + "RESULT\n")
	cut := false
	for i, r := range rows {
		tier := r.Assessment.Tier
		// The host and the verdict are never cut; the reason gives way.
		result := pad(string(tier), tierWidth) + r.Assessment.Reason
		if fit {
			reason, short := cutToWidth(r.Assessment.Reason, limit-width-tierWidth)
			cut = cut || short
			result = strings.TrimRight(pad(string(tier), tierWidth)+reason, " ")
		}
		// Pad before colouring: escape codes have no width.
		b.WriteString(pad(cells[i], width) + t.paint(tier, result) + "\n")
	}
	counts := map[model.Tier]int{} // every result, shown or not
	for _, r := range t.rs {
		counts[r.Assessment.Tier]++
	}
	var parts []string
	for _, tier := range model.Tiers {
		part := fmt.Sprintf("%d %s", counts[tier], tier)
		if tier == model.TierNotAssessed && counts[tier] > 0 {
			part += " (" + strings.Join(notAssessedBreakdown(t.rs), ", ") + ")"
		}
		parts = append(parts, part)
	}
	var qualifiers []string
	switch {
	case fin.Interrupted:
		qualifiers = append(qualifiers, "interrupted, partial")
	case fin.Failed:
		qualifiers = append(qualifiers, "stopped early by an error, partial")
	}
	if t.o.QuickNote != "" {
		qualifiers = append(qualifiers, t.o.QuickNote)
	}
	label := "Summary"
	if len(qualifiers) > 0 {
		label += " (" + strings.Join(qualifiers, "; ") + ")"
	}
	label += ":"
	totals := fmt.Sprintf("(%s, %s)", plural(len(t.rs), "endpoint"), formatElapsed(fin.Elapsed))
	b.WriteString("\n")
	if oneLine := label + " " + strings.Join(parts, " · ") + "   " + totals; !fit || displayWidth(oneLine) <= limit {
		painted := make([]string, len(parts))
		for i, tier := range model.Tiers {
			painted[i] = t.paint(tier, parts[i])
		}
		b.WriteString(label + " " + strings.Join(painted, " · ") + "   " + totals + "\n")
	} else {
		// Break between counts, never inside one: "3 UPGRADE" and
		// "1 handshake failed," stay whole.
		words := plainWords(label)
		for i, tier := range model.Tiers {
			if i > 0 {
				words = append(words, word{text: "·"})
			}
			words = append(words, word{fmt.Sprintf("%d %s", counts[tier], tier), tier, true})
			if causes := notAssessedBreakdown(t.rs); tier == model.TierNotAssessed && len(causes) > 0 {
				causes[0] = "(" + causes[0]
				for j, c := range causes {
					end := ","
					if j == len(causes)-1 {
						end = ")"
					}
					words = append(words, word{c + end, tier, true})
				}
			}
		}
		words = append(words, word{text: totals})
		for _, line := range wrapWords(words, limit, "  ", t.o.Colour) {
			b.WriteString(line + "\n")
		}
	}
	// The notes under the summary: whole when piped, wrapped on a terminal.
	note := func(s, indent string) {
		if !fit {
			b.WriteString(s + "\n")
			return
		}
		for _, line := range wrapText(s, limit, indent) {
			b.WriteString(line + "\n")
		}
	}
	if hidden > 0 {
		note(hiddenNote(hidden, t.o.FullOutputs), " ") // under its opening bracket
	}
	if cut {
		note(cutNote(t.o.FullOutputs), " ")
	}
	for _, s := range assess.InterceptionSummary(t.rs) { // every result, shown or not
		note(s, "")
	}
	var zt ZcryptoTally // every result, shown or not
	for _, r := range t.rs {
		zt.Add(r)
	}
	if s := zt.Summary(); s != "" {
		note(s, "")
	}
	p256CA := 0 // every result, shown or not, as in the summary
	for _, r := range t.rs {
		if assess.HasP256CA(r) {
			p256CA++
		}
	}
	if s := assess.P256CASummary(p256CA); s != "" {
		note(s, "")
	}
	if t.o.OpenSSL != "" {
		note(assess.CrossCheckSummary(t.o.OpenSSL, t.rs), "")
	}
	note(assess.Caveat, "") // what no verdict covers; the wording is the assessment's
	_, err := io.WriteString(t.w, b.String())
	return err
}

// cutNote says where the full text of reasons cut to fit the terminal is.
func cutNote(fullOutputs string) string {
	if fullOutputs != "" {
		return "(reasons are cut to fit the terminal; the full text is in " + fullOutputs + ")"
	}
	return "(reasons are cut to fit the terminal; widen it, or use --csv FILE or --format jsonl for the full text)"
}

// hiddenNote explains the rows left out of the table.
func hiddenNote(n int, fullOutputs string) string {
	verb, them, theyre := "aren't", "them", "they're"
	if n == 1 {
		verb, them, theyre = "isn't", "it", "it's"
	}
	what := fmt.Sprintf("(%s found by enumeration %s shown; ", plural(n, "unassessed endpoint"), verb)
	if fullOutputs != "" {
		return what + theyre + " in " + fullOutputs + ", or use --show-unassessed)"
	}
	return what + "use --show-unassessed to list " + them + ", or --csv FILE to keep " + them + ")"
}

// notAssessedBreakdown counts NOT_ASSESSED results by their cause, most
// common first, e.g. "4 closed", "1 timeout".
func notAssessedBreakdown(rs []model.Result) []string {
	counts := map[string]int{}
	for _, r := range rs {
		if r.Assessment.Tier != model.TierNotAssessed {
			continue
		}
		counts[r.Assessment.Cause]++ // named by internal/assess, e.g. "timeout"
	}
	causes := slices.Collect(maps.Keys(counts))
	slices.SortFunc(causes, func(a, b string) int { return cmp.Or(cmp.Compare(counts[b], counts[a]), strings.Compare(a, b)) })
	parts := make([]string, len(causes))
	for i, c := range causes {
		parts[i] = fmt.Sprintf("%d %s", counts[c], c)
	}
	return parts
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// --- CSV: buffered, sorted, spreadsheet-first ---

type csvWriter struct {
	buffered
	w io.Writer
	o CSVOptions
}

// CSVOptions configures the CSV.
type CSVOptions struct {
	Order Order
	// OpenSSL adds the --openssl cross-check's two columns at the end.
	OpenSSL bool
}

// NewCSV writes the CSV at Flush.
func NewCSV(w io.Writer, o CSVOptions) Writer { return &csvWriter{w: w, o: o} }

// opensslColumns are the --openssl cross-check's columns.
var opensslColumns = []string{"openssl_result", "openssl_detail"}

// opensslDetail is the openssl_detail cell: the chain openssl was sent,
// in order, each certificate's subject and key, then the issuer of the
// last one; or, if the cross-check failed, why. Empty if it didn't run.
func opensslDetail(oc *model.OpenSSLChain) string {
	switch {
	case oc == nil:
		return ""
	case oc.Result == model.OpenSSLFailed:
		return deref(oc.Error)
	case len(oc.Certs) == 0:
		return ""
	}
	parts := make([]string, len(oc.Certs))
	for i, c := range oc.Certs {
		parts[i] = c.Subject + " (" + c.PublicKeyAlg + ")"
	}
	return strings.Join(parts, " > ") + "; top issuer: " + oc.Certs[len(oc.Certs)-1].Issuer
}

// csvHeader is the CSV's columns, without the --openssl ones. Each
// column keeps the position it had when it was added, for readers that
// use positions: v0.1.0's columns end at scanned_at, and newer ones follow
// it.
func csvHeader() []string {
	h := []string{"tier_rank", "tier", "host", "port", "ip", "reason", "error", "sni", "classification", "default_group",
		"max_version", "legacy_tls", "tls13", "tls12", "tls11", "tls10"}
	for _, g := range probe.PQGroups() {
		h = append(h, g.Name)
	}
	return append(h, "classical_accepted", "large_clienthello_intolerance", "mtls_required",
		"status", "scope", "source", "cname_chain", "scanned_at",
		"resolver", "covers_name", "p256_ca", "server_key_p256")
}

func tri(t model.TriState) string {
	b, err := t.MarshalText()
	if err != nil {
		return string(t)
	}
	return string(b)
}

func deref[T ~string](p *T) string {
	if p == nil {
		return ""
	}
	return string(*p)
}

func csvRow(r model.Result) []string {
	host := fqdn(r)
	if host == "" {
		host = r.IP
	}
	v := r.TLS.Versions
	row := []string{
		strconv.Itoa(r.Assessment.TierRank), string(r.Assessment.Tier), host, strconv.Itoa(r.Port), r.IP,
		r.Assessment.Reason, deref(r.Error), deref(r.SNI),
		deref(r.Assessment.Classification), deref(r.PQ.DefaultGroup), csvVersion(r.TLS.MaxVersion),
		tri(r.Flags.LegacyTLS), tri(v["1.3"]), tri(v["1.2"]), tri(v["1.1"]), tri(v["1.0"]),
	}
	for _, g := range probe.PQGroups() {
		row = append(row, tri(r.PQ.Groups[g.Name]))
	}
	return append(row,
		tri(r.PQ.ClassicalAccepted), tri(r.Flags.LargeClientHelloIntolerance), tri(r.Flags.MTLSRequired),
		string(r.Status), string(r.Scope), string(r.Source), strings.Join(r.CNAMEChain, ";"), r.ScannedAt.Format(time.RFC3339),
		resolver(r), coversName(r), p256CA(r), serverKeyP256(r))
}

// p256CA is the p256_ca cell: the assessment's finding about ECDSA P-256
// CA keys, as JSON Lines writes it; empty for an endpoint that wasn't
// assessed.
func p256CA(r model.Result) string {
	f := r.Assessment.P256CA
	if f == nil {
		return ""
	}
	b, err := f.MarshalText()
	if err != nil {
		return f.String()
	}
	return string(b)
}

// serverKeyP256 is the server_key_p256 cell; empty for an endpoint that
// wasn't assessed.
func serverKeyP256(r model.Result) string {
	if r.Assessment.ServerKeyP256 == nil {
		return ""
	}
	return tri(*r.Assessment.ServerKeyP256)
}

// resolver is the resolver cell: who answered the name; empty for an
// address target.
func resolver(r model.Result) string {
	if r.DNS == nil {
		return ""
	}
	return r.DNS.Resolver
}

// coversName is the covers_name cell; empty when no certificate was
// recorded or no name was sent.
func coversName(r model.Result) string {
	if r.Cert == nil || r.Cert.CoversName == nil {
		return ""
	}
	return tri(*r.Cert.CoversName)
}

// csvSafe defuses spreadsheet formula injection: hostnames from
// CT logs and passive DNS are third-party data.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// csvVersion writes "TLS 1.2" rather than "1.2", which spreadsheets would
// turn into a number ("1.0" becomes 1).
func csvVersion(v *string) string {
	if v == nil || *v == "" {
		return ""
	}
	return "TLS " + *v
}

func (c *csvWriter) Flush(Finish) error {
	sortResults(c.rs, c.o.Order)
	// A UTF-8 byte-order mark makes Excel read the file as UTF-8.
	if _, err := io.WriteString(c.w, "\xef\xbb\xbf"); err != nil {
		return err
	}
	cw := csv.NewWriter(c.w)
	cw.UseCRLF = true // RFC 4180
	header := csvHeader()
	if c.o.OpenSSL {
		header = append(header, opensslColumns...)
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, r := range c.rs {
		row := csvRow(r)
		if c.o.OpenSSL {
			var result string
			if r.OpenSSLChain != nil {
				result = string(r.OpenSSLChain.Result)
			}
			row = append(row, result, opensslDetail(r.OpenSSLChain))
		}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
