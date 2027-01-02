package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func (d *detail) timeline() []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write([]string{"source", "http_date_utc", "last_used_utc", "route_group", "http_status", "body_bytes", "gif", "title_present", "address_present", "ui_present", "uu_present"})
	for _, e := range d.Events {
		w.Write([]string{e.Source, e.HTTPDateUTC, e.LastUsedUTC, e.Route, strconv.Itoa(e.Status), strconv.Itoa(e.Bytes), strconv.FormatBool(e.GIF), strconv.FormatBool(e.Title), strconv.FormatBool(e.Address), strconv.FormatBool(e.UI), strconv.FormatBool(e.UU)})
	}
	w.Flush()
	return b.Bytes()
}
func (d *detail) hashes() []byte {
	var b bytes.Buffer
	for _, s := range d.Sources {
		fmt.Fprintf(&b, "%s  %s\n", s.SHA256, s.Name)
	}
	return b.Bytes()
}
func (d *detail) report(t func(string, string) string) string {
	var b strings.Builder
	p := func(f string, args ...any) { fmt.Fprintf(&b, f+"\n", args...) }
	c := d.Counts
	p("## %s\n", t("Extended local review", "Revisión local ampliada"))
	p("%s **%d** · %s **%d** · %s **%d**\n", t("SQLite rows", "Filas SQLite"), c["SQLite.rows"], t("Simple cache entries", "Entradas de caché simple"), c["simple.rows"], t("Coverage warnings", "Avisos de cobertura"), len(d.Gaps))
	if d.Offline {
		p("%s", t("Offline blockfile directory only. No installed applications, live profiles, system indicators or TCP activity were scanned.", "Solo carpeta blockfile exportada. No se revisaron aplicaciones instaladas, perfiles activos, indicadores del sistema ni actividad TCP."))
	}
	if c["blockfile.detected"] > 0 {
		p("- Blockfile · %s = %d · %s = %d · %s = %d · HTTPS = %d", t("locations", "ubicaciones"), c["blockfile.detected"], t("readable indexes", "índices legibles"), c["blockfile.indexes"], t("active entries parsed", "entradas activas analizadas"), c["blockfile.rows"], c["blockfile.https"])
		p("%s", t("Only reachable active entries are counted. Source hashes cover the index, not the complete cache. A partial read cannot exclude activity.", "Solo se cuentan entradas activas accesibles desde el índice. Las huellas cubren el índice, no la caché completa. Una lectura parcial no descarta actividad."))
		if d.Gaps["blockfile.denied"] > 0 {
			p("**%s**", t("Access denied for blockfile data. Missing matches do not rule out activity.", "Acceso denegado a datos blockfile. La falta de coincidencias no descarta actividad."))
		}
	}
	if !d.Offline && d.BrowserCheck {
		p("%s", t("Browser cache checks requested. Totals include supported browser records. See source labels in the timeline.", "Se solicitaron cachés de navegador. Los totales incluyen registros compatibles. Consulte la fuente en la cronología."))
	} else if !d.Offline {
		p("%s", t("Browser caches excluded.", "Cachés del navegador excluidas."))
	}
	p("\n### Sift · HTTP\n")
	p("- %s = %d", t("Distinct candidate image URLs", "URL de imagen candidatas distintas"), len(d.Events))
	p("- %s = %d", t("HTTP 200 with GIF metadata", "HTTP 200 con metadatos GIF"), c["Sift.GIF200"])
	p("- %s = %d", t("All four fields present (t, u, ui, uu)", "Cuatro campos presentes (t, u, ui, uu)"), c["Sift.all_fields"])
	p("- %s = %d / %d", t("Distinct title / address values", "Valores distintos de título / dirección"), c["Sift.title_variants"], c["Sift.address_variants"])
	p("- %s = %d", t("HTTP Date and last use within 60 s", "Fecha HTTP y último uso separados por menos de 60 s"), c["Sift.datesWithinMinute"])
	routes := map[string]int{}
	lo, hi := "", ""
	for _, e := range d.Events {
		routes[e.Route]++
		if e.HTTPDateUTC != "" && (lo == "" || e.HTTPDateUTC < lo) {
			lo = e.HTTPDateUTC
		}
		if e.HTTPDateUTC > hi {
			hi = e.HTTPDateUTC
		}
	}
	if lo != "" {
		p("- HTTP Date (UTC) · %s — %s", lo, hi)
	}
	if len(d.Events) > 0 {
		p("- /new = %d · /artifacts = %d · /chat = %d", routes["new"], routes["artifacts"], routes["chat"])
	}
	if d.ScriptLast != "" {
		p("- %s · %s", t("Last cached script use", "Último uso en caché del script"), d.ScriptLast)
	}
	p("\n%s\n", t("Cached responses support historical interaction. They do not establish retention, message contents or custom chat titles. See timeline.csv for individual records. Missing dates and status 0 mean unknown. Size −1 means unavailable.", "Las respuestas en caché respaldan actividad histórica. No acreditan retención, contenido de mensajes ni títulos personalizados. Consulte timeline.csv. Una fecha vacía, estado 0 o tamaño −1 indica un dato desconocido."))
	if !d.Offline {
		p("### Umber Finch · Glistening Summit · Anthropic\n")
		p("- %s = %d", t("Scheduling records", "Registros de programación"), c["Summit.schedule"])
		if d.Deadline != "" {
			p("- %s · %s · %s %d", t("Latest observed deadline", "Mayor fecha límite observada"), d.Deadline, t("sequence", "secuencia"), d.Sequence)
		}
		p("- %s = %d", t("Explicit Umber Finch ‘not sent’ log lines", "Líneas explícitas de Umber Finch «no enviado»"), c["log.UmberNotSent"])
		p("- %s = %d", t("Other Anthropic / Claude HTTP 200 entries", "Otras entradas HTTP 200 de Anthropic / Claude"), c["Anthropic.HTTP200"])
		p("\n%s\n", t("A Summit deadline suggests scheduler activity, not delivery. It is not a send time. Both checks can use device_check_token. Cache absence cannot rule out POST traffic or Umber Finch execution. Static resources may count toward HTTP totals.", "Una fecha de Summit sugiere actividad del programador. No es una hora de envío ni prueba de entrega. Ambas comprobaciones pueden usar device_check_token. La caché no descarta solicitudes POST ni ejecución de Umber Finch. Los totales HTTP pueden incluir recursos estáticos."))
		p("### %s\n", t("Telemetry and indicators", "Telemetría e indicadores"))
		p("- %s = %d", t("Claude Code failed event lines", "Líneas de eventos fallidos de Claude Code"), c["Code.failedEventLines"])
		p("- Datadog · %s = %d", t("failure lines", "líneas de fallo"), c["log.DatadogFailureLines"])
		p("- Sentry · %s = %d · Crashpad .dmp = %d", t("session files", "archivos de sesión"), c["Sentry.session"], c["Crashpad.dumps"])
		p("\n%s\n", t("Generated events, log mentions, configuration names and retries cannot establish successful delivery. Review matches manually. A hook or binary alone cannot diagnose infection.", "Los eventos generados, menciones en registros, nombres de ajustes y reintentos no acreditan entrega. Revise las coincidencias manualmente. Un hook o binario aislado no diagnostica infección."))
		p("### %s\n", t("Current activity", "Actividad actual"))
		if o := d.Observation; o != nil {
			p("%s — %s · %s = %d", o.Start, o.End, t("samples", "muestras"), o.Samples)
			p("- %s = %d · TCP = %d · Claude TCP = %d", t("Samples with Claude process", "Muestras con proceso Claude"), o.Claude, o.TCP, o.ClaudeTCP)
			p("- DNS max = %d · Sift IP = %d · Anthropic IP = %d · %s = %d", o.DNSMax, o.SiftIP, o.AnthropicIP, t("Shared providers", "Servicios compartidos"), o.SharedIP)
			p("\n%s", t("Repeated TCP observations, not unique requests. DNS matches include all processes and shared addresses. No DNS attribution on macOS or with an empty cache. TLS contents and UDP/QUIC are outside scope. Neither ongoing delivery nor cessation can be certified.", "Las muestras TCP pueden repetirse. Las IP asociadas por DNS incluyen todos los procesos y direcciones compartidas. Sin atribución DNS en macOS o con caché vacía. No se observa el contenido TLS ni UDP/QUIC. No se puede certificar envío continuo ni cese."))
		} else {
			p("%s", t("No observation available. Use -deep -observe 180 for a passive sample.", "Sin observación disponible. Use -deep -observe 180 para una muestra pasiva."))
		}
	}
	p("\n### %s\n", t("Counters and limitations", "Contadores y limitaciones"))
	p("%s\n", t("Only selected historical sources were read. Unlisted indicators may be absent or unavailable. Source hashes and modification times are in evidence.json. Keep these reports private.", "Solo se leyeron fuentes históricas seleccionadas. Los indicadores no enumerados pueden estar ausentes o inaccesibles. Las huellas y fechas de modificación figuran en evidence.json. Mantenga los informes en privado."))
	for _, group := range []struct {
		label string
		data  map[string]int
	}{{t("Gap", "Limitación"), d.Gaps}, {t("Count", "Recuento"), c}} {
		keys := []string{}
		for k := range group.data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p("- %s · %s = %d", group.label, k, group.data[k])
		}
	}
	p("\n%s\n", t("Scope and method", "Alcance y método")+" · https://github.com/Anoth3rHellsing/De-Claude-Vaccum/blob/v"+release+"/docs/extended.md")
	return b.String()
}
