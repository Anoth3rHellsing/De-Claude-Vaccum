package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func (r *result) msix(base, v string) {
	if !filepath.IsAbs(base) {
		r.Skipped++
		return
	}
	for _, sub := range []string{"app/resources", "resources"} {
		dir := filepath.Join(base, sub)
		if _, err := os.Stat(filepath.Join(dir, "app.asar")); err == nil {
			if sub == "app/resources" {
				st, e := os.Lstat(filepath.Join(base, "app"))
				if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
					r.Skipped++
					return
				}
			}
			r.inspect(dir, "MSIX", v, true)
			return
		}
	}
	r.Skipped++
}
func (r *result) windows() {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		r.Skipped++
		return
	}
	r.packages(filepath.Join(local, "Packages"))
	for _, suffix := range []string{"Claude-Data", "Claude"} {
		r.metadata(filepath.Join(local, suffix))
	}
	if a := os.Getenv("APPDATA"); a != "" {
		r.metadata(filepath.Join(a, "Claude"))
	}
	for _, sub := range []string{"AnthropicClaude/resources", "Programs/Claude/resources"} {
		r.inspect(filepath.Join(local, sub), "Local", "", false)
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		r.inspect(filepath.Join(pf, "Claude/resources"), "Win32", "", false)
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32/WindowsPowerShell/v1.0/powershell.exe")
	if !filepath.IsAbs(ps) {
		r.Skipped++
		return
	}
	data, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); ConvertTo-Json -Compress -InputObject @(Get-AppxPackage -Name '*Claude*' | Where-Object { $_.Name -in 'Claude','AnthropicPBC.Claude' } | Select-Object InstallLocation,Version)").Output()
	var pkgs []struct{ InstallLocation, Version string }
	if err != nil || json.Unmarshal(data, &pkgs) != nil {
		r.Skipped++
		return
	}
	for _, p := range pkgs {
		r.msix(p.InstallLocation, p.Version)
	}
}
func scan(home string) result {
	r := result{Tool: release, UTC: time.Now().UTC().Format(time.RFC3339), Platform: runtime.GOOS + "/" + runtime.GOARCH, State: map[string]int{}}
	if runtime.GOOS == "windows" {
		r.windows()
	} else if runtime.GOOS == "darwin" {
		for _, base := range []string{"/Applications", filepath.Join(home, "Applications")} {
			r.inspect(filepath.Join(base, "Claude.app/Contents/Resources"), "macOS", "", false)
		}
		for _, name := range []string{"Claude", "Claude-Data"} {
			r.metadata(filepath.Join(home, "Library/Application Support", name))
		}
	} else {
		r.Skipped++
	}
	return r
}
func (r result) report(lang string) string {
	t := func(en, es string) string {
		if lang == "es" {
			return es
		}
		return en
	}
	var s strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&s, f+"\n", a...) }
	p("# De-Claude-Vaccum · %s\n", t("Local evidence report", "Informe de evidencia local"))
	p("v%s · %s · %s · **%s**\n", r.Tool, r.Platform, r.UTC, r.status())
	p("%s\n", t("Read-only inspection. Bundled software does not establish activation, transmission, injury or eligibility for a claim. This report is not legal advice.", "Inspección de solo lectura. El software incluido no demuestra activación, transferencia, daño ni derecho a reclamar. Este informe no constituye asesoría jurídica."))
	if r.Extended != nil {
		s.WriteString(r.Extended.report(t))
	}
	if r.status() == "INCOMPLETE" {
		p("**%s**\n", t("Incomplete coverage. Missing results must not be treated as absence.", "Cobertura incompleta. Los resultados faltantes no demuestran ausencia."))
	}
	if r.Extended != nil && r.Extended.Offline {
		return s.String()
	}
	p("## %s\n", t("Application files", "Archivos de aplicación"))
	if len(r.Bundles) == 0 {
		p("%s", t("No installation located in scope.", "No se localizó una instalación en el alcance."))
	}
	for _, b := range r.Bundles {
		p("### %s · %s %s\n", b.Source, t("version", "versión"), b.Version)
		if b.RawVersion != "" && b.RawVersion != b.Version {
			p("MSIX = %s\n", b.RawVersion)
		}
		if b.Listed {
			p("%s\n", t("Version matches the project's historical distribution list.", "La versión coincide con la lista histórica de distribución del proyecto."))
		}
		for _, a := range b.Files {
			stamp := ""
			if a.ModifiedUTC != "" {
				stamp = a.ModifiedUTC + " · "
			}
			p("- **%s** · %d bytes · %sSHA-256 %s", a.Name, a.Size, stamp, a.SHA256)
			if a.Markers != nil {
				for _, m := range markers {
					p("  - %s = %d", m, a.Markers[m])
				}
			} else {
				p("  - %s", t("Umber Finch file present.", "Archivo de Umber Finch presente."))
			}
		}
	}
	p("\n## %s\n", t("Profile metadata", "Metadatos del perfil"))
	p("- %s = %d", t("Data roots", "Carpetas de datos"), r.Roots)
	p("- %s = %d", t("Files enumerated", "Archivos enumerados"), r.Files)
	p("- %s = %d", t("Files under Cache", "Archivos en Cache"), r.CacheFiles)
	p("- %s = %d", t("Skipped checks, links or errors", "Comprobaciones omitidas, enlaces o errores"), r.Skipped)
	for _, k := range []string{"umber-finch.json", "umber-finch-2.json", "umber-finch-3.json", "umber-finch*"} {
		p("- %s = %d", k, r.State[k])
	}
	p("\n%s", t("Counts are literal byte matches or filenames. The wildcard counts other names only. This section covers metadata only. Extended checks, if selected, are listed separately. No state files does not rule out previous activity. A question mark means unknown version. LIMITED means only documented paths were checked.", "Los recuentos son cadenas literales o nombres de archivo. El comodín cuenta solo otros nombres. Esta sección solo cubre metadatos. Las comprobaciones ampliadas opcionales aparecen por separado. La ausencia de archivos de estado no descarta actividad previa. El signo de interrogación indica versión desconocida. LIMITED indica que solo se comprobaron las rutas documentadas."))
	p("\n%s", t("Preserve the original folder and SHA256SUMS. Document custody separately. Review before sharing with counsel.", "Conserve la carpeta original y SHA256SUMS. Documente la custodia por separado. Revise antes de compartir con su abogado."))
	return s.String()
}
func save(r result, dir, lang string) error {
	j, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	files := map[string][]byte{"evidence.json": j}
	if r.Extended != nil {
		files["timeline.csv"] = r.Extended.timeline()
		files["source-hashes.txt"] = r.Extended.hashes()
	}
	var sums strings.Builder
	for _, l := range []string{"en", "es"} {
		if lang == "both" || lang == l {
			files["report-"+l+".md"] = []byte(r.report(l))
		}
	}
	for _, name := range []string{"evidence.json", "report-en.md", "report-es.md", "timeline.csv", "source-hashes.txt", "SHA256SUMS"} {
		if name == "SHA256SUMS" {
			files[name] = []byte(sums.String())
		}
		data, ok := files[name]
		if !ok {
			continue
		}
		f, e := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(data)
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
		fmt.Fprintf(&sums, "%s  %s\n", digest(data), name)
	}
	return nil
}
func main() {
	home, e := os.UserHomeDir()
	if e != nil {
		os.Exit(1)
	}
	out := flag.String("out", filepath.Join(home, "scan-report"), "Parent folder / Carpeta de destino")
	lang := flag.String("lang", "both", "en | es | both")
	deep := flag.Bool("deep", false, "Local cache, telemetry and indicators / Caché, telemetría e indicadores")
	observe := flag.Int("observe", 0, "Passive sampling seconds (1-900) / Segundos de observación pasiva")
	browsers := flag.Bool("browsers", false, "Also inspect Chromium cache metadata / Incluir cachés Chromium")
	repos := flag.String("repos", "", "Optional project parent directory / Carpeta de proyectos opcional")
	version := flag.Bool("version", false, "Scanner version / Versión")
	offline := flag.String("blockfile", "", "Only inspect an exported blockfile directory / Solo analizar una carpeta blockfile exportada")
	gui := flag.Bool("gui", false, "Local interface / Interfaz local")
	flag.Parse()
	if len(os.Args) == 1 || *gui {
		if len(os.Args) > 1 && (flag.NFlag() != 1 || flag.NArg() != 0) {
			flag.Usage()
			os.Exit(2)
		}
		if e := serveGUI(home); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if *offline != "" && (*deep || *observe != 0 || *repos != "" || *browsers) {
		flag.Usage()
		os.Exit(2)
	}
	if *version {
		fmt.Println(release)
		return
	}
	if *observe < 0 || *observe > 900 || (!*deep && (*observe != 0 || *browsers || *repos != "")) {
		flag.Usage()
		os.Exit(2)
	}
	if (*lang != "both" && *lang != "en" && *lang != "es") || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	var r result
	if *offline != "" {
		if !separateOutput(*offline, *out) {
			fmt.Fprintln(os.Stderr, "Choose an output outside the input / Elija un destino fuera de la carpeta de origen")
			os.Exit(2)
		}
		r = exportedCache(*offline)
	} else {
		r = scan(home)
	}
	if *deep {
		fmt.Fprintln(os.Stderr, "Extended local review / Revisión local ampliada…")
		extend(&r, home, *repos, *browsers, *observe)
	}
	if os.MkdirAll(*out, 0700) != nil {
		fmt.Fprintln(os.Stderr, "Output unavailable / Destino no disponible")
		os.Exit(1)
	}
	dir, e := os.MkdirTemp(*out, time.Now().UTC().Format("20060102T150405Z")+"-")
	if e != nil || save(r, dir, *lang) != nil {
		fmt.Fprintln(os.Stderr, "Write failed / Error de escritura")
		os.Exit(1)
	}
	fmt.Println(r.summary(), "\n", dir)
	if r.status() == "INCOMPLETE" {
		os.Exit(3)
	}
}

func extend(r *result, home, repos string, browsers bool, observe int) {
	d := newDetail()
	local, roam := os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")
	mac := runtime.GOOS == "darwin"
	d.desktop(home, local, roam, mac)
	d.indicators(home, local, roam, repos)
	if browsers {
		d.browsers(home, local, mac)
	}
	if observe > 0 {
		fmt.Fprintf(os.Stderr, "TCP · %d s\n", observe)
	}
	d.system(observe)
	d.finish()
	for _, n := range d.Gaps {
		r.Skipped += n
	}
	r.Extended = d
}

func exportedCache(folder string) result {
	d := newDetail()
	d.Offline = true
	r := result{Tool: release, Platform: runtime.GOOS + "/" + runtime.GOARCH, UTC: time.Now().UTC().Format(time.RFC3339), Extended: d}
	d.blockfile(folder, "browser-export")
	d.finish()
	for _, n := range d.Gaps {
		r.Skipped += n
	}
	return r
}
