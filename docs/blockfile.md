# Chromium blockfile · v1.3.0

[English](#english) · [Español](#español) · [Download / Descargar](https://github.com/Anoth3rHellsing/De-Claude-Vaccum/releases/tag/v1.3.0) · [Full guide / Guía completa](extended.md)

## English

The reader supports the Chromium disk cache blockfile layout with index versions 2.0, 2.1 and 3.0. This includes caches under Cache and Cache/Cache_Data. Browser scanning is optional. Check the release SHA-256 first. Use the correct binary for your operating system and architecture. Do not share your cache or real reports in GitHub issues.

**Local scan.** On Windows x64, from the directory containing the executable:

```powershell
.\DeClaudeVaccum-Scan-windows-amd64.exe -deep -browsers -lang both -out .\private-reports
```

For a passive TCP sample, add `-observe 180`. Neither the historical cache nor a short TCP sample can establish that transmission continues. Desktop caches are included with `-deep`. Browser profiles require `-browsers`.

**Offline scan.** If you already have an authorized local copy, pass the directory containing index, data_0, data_1 and any other data_N and f_xxxxxx files. Preserve the complete set together. Choose a separate private output folder. The scanner rejects output within the source. Do not combine `-blockfile` with `-deep`, `-browsers`, `-repos` or `-observe`. This mode only reads the specified directory and does not inspect the installed app, other profiles, registry or TCP activity.

```powershell
.\DeClaudeVaccum-Scan-windows-amd64.exe -blockfile 'D:\Evidence\Cache_Data' -lang en -out .\private-reports
```

```bash
./DeClaudeVaccum-Scan-darwin-arm64 -blockfile "/Volumes/Evidence/Cache_Data" -lang both -out ./private-reports
```

**Read the coverage section first.** Detected locations are not necessarily readable. An access denial, inconsistent snapshot or unsupported version produces a gap, INCOMPLETE and exit 3. If data are unavailable, a zero count says nothing about earlier activity. The scanner does not close browsers, change permissions, elevate privileges, repair caches or recover deleted records. If a preservation obligation applies, ask a qualified examiner before touching source data.

## Español

Se admite el formato de caché blockfile de Chromium con índices 2.0, 2.1 y 3.0 en Cache y Cache/Cache_Data. Verifica primero el SHA-256 publicado y elige el ejecutable de tu sistema y arquitectura. No compartas cachés ni informes reales en GitHub.

**Análisis local.** Desde la carpeta del ejecutable en Windows x64:

```powershell
.\DeClaudeVaccum-Scan-windows-amd64.exe -deep -browsers -lang es -out .\informes-privados
```

Añade `-observe 180` para tomar muestras pasivas de TCP. Una caché histórica o una muestra breve no permiten determinar si continúan los envíos. Las cachés de Claude Desktop se incluyen con `-deep`. Los perfiles de navegador requieren `-browsers`.

**Análisis de una copia.** Si ya dispones de una copia local autorizada, indica la carpeta que contiene index, data_0, data_1 y los demás data_N y f_xxxxxx. Conserva el conjunto completo. Elige una carpeta privada de salida separada. Se rechaza guardar resultados dentro de la fuente. El modo `-blockfile` es independiente de `-deep`, `-browsers`, `-repos` y `-observe`. Solo revisa la carpeta indicada, sin consultar la instalación, otros perfiles, el registro ni TCP.

```powershell
.\DeClaudeVaccum-Scan-windows-amd64.exe -blockfile 'D:\Evidencia\Cache_Data' -lang both -out .\informes-privados
```

**Revisa primero la cobertura.** Detectar una ubicación no implica haber podido leerla. Si el acceso está denegado, la captura es inconsistente o la versión es incompatible, el informe muestra una limitación, INCOMPLETE y código 3. Un recuento cero en estas circunstancias no descarta actividad anterior. La herramienta no cierra navegadores, cambia permisos, eleva privilegios, repara cachés ni restaura entradas borradas. Si existen obligaciones de conservación, consulta antes con un perito.

## Counters / Contadores

| Key / Clave | Meaning / Interpretación |
|---|---|
| blockfile.detected | Candidate directories, including explicitly supplied input / Carpetas candidatas, incluida la indicada manualmente |
| blockfile.indexes | Readable index headers with supported layout / Cabeceras legibles de formato compatible |
| blockfile.rows | Active indexed entries with readable keys, including unrelated sites / Entradas activas con clave legible, incluidos otros sitios |
| blockfile.https | Parsed HTTPS keys / Claves HTTPS interpretadas |
| blockfile.candidates | Matching host candidates passed to the metadata classifier / Candidatos enviados al clasificador local por dominio |
| blockfile.inactive | Non-normal entries skipped / Entradas no activas omitidas |
| blockfile.denied, missing, read | Permission, missing file or read gap / Permisos, archivo ausente o fallo de lectura |
| blockfile.invalid, cycle, bucket, version | Invalid range, repeated address, bucket mismatch or unsupported version / Rango inválido, dirección repetida, índice incoherente o versión no compatible |
| blockfile.unclean, changed, corruption, ranking | Possible concurrent use, inconsistency or unreliable last-use time / Posible uso concurrente, incoherencia o último uso no fiable |
| blockfile.noHeaders, unknownHTTP, noParsedHTTPS, limit | Missing metadata, unrecognized status or keys, or safety bound / Faltan metadatos, estado o claves no reconocidos, o límite de lectura |

## Scope and verification / Alcance y verificación

The reader traverses index buckets and collision links, checks file headers, allocation bits, bounds and chain cycles, and accepts inline, multiblock and external keys. For relevant hosts it reads stream 0 metadata, declared stream 1 size and a linked clean ranking timestamp when available. It does not request the stream 1 body. The source digest covers the index only. File stability checks are best effort, not an atomic snapshot or full integrity certification. No claim about the content of a message can be made from a cache entry. Distinct URLs are deduplicated across sources. A browser record does not identify which application initiated the request.

El lector recorre el índice y sus cadenas, comprueba cabeceras, asignación de bloques, límites y ciclos. Admite claves internas, en varios bloques o externas. Para dominios de interés lee los metadatos del flujo 0, el tamaño declarado del flujo 1 y, cuando es fiable, la fecha de último uso. No solicita el cuerpo del flujo 1. La huella de la fuente cubre solo el índice. Las verificaciones de estabilidad no garantizan una instantánea atómica ni la integridad total. Estos registros no prueban el contenido de un mensaje. Se deduplican URL entre fuentes. Un registro de navegador no identifica la aplicación que originó la solicitud.

Limits / Límites: 4,194,304 buckets, 500,000 unique entry addresses, 512 MiB of referenced regions per cache, 1 MiB per long key including terminator or response metadata. The reader does not scan unallocated blocks / No se recorren bloques sin asignar.

Run synthetic tests from scanner / Desde scanner, ejecutar las pruebas sintéticas:

```text
go test -count=1 -run TestBlockfile -v
go test -count=1 -cover ./...
go vet ./...
```

Release checks used Chromium's public [good_2_0](https://chromium.googlesource.com/chromium/src/+/main/net/data/cache_tests/good_2_0/) and [good_2_1](https://chromium.googlesource.com/chromium/src/+/main/net/data/cache_tests/good_2_1/) fixtures separately from synthetic tests. Version 3.0 is covered by synthetic cases. / Las pruebas públicas 2.0 y 2.1 se verificaron aparte. La versión 3.0 se comprobó con datos sintéticos.

[Reader / Lector](../scanner/blockfile.go) · [Synthetic fixtures / Casos sintéticos](../scanner/blockfile_test.go) · Chromium [index and entry layout](https://chromium.googlesource.com/chromium/src/+/main/net/disk_cache/blockfile/disk_format.h), [block headers](https://chromium.googlesource.com/chromium/src/+/main/net/disk_cache/blockfile/disk_format_base.h), [addresses](https://chromium.googlesource.com/chromium/src/+/main/net/disk_cache/blockfile/addr.h).
