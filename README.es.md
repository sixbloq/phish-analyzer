# Phish Analyzer

**English** | [Español](README.es.md)

Analizador de phishing para correos en formato `.eml`, escrito en Python y
**100% offline**: no envía nada a ningún servicio, no requiere claves API y no
tiene dependencias externas.

## Características

- **Cabeceras**: discrepancias entre `From`, `Return-Path` y `Reply-To`, dominios
  punycode, TLD sospechosos y suplantación de marcas en el nombre mostrado.
- **Autenticación**: interpreta los resultados de `Authentication-Results` y
  `Received-SPF` (SPF, DKIM, DMARC).
- **Enlaces**: extrae URLs del cuerpo de texto y HTML, y detecta IPs literales,
  acortadores, punycode, credenciales embebidas, marcas en subdominios, TLDs
  abusados y texto de ancla que no coincide con el destino real.
- **Adjuntos**: ejecutables, documentos con macros, HTML/XML, comprimidos,
  doble extensión y trucos de caracteres RTL.
- **Contenido**: lenguaje de urgencia, formularios HTML y campos de contraseña.
- **Puntuación y veredicto**: `bajo`, `medio`, `alto` o `crítico`, con informe
  legible o JSON.

## Instalación

Requiere Python 3.10 o superior. No hace falta instalar nada:

```bash
git clone https://github.com/<tu-usuario>/phish-analyzer.git
cd phish-analyzer
python -m phishanalyzer --help
```

Opcionalmente, instala el comando `phishanalyzer` en tu PATH:

```bash
pip install -e .
```

## Uso

```bash
# Analizar un correo
python -m phishanalyzer correo.eml

# Varios correos a la vez, mostrando solo hallazgos medios o peores
python -m phishanalyzer *.eml --min-severity medium

# Guardar los informes en JSON
python -m phishanalyzer sospechoso.eml --json reporte.json
```

El código de salida es `1` si algún correo obtiene veredicto `alto` o `crítico`,
`2` si no se pudo leer algún archivo y `0` en caso contrario: se puede usar en
scripts o CI.

### Ejemplo de salida

```
=== tests/fixtures/phishing.eml ===
Asunto:     URGENTE: tu cuenta será suspendida
De:         PayPal Security <service@paypal-secure-account.tk>
Enlaces:    3 | Adjuntos: 1
Veredicto:  CRÍTICO (puntuación: 71)

Hallazgos:
  [ALTO     ] auth        SPF = fail (falló la autenticación del remitente)
  [ALTO     ] auth        DMARC = fail (falló la autenticación del remitente)
  [ALTO     ] content     El correo incluye un formulario HTML
  [ALTO     ] urls        El destino es una dirección IP literal  -> http://192.168.0.10/login.php
  [ALTO     ] attachments Adjunto ejecutable: .exe  -> factura.pdf.exe
  ...
```

## Cómo puntúa

Cada hallazgo suma según su gravedad: `bajo` 1, `medio` 3, `alto` 7,
`crítico` 12. El veredicto depende del total: 0–2 bajo, 3–9 medio, 10–19 alto,
20 o más crítico. Es una heurística: un correo legítimo puede disparar avisos
(por ejemplo, un boletín con enlaces a acortadores), así que usa el informe como
apoyo, no como sentencia.

## Estructura del proyecto

```
phish-analyzer/
├── phishanalyzer/
│   ├── parser.py      # .eml -> cabeceras, cuerpo, adjuntos
│   ├── urls.py        # extracción de URLs y heurísticas
│   ├── analyzer.py    # hallazgos, puntuación y veredicto
│   ├── cli.py         # argumentos e informes
│   └── __main__.py    # permite `python -m phishanalyzer`
├── tests/
│   ├── fixtures/      # correos de ejemplo (phishing y legítimo)
│   └── test_phishanalyzer.py
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Aviso legal

Analiza solo correos que te hayan llegado a ti o sobre los que tengas permiso.
No uses esta herramienta para interceptar comunicaciones de terceros.

## Licencia

MIT. Ver [LICENSE](LICENSE).
