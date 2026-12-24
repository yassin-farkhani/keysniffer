# Keysniffer

![built with AI assistance](https://img.shields.io/badge/built%20with-AI%20assistance-b8de3f?labelColor=1c2a26)

[English](README.md) | **Español**

Keysniffer es una herramienta de línea de comandos que detecta secretos
incluidos en el código fuente: claves de API, tokens de acceso, claves privadas
y contraseñas. Analiza los archivos de un directorio, el historial completo de
un repositorio Git o solo los cambios preparados para el siguiente commit, de
modo que sirve tanto para auditar un proyecto existente como para impedir
nuevas filtraciones antes de que se confirmen.

La detección combina dos enfoques. Las reglas para formatos conocidos (AWS,
GitHub, GitLab, Stripe, Slack, npm, PyPI y otros) identifican un secreto por su
estructura. Una regla genérica cubre las credenciales sin un formato
reconocible: busca valores de alta entropía asignados a variables como
`password`, `secret`, `token` o `api_key`, y descarta marcadores de posición y
referencias a variables de entorno.

Cada hallazgo incluye una guía de remediación: cómo revocar o rotar ese tipo de
secreto y qué más hacer según si está solo en un archivo, preparado para commit
o ya forma parte del historial de Git. Los resultados se pueden obtener como
informe de texto, en JSON o en SARIF para GitHub code scanning. Los secretos se
muestran siempre enmascarados y nunca se guardan en claro.

![Keysniffer detecta una clave de Stripe, bloquea un commit con un token de Slack y analiza el historial de Git](docs/demo.gif)

## Instalación

Keysniffer necesita Python 3.11 o posterior, y Git para analizar el historial o
los cambios preparados. Está probado en Windows y Linux.

```bash
pip install git+https://github.com/yassin-farkhani/keysniffer@v0.1.0
```

Con [pipx](https://pipx.pypa.io), sustituye `pip` por `pipx` para instalarlo
como comando independiente, aislado de otros proyectos.

## Uso

```bash
keysniffer scan ruta/al/proyecto             # archivos de una carpeta
keysniffer scan ruta/al/proyecto --history   # todos los commits
keysniffer scan ruta/al/proyecto --staged    # cambios a punto de confirmarse
```

Códigos de salida: `0` sin secretos, `1` con secretos, `2` error.

Opciones de `keysniffer scan [PATH]`:

| Opción | Descripción |
|---|---|
| `--rules FILE` | Usa un archivo de reglas TOML propio en lugar de las reglas incluidas. |
| `--history` | Analiza todos los commits del historial de Git en lugar de los archivos del disco. |
| `--staged` | Analiza solo los cambios preparados para el siguiente commit. |
| `--ignore-file FILE` | Lee las rutas que se deben omitir de `FILE` en lugar de `.keysnifferignore`. |
| `--baseline FILE` | Lee los hallazgos conocidos de `FILE` en lugar de `.keysniffer-baseline.json`. |
| `--no-ignore` | Informa de todo: no se aplican comentarios de exclusión, archivo de exclusiones ni baseline. |
| `--format json\|sarif` | Muestra el informe en JSON o SARIF en lugar de texto. |
| `-o FILE`, `--output FILE` | Escribe el informe en `FILE` en UTF-8 en lugar de en la consola. |

## Secretos detectados

| Regla | Detecta | Gravedad |
|---|---|---|
| `aws-access-key-id` | IDs de claves de acceso de AWS (`AKIA…`, `ASIA…`) | high |
| `github-token` | Tokens de acceso personal, OAuth y de aplicación de GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) | high |
| `github-fine-grained-token` | Tokens de acceso personal de granularidad fina de GitHub (`github_pat_`) | high |
| `private-key` | Claves privadas en formato PEM (RSA, EC, OpenSSH, PGP…) | critical |
| `slack-token` | Tokens de bot, usuario y aplicación de Slack (`xox…`) | high |
| `stripe-live-key` | Claves secretas y restringidas de producción de Stripe (`sk_live_`, `rk_live_`) | critical |
| `google-api-key` | Claves de API de Google (`AIza…`) | medium |
| `gitlab-token` | Tokens de acceso personal de GitLab (`glpat-`) | high |
| `npm-token` | Tokens de acceso de npm (`npm_`) | high |
| `pypi-token` | Tokens de subida de PyPI (`pypi-`) | high |
| `jwt` | JSON Web Tokens (`eyJ…`) | medium |
| `generic-secret` | Valores de alta entropía asignados a variables con nombre de credencial | medium |

Las reglas están definidas en [`default_rules.toml`](src/keysniffer/default_rules.toml).
Con `--rules FILE` se puede usar un archivo de reglas propio con el mismo
formato.

## Demo

`demo/make_demo.py` crea un pequeño repositorio Git con secretos falsos que
activan todas las reglas incluidas. Hay que ejecutarlo desde un clon de este
repositorio:

```bash
python demo/make_demo.py ../keysniffer-demo
keysniffer scan ../keysniffer-demo             # 8 findings, 1 ignored
keysniffer scan ../keysniffer-demo --history   # 11 findings, 1 ignored
keysniffer scan ../keysniffer-demo --staged    # 1 finding
```

Cuatro de los secretos se eliminaron en el último commit, por lo que solo
aparecen con `--history`. Otro está preparado para commit, pero sin confirmar.
El repositorio contiene también marcadores de posición y tokens de prueba que
no se notifican, y `--no-ignore` muestra los que están silenciados por un
comentario o por `.keysnifferignore`. Los secretos se construyen al ejecutar el
script, de modo que este repositorio no almacena ningún token completo.

## Análisis del historial de Git

Eliminar un secreto en un commit nuevo no lo elimina del repositorio: los
commits anteriores lo siguen conteniendo y cualquiera que tenga un clon puede
leerlos. `--history` analiza las líneas añadidas por cada commit alcanzable
desde `HEAD`, y cada hallazgo indica el commit, la fecha y el autor que lo
introdujo:

```text
[HIGH]      github-token  deploy.yml:4:15
            GitHub personal access, OAuth or app token
            ghp_********************************0000
            commit 98a9e6a3 on 2026-12-15 by Jane Doe <jane@example.com>
```

Cada secreto se informa una sola vez, en el commit que lo añadió. Renombrar el
archivo o borrar la línea después no lo vuelve a mostrar. Si se analiza un
subdirectorio, el historial se limita a ese directorio. Los comentarios de
exclusión, `.keysnifferignore` y la baseline se aplican igual que al analizar
archivos.

`--staged` analiza lo que `git commit` registraría en ese momento: las líneas
añadidas en el índice, no los archivos del disco. Un secreto que se preparó y
después se eliminó del archivo sin volver a ejecutar `git add` se sigue
detectando, porque se incluiría en el commit. El comando termina con código
`1` cuando encuentra un secreto, por lo que puede bloquear un commit desde un
hook de pre-commit.

## Hook de pre-commit

Para comprobar cada commit automáticamente, instala el hook de Git:

```bash
keysniffer install-hook
```

Esto crea un hook `pre-commit` que ejecuta `keysniffer scan --staged` antes de
cada commit y lo rechaza si encuentra un secreto. El hook llama por su ruta
completa al intérprete de Python con el que se instaló, por lo que también
funciona desde editores y terminales en los que el entorno virtual no está
activo. Respeta `core.hooksPath` y no sustituye un hook existente instalado por
otra herramienta salvo que se indique `--force`. `keysniffer install-hook
--uninstall` lo elimina, y `git commit --no-verify` omite la comprobación en un
commit concreto.

Los proyectos que usan el framework [pre-commit](https://pre-commit.com) pueden
añadir Keysniffer a `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/yassin-farkhani/keysniffer
    rev: v0.1.0
    hooks:
      - id: keysniffer
```

## GitHub Actions

Keysniffer puede ejecutarse en CI y publicar sus resultados como alertas de
code scanning en la pestaña **Security and quality** del repositorio. Este workflow analiza
el historial completo de Git en cada push y pull request:

```yaml
name: Secret scan

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v7
        with:
          python-version: "3.x"
      - run: python -m pip install git+https://github.com/yassin-farkhani/keysniffer@v0.1.0
      - run: keysniffer scan . --history --format sarif -o keysniffer.sarif
      - if: always() && hashFiles('keysniffer.sarif') != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: keysniffer.sarif
          category: keysniffer
```

`fetch-depth: 0` descarga el historial completo; sin él, `--history` solo ve el
último commit. El trabajo falla cuando encuentra secretos, y el paso de subida
se ejecuta igualmente (`always()`) para que las alertas se publiquen. La subida
necesita el permiso `security-events: write`, que GitHub no concede a los pull
requests que vienen de forks. Este repositorio ejecuta el mismo workflow sobre
sí mismo, en [`.github/workflows/secret-scan.yml`](.github/workflows/secret-scan.yml).

## Guía de remediación

Después de los hallazgos, el informe muestra los pasos para resolverlos,
agrupados por regla para que cada conjunto de pasos aparezca una sola vez. Los
pasos de cada regla indican dónde revocar o rotar el secreto (por ejemplo, la
consola de IAM para las claves de AWS o `npm token revoke` para los tokens de
npm) y qué revisar después. A continuación se muestran pasos generales,
adaptados a lo que se ha analizado:

- **Archivos:** mover el valor a una variable de entorno o a un gestor de
  secretos, y comprobar con `--history` si llegó a confirmarse en algún commit.
- **Cambios preparados:** el secreto todavía no se ha confirmado, así que basta
  con eliminarlo y volver a preparar el archivo, salvo que se haya compartido
  por otra vía.
- **Historial de Git:** revocar primero el secreto, ya que reescribir el
  historial no deshace la exposición, y después, si se desea, eliminarlo del
  historial con `git filter-repo`.

La misma guía se incluye en el informe JSON (`remediation` en cada hallazgo y
`next_steps`) y en la ayuda de cada regla que GitHub muestra con las alertas de
code scanning. Las reglas propias pueden definir sus pasos con una lista
`remediation` en el archivo de reglas.

## Formatos de salida

### JSON

`--format json` genera un informe estructurado para scripts y pipelines de CI.
Los secretos aparecen enmascarados como en el informe de texto, y cada hallazgo
incluye un `fingerprint` SHA-256 que lo identifica sin exponer el valor.

```json
{
  "tool": { "name": "keysniffer", "version": "0.1.0" },
  "scan": { "mode": "files", "root": ".", "files_scanned": 8, "files_skipped": 0, "commits_scanned": null },
  "summary": { "findings": 1, "by_severity": { "critical": 0, "high": 1, "medium": 0, "low": 0 }, "ignored": 0, "baselined": 0 },
  "findings": [
    {
      "rule_id": "github-token",
      "description": "GitHub personal access, OAuth or app token",
      "severity": "high",
      "path": "deploy.yml",
      "line": 4,
      "column": 15,
      "secret": "ghp_********************************0000",
      "fingerprint": "b4169d08...",
      "commit": null,
      "remediation": ["Delete the token at https://github.com/settings/tokens. ..."]
    }
  ],
  "next_steps": ["Move the value out of the code: ..."]
}
```

`commit` contiene `sha`, `author`, `email` y `date` al analizar con
`--history`. Los contadores que no aplican al modo de análisis valen `null`.

En Windows PowerShell 5.1, redirigir con `>` guarda el archivo en UTF-16. Usa
`-o report.json` para escribirlo en UTF-8.

### SARIF

`--format sarif` genera [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html),
el formato que usa GitHub code scanning para mostrar alertas en la pestaña
**Security and quality**.

```bash
keysniffer scan . --format sarif -o keysniffer.sarif
```

Cada alerta apunta al archivo, la línea y las columnas del secreto, con el
valor enmascarado en el mensaje. Las gravedades se corresponden con los niveles
de SARIF (`critical` y `high` con `error`, `medium` con `warning`, `low` con
`note`) y con la puntuación `security-severity` de GitHub. Las huellas no
dependen del número de línea, así que mover código no genera alertas nuevas
para el mismo secreto. Con `--history`, cada alerta indica además el commit que
introdujo el secreto.

## Gestión de falsos positivos

**Líneas concretas.** Añade `keysniffer:ignore` en cualquier parte de la línea,
normalmente en un comentario. Para ignorar solo algunas reglas, indica sus IDs:

```python
TEST_TOKEN = "..."  # keysniffer:ignore
API_KEY = "..."     # keysniffer:ignore[generic-secret]
```

**Archivos y directorios.** Crea un archivo `.keysnifferignore` en el
directorio analizado. Usa la sintaxis de `.gitignore`: `*`, `**`, `?`, `[abc]`,
una `/` final para directorios, una `/` inicial para anclar el patrón a la raíz
y `!` para volver a incluir una ruta.

```gitignore
# Datos de prueba con credenciales falsas, salvo un archivo
tests/fixtures/*
!tests/fixtures/real-config.yml
*.min.js
```

Como en Git, no se puede volver a incluir un archivo si su directorio padre
está excluido. Usa `tests/fixtures/*` en lugar de `tests/fixtures/` cuando
necesites un patrón con `!`.

**Hallazgos conocidos.** Al incorporar Keysniffer a un proyecto existente, se
pueden registrar los hallazgos actuales en una baseline e ir resolviéndolos
con el tiempo. A partir de ahí, `scan` solo informa de hallazgos nuevos:

```bash
keysniffer baseline ruta/al/proyecto   # genera .keysniffer-baseline.json
keysniffer scan ruta/al/proyecto       # 0 findings, 5 in baseline
```

La baseline guarda la regla, el archivo y un hash SHA-256 de cada secreto,
nunca el secreto en sí. El hash de un token aleatorio largo no se puede
revertir, pero una contraseña corta o común sí podría adivinarse a partir de
él, así que esas conviene rotarlas en lugar de añadirlas a la baseline. Los
números de línea se guardan solo como referencia, y un secreto conocido que
cambia de línea se sigue reconociendo. Ejecuta `keysniffer baseline` de nuevo
para actualizarla después de resolver hallazgos. El comando acepta `--rules`,
`--ignore-file`, `--no-ignore` y `--output FILE`.

Los hallazgos ignorados y los incluidos en la baseline se siguen contando en el
resumen, de modo que nunca quedan ocultos del todo. Usa `--no-ignore` para
revisarlos todos.

## Cómo funciona

- **Las reglas son datos.** Cada regla del archivo TOML tiene una expresión
  regular, una gravedad, unos pasos de remediación y algunas palabras clave.
  Una línea solo se comprueba con una regla si contiene alguna de sus palabras
  clave, lo que evita ejecutar todas las expresiones en todas las líneas.
- **Un mismo escáner para todos los orígenes.** La misma función analiza el
  texto de archivos, commits y cambios preparados. En el caso de Git recibe
  solo las líneas añadidas, extraídas de la salida de `git log -p` o
  `git diff --cached`.
- **La entropía nunca se usa sola.** La entropía de Shannon mide lo aleatorio
  que parece un valor, pero un identificador normal puede puntuar tanto como
  una clave real. Por eso la regla genérica exige además un nombre de variable
  sospechoso y al menos 12 caracteres, y descarta marcadores de posición y
  referencias a código.
- **Las reglas específicas tienen prioridad.** Cuando dos reglas coinciden en
  el mismo texto solo se notifica la primera, y la genérica es siempre la
  última.
- **Sin acceso a la red.** Keysniffer no envía datos a ningún sitio. Su única
  dependencia es [Rich](https://github.com/Textualize/rich), para la salida por
  consola.

## Limitaciones

Que un análisis no dé hallazgos no garantiza que un proyecto no tenga secretos.

**Detección**

- Keysniffer no comprueba si una credencial sigue activa.
- La regla genérica no detecta contraseñas de menos de 12 caracteres o sin
  dígitos, ni valores asignados a variables con un nombre que no lo sugiera.
- El texto se analiza línea a línea. No se detectan secretos codificados,
  cifrados o construidos a partir de varios trozos.
- Se omiten los archivos binarios, incluidas las imágenes y los comprimidos, y
  los archivos del disco de más de 1 MB. Tampoco se analizan carpetas de
  dependencias o de compilación como `node_modules`, `.venv`, `dist` y `build`.

**Historial de Git**

- Solo se analizan los commits alcanzables desde `HEAD`. Las demás ramas hay
  que activarlas y analizarlas por separado, y los stashes no se cubren.
- Los cambios hechos al resolver un merge no se analizan, porque `git log` no
  los muestra.
- Un clon superficial solo contiene una parte del historial. Ejecuta antes
  `git fetch --unshallow`.
- Git trata los archivos UTF-16 como binarios, así que solo se analizan en
  disco.

## Desarrollo

```bash
git clone https://github.com/yassin-farkhani/keysniffer
cd keysniffer
python -m pip install -e ".[dev]"
python -m pytest
```

GitHub Actions ejecuta los tests en cada push y pull request, en Linux y
Windows, con Python 3.11 (la versión mínima compatible) y la última versión
publicada de Python. Un segundo workflow analiza el historial del propio
repositorio con Keysniffer y sube los resultados a code scanning.

Para informar de una vulnerabilidad en el propio Keysniffer, consulta
[SECURITY.md](SECURITY.md).

## Licencia

[MIT](LICENSE)
