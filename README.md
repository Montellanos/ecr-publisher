# ecr-publisher

CLI en Python con Typer que construye, escanea y publica tus imágenes Docker en [Amazon ECR Public](https://gallery.ecr.aws).

## Instalación

Requiere Python 3.10 o superior, Docker y [Trivy](https://trivy.dev). Instálalo con [pipx](https://pipx.pypa.io):

```bash
pipx install ecr-publisher
```

Para trabajar en el código, instálalo desde una copia del repositorio:

```bash
git clone https://github.com/Montellanos/ecr-publisher.git
cd ecr-publisher
python3 -m venv .venv
source .venv/bin/activate   # en Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

## Uso

```bash
ecr-publisher configure            # elige un perfil o ingresa tus llaves
ecr-publisher publish              # todas las imágenes del repositorio actual
ecr-publisher push mi-app:1.0      # una sola imagen
```

**Las imágenes quedan visibles para todo el mundo.** Antes de publicar verás la cuenta de AWS y se te pedirá confirmación (`--yes` la omite).

### Publicar un repositorio de imágenes

`publish` espera una carpeta por imagen y, dentro, una por versión con el nombre del tag:

```
images/
├── nginx/
│   ├── README.md            # "Acerca de" en la galería
│   ├── USAGE.md             # "Uso" en la galería
│   ├── logo.png
│   └── 1.30-alpine3.25/
│       └── Dockerfile       # -> <prefijo>/nginx:1.30-alpine3.25
└── go/
    └── runtime/
        └── 1.27-alpine3.25/
            └── Dockerfile   # -> <prefijo>/go-runtime:1.27-alpine3.25
```

Cada ejecución procesa **todas** las imágenes, también las ya publicadas, para mantenerlas al día. Las carpetas nuevas se incluyen solas.

Por cada imagen construye desde cero (sin caché y con la imagen base recién descargada), escanea con Trivy, crea el repositorio si falta, sube la imagen y actualiza su ficha. La descripción sale de `LABEL description="..."`. Si una imagen falla, las demás continúan.

```bash
ecr-publisher publish --dry-run                    # construye y escanea, sin usar AWS
ecr-publisher publish --only nginx --only node
ecr-publisher publish ./mi-repo --namespace mi-nombre
```

El prefijo se pregunta la primera vez y se recuerda. Las imágenes se construyen y publican solo para `linux/amd64`; `push` rechaza las de otra plataforma. Se construyen sin provenance, para que cada tag sea un solo manifiesto.

### Publicar una sola imagen

```bash
ecr-publisher push mi-app:1.0 --build .
ecr-publisher push mi-app:1.0 --build . --file Dockerfile.prod
ecr-publisher push mi-app:1.0 --repo otro --tag v1
```

### Escaneo de seguridad

Las vulnerabilidades **no impiden publicar**: se informan. Así una imagen con problemas sin solución oficial recibe igual las correcciones que sí existen. El reporte indica, por paquete, los CVE y la versión que los corrige, o "sin corrección".

`publish` también agrega ese reporte a la ficha pública de la galería, al final del texto de `README.md`. Si la imagen no tiene `README.md`, solo lo verás en la terminal.

Por defecto se informan las severidades altas y críticas; cámbialo con `--severity`. Los secretos de esas severidades y un escaneo fallido **sí impiden publicar**. `--skip-scan` omite el escaneo por completo.

En `publish`, un [`.trivyignore`](https://trivy.dev/docs/latest/configuration/filtering/) junto al Dockerfile oculta del reporte los CVE que indiques.

## Credenciales

Se usa la primera que exista:

1. `--profile`
2. Las variables `AWS_ACCESS_KEY_ID` o `AWS_PROFILE`
3. El perfil elegido con `configure`
4. Si no hay ninguna, se te piden al publicar

Las llaves nuevas se verifican y se guardan como un perfil en `~/.aws/credentials`, el archivo estándar de AWS, en texto plano. No uses las llaves del usuario root: crea un usuario de IAM con estos permisos:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "ecr-public:GetAuthorizationToken",
      "sts:GetServiceBearerToken",
      "ecr-public:DescribeRepositories",
      "ecr-public:DescribeImages",
      "ecr-public:GetRepositoryCatalogData",
      "ecr-public:PutRepositoryCatalogData",
      "ecr-public:CreateRepository",
      "ecr-public:BatchCheckLayerAvailability",
      "ecr-public:InitiateLayerUpload",
      "ecr-public:UploadLayerPart",
      "ecr-public:CompleteLayerUpload",
      "ecr-public:PutImage"
    ],
    "Resource": "*"
  }]
}
```

## Códigos de salida

| Código | Significado |
| --- | --- |
| 0 | Todo salió bien |
| 1 | Alguna imagen falló o cancelaste |
| 2 | El comando está mal escrito |

## Estructura

```
ecr-publisher/
├── pyproject.toml
├── src/ecr_publisher/
│   ├── cli.py       # Recibe los comandos
│   ├── aws.py       # Habla con ECR Public
│   ├── project.py   # Encuentra las imágenes del repositorio
│   ├── scanner.py   # Ejecuta Trivy
│   ├── spanish.py   # Traduce los textos de Typer
│   ├── docker.py    # Ejecuta Docker
│   ├── config.py    # Guarda el perfil y las llaves
│   └── errors.py
└── tests/
```

## Licencia

[MIT](https://github.com/Montellanos/ecr-publisher/blob/main/LICENSE)
