# MedCrypt-128

Sistema académico de cifrado simétrico por bloques de **128 bits** diseñado para proteger expedientes clínicos y datos personales almacenados en reposo dentro de un entorno aislado (`sandbox/`).

> **Aviso Ético y Académico:** Este proyecto fue desarrollado con fines estrictamente educativos para la asignatura de *Criptografía Aplicada*. No debe utilizarse para proteger información médica o sensible en entornos de producción reales.

---

## Arquitectura Criptográfica

* **Tipo de cifrado:** Cifrado simétrico por bloques de 128 bits (16 bytes).
* **Estructura interna:** Red de Feistel balanceada de **16 rondas** con función interna **ARX** (*Add-Rotate-XOR* en \(\mathbb{Z}_{2^{64}}\): XOR bit a bit, suma modular y rotaciones circulares de 13 y 29 bits).
* **Modo de operación:** Encadenamiento de bloques **CBC** (*Cipher Block Chaining*) con Vector de Inicialización (`IV`) aleatorio de 16 bytes por archivo y relleno estándar **PKCS#7**.
* **Integridad y Autenticación:** Esquema **Encrypt-then-MAC** mediante `HMAC-SHA256` utilizando una clave independiente de 128 bits (`K_mac`), generando paquetes binarios con extensión `.mcry`.

---

## Estructura del Repositorio

```text
MedCrypt-128/
├── docs/
│   └── Readme.Md                    # Documentación técnica e instrucciones de uso
├── escrow/
│   └── recovery.enc                 # Respaldo cifrado de la semilla maestra
├── lab_files/
│   └── expediente_muestra.txt       # Archivo de texto de prueba (solo lectura)
├── sandbox/                         # ÚNICO directorio operativo permitido
│   ├── .key                         # Semilla maestra activa (256 bits)
│   ├── expediente_muestra.txt       # Expediente de prueba en texto plano
│   └── expediente_muestra.txt.mcry  # Expediente cifrado y autenticado
├── src/
│   └── medcrypt.py                  # Núcleo criptográfico, modo CBC/HMAC y CLI
├── tests/
│   └── test_medcrypt.py             # Suite de pruebas unitarias automatizadas
└──execution.log                    # Bitácora automática de auditoría y eventos
```

---

## Requisitos

* **Python 3.8** o superior.
* No requiere librerías externas para ejecutar el cifrador ni los tests (utiliza únicamente la biblioteca estándar de Python: `os`, `sys`, `struct`, `hashlib`, `hmac`, `getpass`, `unittest`).

---

## Uso de la Interfaz de Línea de Comandos (CLI)

Todos los comandos se ejecutan desde la raíz del proyecto (`MedCrypt-128/`):

### 1. Inicializar claves y custodia (`init`)
Genera una semilla aleatoria de 256 bits (`128 bits K_master` + `128 bits K_mac`) mediante `os.urandom(32)`, almacena la clave activa en `sandbox/.key` y crea el respaldo cifrado en `escrow/recovery.enc`:

```bash
python src/medcrypt.py init
```
*(El sistema solicitará una frase de paso administrativa por consola sin mostrar caracteres en pantalla).*

### 2. Cifrar un archivo (`encrypt`)
Copia un archivo de prueba dentro de `sandbox/` y ejecútalo:

```bash
python src/medcrypt.py encrypt sandbox/expediente_muestra.txt
```
* **Salida:** Genera `sandbox/expediente_muestra.txt.mcry` con la estructura `["MCRY" (4B) || 0x01 (1B) || IV (16B) || Texto Cifrado C || HMAC-SHA256 (32B)]`.

### 3. Descifrar un archivo (`decrypt`)
Verifica primero la etiqueta `HMAC-SHA256` en tiempo constante; si el archivo es íntegro y la clave es válida, reconstruye el archivo original dentro de `sandbox/`:

```bash
python src/medcrypt.py decrypt sandbox/expediente_muestra.txt.mcry
```

### 4. Ejecutar pruebas y métricas (`test`)
Ejecuta la validación de reversibilidad SHA-256, detección de manipulación de bits (HMAC), efecto avalancha (1,000 ensayos), entropía de Shannon y tiempos de ejecución:

```bash
python src/medcrypt.py test
```

---

## Confinamiento Obligatorio en `sandbox/`

Por política de seguridad del proyecto, **MedCrypt-128 tiene estrictamente prohibido leer o escribir archivos fuera del directorio `sandbox/`**:

1. Antes de cualquier operación de entrada/salida, la función `validar_sandbox()` resuelve la ruta canónica absoluta (`os.path.abspath`) y verifica que pertenezca exclusivamente a `sandbox/`.
2. Si se intenta operar sobre rutas externas o mediante *Path Traversal* (por ejemplo, `python src/medcrypt.py encrypt ../archivo.txt`), el programa **aborta inmediatamente con código de salida `2`**, muestra una alerta en `stderr` y registra el incidente en `execution.log`.

---

## Procedimiento de Custodia y Recuperación de Clave (*Key Escrow*)

Para evitar la pérdida definitiva de expedientes clínicos ante el borrado o extravío de `sandbox/.key`, el comando `init` genera el archivo **`escrow/recovery.enc`**:

1. **Formato de `escrow/recovery.enc`:**
   ```text
   [ Salt aleatorio (16 bytes) || Paquete .mcry con la semilla maestra cifrada (85 bytes) ]
   ```
2. **Proceso de generación:**
   * Se genera un `salt` aleatorio de 16 bytes (`os.urandom(16)`).
   * A partir de la frase de paso administrativa y el `salt`, se deriva una llave envolvente de 256 bits (`128b K_enc` + `128b K_mac`) utilizando **PBKDF2-HMAC-SHA256** con **200,000 iteraciones**.
   * La semilla maestra original (32 bytes) se cifra usando el propio algoritmo `cifrar_paquete_mcry()` y se guarda junto al `salt` en `escrow/recovery.enc`.
3. **Procedimiento de recuperación ante contingencia:**
   * Leer los primeros 16 bytes de `escrow/recovery.enc` para obtener el `salt` y los bytes restantes para obtener el paquete `.mcry`.
   * Solicitar la frase de paso administrativa y recalcular `k_escrow = hashlib.pbkdf2_hmac("sha256", password, salt, 200000, dklen=32)`.
   * Ejecutar `descifrar_paquete_mcry(paquete, k_escrow[:16], k_escrow[16:])` para restaurar los 32 bytes exactos de la semilla maestra y reescribir `sandbox/.key`.

---

## Pruebas Unitarias Automatizadas

Para ejecutar la batería completa de pruebas unitarias ubicada en `tests/test_medcrypt.py` con un solo comando:

```bash
python -m unittest discover -s tests -v
```
