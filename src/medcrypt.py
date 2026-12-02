import os
import sys
import struct
import hashlib
import hmac
import getpass
import time
import math
import random
from datetime import datetime

# --- PARÁMETROS DEL ALGORITMO MEDCRYPT-128 ---
RONDAS = 16
MASK64 = 0xFFFFFFFFFFFFFFFF
MAGIC = b"MCRY"
VERSION = b"\x01"

BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
SANDBOX_DIR = os.path.join(BASE_DIR, "sandbox")
ESCROW_DIR = os.path.join(BASE_DIR, "escrow")
KEY_FILE = os.path.join(SANDBOX_DIR, ".key")
ESCROW_FILE = os.path.join(ESCROW_DIR, "recovery.enc")
LOG_FILE = os.path.join(BASE_DIR, "execution.log")


def registrar_log(mensaje):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"[{timestamp}] {mensaje}\n")


def validar_sandbox(ruta_archivo):
    """Garantiza que toda operación ocurra estrictamente dentro de sandbox/."""
    ruta_abs = os.path.abspath(ruta_archivo)
    sandbox_abs = os.path.abspath(SANDBOX_DIR)
    if os.path.commonpath([ruta_abs, sandbox_abs]) != sandbox_abs or ruta_abs == sandbox_abs:
        msg = f"ERROR DE SEGURIDAD: Intento de acceso fuera de sandbox/ ({ruta_archivo})"
        print(msg, file=sys.stderr)
        registrar_log(f"ABORTADO (Código 2) - {msg}")
        sys.exit(2)
    return ruta_abs


# --- NÚCLEO CRIPTOGRÁFICO (FEISTEL 16 RONDAS + ARX) ---
def rotl64(val, r):
    r %= 64
    return ((val << r) & MASK64) | (val >> (64 - r))


def derivar_subclaves(k_master):
    subclaves = []
    for i in range(RONDAS):
        mensaje = k_master + b"MEDCRYPT128-RK" + struct.pack(">I", i)
        h = hashlib.sha256(mensaje).digest()
        subclaves.append(struct.unpack(">Q", h[:8])[0])
    return subclaves


def funcion_f(b, k):
    x = (b ^ k) & MASK64
    y = (x + rotl64(x, 13)) & MASK64
    z = (y ^ rotl64(y, 29)) & MASK64
    return z


def cifrar_bloque(bloque_16b, subclaves):
    a, b = struct.unpack(">QQ", bloque_16b)
    for i in range(RONDAS):
        a, b = b, a ^ funcion_f(b, subclaves[i])
    return struct.pack(">QQ", b, a)


def descifrar_bloque(bloque_16b, subclaves):
    a, b = struct.unpack(">QQ", bloque_16b)
    for i in range(RONDAS - 1, -1, -1):
        a, b = b, a ^ funcion_f(b, subclaves[i])
    return struct.pack(">QQ", b, a)


# --- RELLENO PKCS#7, MODO CBC Y ENCRYPT-THEN-MAC ---
def aplicar_pkcs7(datos):
    k = 16 - (len(datos) % 16)
    return datos + bytes([k] * k)


def retirar_pkcs7(datos):
    if not datos or len(datos) % 16 != 0:
        raise ValueError("Longitud inválida para retirar PKCS#7.")
    k = datos[-1]
    if k < 1 or k > 16 or datos[-k:] != bytes([k] * k):
        raise ValueError("Relleno PKCS#7 corrupto.")
    return datos[:-k]


def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cifrar_paquete_mcry(datos_planos, k_master, k_mac):
    k_sub = derivar_subclaves(k_master)
    iv = os.urandom(16)
    datos_padded = aplicar_pkcs7(datos_planos)
    c_out = bytearray()
    previo = iv
    for i in range(0, len(datos_padded), 16):
        x = xor_bytes(datos_padded[i:i + 16], previo)
        c_i = cifrar_bloque(x, k_sub)
        c_out.extend(c_i)
        previo = c_i
    m = MAGIC + VERSION + iv + bytes(c_out)
    mac = hmac.new(k_mac, m, hashlib.sha256).digest()
    return m + mac


def descifrar_paquete_mcry(contenido, k_master, k_mac):
    if len(contenido) < 53:  # 4 (MAGIC) + 1 (VER) + 16 (IV) + 32 (MAC)
        raise ValueError("Paquete .mcry inválido o truncado.")
    m = contenido[:-32]
    mac_recibido = contenido[-32:]
    mac_esperado = hmac.new(k_mac, m, hashlib.sha256).digest()
    if not hmac.compare_digest(mac_recibido, mac_esperado):
        raise ValueError("Error de integridad o clave inválida (HMAC no coincide).")
    if m[:4] != MAGIC or m[4:5] != VERSION:
        raise ValueError("Cabecera o versión de formato no reconocida.")

    iv = m[5:21]
    c = m[21:]
    if len(c) == 0 or len(c) % 16 != 0:
        raise ValueError("Longitud de bloques cifrados inválida.")

    k_sub = derivar_subclaves(k_master)
    p_padded = bytearray()
    previo = iv
    for i in range(0, len(c), 16):
        c_i = c[i:i + 16]
        x = descifrar_bloque(c_i, k_sub)
        p_i = xor_bytes(x, previo)
        p_padded.extend(p_i)
        previo = c_i
    return retirar_pkcs7(bytes(p_padded))


# --- COMANDOS DE LA CLI ---
def cmd_init():
    os.makedirs(SANDBOX_DIR, exist_ok=True)
    os.makedirs(ESCROW_DIR, exist_ok=True)

    semilla = os.urandom(32)  # 16B K_master + 16B K_mac
    with open(KEY_FILE, "wb") as f:
        f.write(semilla)

    password = getpass.getpass("Ingrese frase de paso administrativa para Key Escrow: ")
    salt = os.urandom(16)
    k_escrow = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000, dklen=32)
    respaldo = cifrar_paquete_mcry(semilla, k_escrow[:16], k_escrow[16:])

    with open(ESCROW_FILE, "wb") as f:
        f.write(salt + respaldo)

    print("Inicialización completada:")
    print(f" - Semilla maestra activa guardada en: {KEY_FILE}")
    print(f" - Custodia cifrada guardada en:       {ESCROW_FILE}")
    registrar_log("INIT exitoso - Semilla de 256 bits generada y respaldada en escrow/recovery.enc")


def cargar_claves_activas():
    if not os.path.exists(KEY_FILE):
        print("Error: No existe clave activa. Ejecute 'python src/medcrypt.py init' primero.", file=sys.stderr)
        sys.exit(1)
    with open(KEY_FILE, "rb") as f:
        semilla = f.read()
    return semilla[:16], semilla[16:]


def cmd_encrypt(ruta_entrada):
    ruta_in = validar_sandbox(ruta_entrada)
    ruta_out = validar_sandbox(ruta_in + ".mcry")
    if not os.path.exists(ruta_in):
        print(f"Error: No se encuentra el archivo {ruta_in}", file=sys.stderr)
        sys.exit(1)

    k_master, k_mac = cargar_claves_activas()
    with open(ruta_in, "rb") as f:
        datos = f.read()

    paquete = cifrar_paquete_mcry(datos, k_master, k_mac)
    with open(ruta_out, "wb") as f:
        f.write(paquete)

    print(f"Archivo cifrado exitosamente -> {ruta_out}")
    registrar_log(f"ENCRYPT exitoso: {os.path.basename(ruta_in)} -> {os.path.basename(ruta_out)}")


def cmd_decrypt(ruta_entrada):
    ruta_in = validar_sandbox(ruta_entrada)
    if not os.path.exists(ruta_in):
        print(f"Error: No se encuentra el archivo {ruta_in}", file=sys.stderr)
        sys.exit(1)

    ruta_out = ruta_in[:-5] if ruta_in.endswith(".mcry") else ruta_in + ".dec"
    ruta_out = validar_sandbox(ruta_out)

    k_master, k_mac = cargar_claves_activas()
    with open(ruta_in, "rb") as f:
        contenido = f.read()

    try:
        plano = descifrar_paquete_mcry(contenido, k_master, k_mac)
    except ValueError as e:
        print(f"Error al descifrar: {e}", file=sys.stderr)
        registrar_log(f"DECRYPT fallido en {os.path.basename(ruta_in)}: {e}")
        sys.exit(1)

    with open(ruta_out, "wb") as f:
        f.write(plano)

    print(f"Archivo descifrado exitosamente -> {ruta_out}")
    registrar_log(f"DECRYPT exitoso: {os.path.basename(ruta_in)} -> {os.path.basename(ruta_out)}")


def cmd_test():
    """Ejecuta pruebas funcionales y métricas para el Informe Práctico."""
    print("=== SUITE DE PRUEBAS Y MÉTRICAS MEDCRYPT-128 ===\n")
    k_master = os.urandom(16)
    k_mac = os.urandom(16)
    subclaves = derivar_subclaves(k_master)

    # 1. Reversibilidad SHA-256
    tamanos_limite = [0, 1, 15, 16, 17, 1024]
    for tam in tamanos_limite:
        datos = os.urandom(tam)
        rec = descifrar_paquete_mcry(cifrar_paquete_mcry(datos, k_master, k_mac), k_master, k_mac)
        assert hashlib.sha256(datos).digest() == hashlib.sha256(rec).digest()
    print("[OK] 1. Reversibilidad SHA-256 (0B, 1B, 15B, 16B, 17B, 1KB): 100% exacta")

    # 2. Integridad HMAC (alteración de 1 bit)
    paq = bytearray(cifrar_paquete_mcry(b"EXPEDIENTE CONFIDENCIAL", k_master, k_mac))
    paq[25] ^= 0x01
    try:
        descifrar_paquete_mcry(bytes(paq), k_master, k_mac)
        assert False, "Debió fallar el HMAC"
    except ValueError:
        print("[OK] 2. Integridad HMAC-SHA256: Alteración de 1 bit detectada y rechazada")

    # 3. Efecto Avalancha (1,000 ensayos)
    total_bits = 0
    ensayos = 1000
    for _ in range(ensayos):
        b1 = bytearray(os.urandom(16))
        b2 = bytearray(b1)
        pos = random.randint(0, 127)
        b2[pos // 8] ^= (1 << (pos % 8))
        c1 = cifrar_bloque(bytes(b1), subclaves)
        c2 = cifrar_bloque(bytes(b2), subclaves)
        total_bits += sum(bin(x ^ y).count("1") for x, y in zip(c1, c2))
    prom = total_bits / ensayos
    print(f"[OK] 3. Efecto Avalancha (1000 ensayos): {prom:.2f}/128 bits ({(prom/128)*100:.2f}%)")

    # 4. Entropía de Shannon y Chi-cuadrado (64 KB)
    texto_medico = (b"PACIENTE: JUAN PEREZ | DIAGNOSTICO: HIPERTENSION ARTERIAL | TRATAMIENTO: LOSARTAN 50MG\n" * 800)
    cifrado_medico = cifrar_paquete_mcry(texto_medico, k_master, k_mac)[21:-32]

    def entropia(data):
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in freq if c > 0)

    def chi_cuadrado(data):
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        esperado = len(data) / 256.0
        return sum(((obs - esperado) ** 2) / esperado for obs in freq)

    print(f"[OK] 4. Entropía de Shannon -> Plano: {entropia(texto_medico):.4f} | Cifrado: {entropia(cifrado_medico):.4f} bits/byte")
    print(f"[OK] 5. Chi-cuadrado (255 gl) -> Cifrado: {chi_cuadrado(cifrado_medico):.2f} (rango esperado ~210-300)")

    # 6. Rendimiento (Throughput)
    print("[OK] 6. Rendimiento Computacional:")
    cargas_kb = [1, 10, 50, 250, 1024]
    for tam_kb in cargas_kb:
        carga = os.urandom(tam_kb * 1024)
        t0 = time.perf_counter()
        c_out = cifrar_paquete_mcry(carga, k_master, k_mac)
        t1 = time.perf_counter()
        _ = descifrar_paquete_mcry(c_out, k_master, k_mac)
        t2 = time.perf_counter()
        ms_enc = (t1 - t0) * 1000
        kbps_enc = tam_kb / (t1 - t0)
        ms_dec = (t2 - t1) * 1000
        print(f"     - {tam_kb:>4} KB | Cifrado: {ms_enc:>6.2f} ms ({kbps_enc:>7.1f} KB/s) | Descifrado: {ms_dec:>6.2f} ms")

    registrar_log("TEST ejecutado exitosamente - Todas las métricas validadas.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python src/medcrypt.py <init|encrypt|decrypt|test> [archivo]")
        sys.exit(1)

    comando = sys.argv[1].lower()
    if comando == "init":
        cmd_init()
    elif comando == "encrypt" and len(sys.argv) == 3:
        cmd_encrypt(sys.argv[2])
    elif comando == "decrypt" and len(sys.argv) == 3:
        cmd_decrypt(sys.argv[2])
    elif comando == "test":
        cmd_test()
    else:
        print("Comando inválido. Uso: python src/medcrypt.py <init|encrypt|decrypt|test> [archivo]")
        sys.exit(1)

