import os
import sys
import unittest
import subprocess
import hashlib

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import medcrypt


class TestMedCrypt128(unittest.TestCase):
    def setUp(self):
        self.k_master = os.urandom(16)
        self.k_mac = os.urandom(16)
        os.makedirs(medcrypt.SANDBOX_DIR, exist_ok=True)
        os.makedirs(medcrypt.ESCROW_DIR, exist_ok=True)

    def test_01_reversibilidad_longitudes_limite(self):
        for tam in [0, 1, 15, 16, 17, 1024]:
            datos = os.urandom(tam)
            paq = medcrypt.cifrar_paquete_mcry(datos, self.k_master, self.k_mac)
            rec = medcrypt.descifrar_paquete_mcry(paq, self.k_master, self.k_mac)
            self.assertEqual(hashlib.sha256(datos).digest(), hashlib.sha256(rec).digest())

    def test_02_integridad_hmac_bit_flipping(self):
        datos = b"DIAGNOSTICO CLINICO: PACIENTE ESTABLE"
        paq = bytearray(medcrypt.cifrar_paquete_mcry(datos, self.k_master, self.k_mac))
        paq[22] ^= 0x01  # Alterar 1 bit en el texto cifrado
        with self.assertRaises(ValueError):
            medcrypt.descifrar_paquete_mcry(bytes(paq), self.k_master, self.k_mac)

    def test_03_clave_incorrecta_rechazada(self):
        paq = medcrypt.cifrar_paquete_mcry(b"DATOS SENSIBLES", self.k_master, self.k_mac)
        clave_falsa = os.urandom(16)
        with self.assertRaises(ValueError):
            medcrypt.descifrar_paquete_mcry(paq, clave_falsa, self.k_mac)

    def test_04_efecto_avalancha(self):
        subclaves = medcrypt.derivar_subclaves(self.k_master)
        b1 = bytearray(b"0123456789ABCDEF")
        b2 = bytearray(b1)
        b2[0] ^= 0x01
        c1 = medcrypt.cifrar_bloque(bytes(b1), subclaves)
        c2 = medcrypt.cifrar_bloque(bytes(b2), subclaves)
        bits_diff = sum(bin(x ^ y).count("1") for x, y in zip(c1, c2))
        self.assertGreaterEqual(bits_diff, 45)
        self.assertLessEqual(bits_diff, 83)

    def test_05_bloqueo_fuera_de_sandbox(self):
        script = os.path.join(medcrypt.BASE_DIR, "src", "medcrypt.py")
        res = subprocess.run([sys.executable, script, "encrypt", "../archivo_externo.txt"], capture_output=True)
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
