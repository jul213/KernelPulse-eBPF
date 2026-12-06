#!/usr/bin/env python3
import os
import sys
import types
import unittest

# Simular modulo bcc si se ejecuta en un entorno sin BCC instalado
if "bcc" not in sys.modules:
    fake_bcc = types.ModuleType("bcc")
    fake_bcc.BPF = object
    sys.modules["bcc"] = fake_bcc

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import kernel_probe  # noqa: E402


class TestClasificadorEvento(unittest.TestCase):
    def test_ruta_critica_tmp(self):
        sev, _ = kernel_probe.clasificar_evento(1000, "/tmp/payload.sh")
        self.assertEqual(sev, "CRITICO")

    def test_privilegio_fuera_de_rutas_estandar(self):
        sev, _ = kernel_probe.clasificar_evento(0, "/var/lib/custom/agent")
        self.assertEqual(sev, "PRIVILEGIO")

    def test_info_binario_estandar(self):
        sev, _ = kernel_probe.clasificar_evento(1000, "/usr/bin/ls")
        self.assertEqual(sev, "INFO")

    def test_argumento_apuntando_a_tmp(self):
        sev, _ = kernel_probe.clasificar_evento(1000, "/bin/sh", "-c /tmp/run.sh")
        self.assertEqual(sev, "CRITICO")


if __name__ == "__main__":
    unittest.main()