"""
============================================================
EXAMEN PARCIAL — Programación Segura
Maestría en Ciencias y Tecnologías de Seguridad — INAOE
============================================================

INSTRUCCIONES
─────────────
  1. Lee cada función y localiza la vulnerabilidad indicada
     en el comentario CWE correspondiente.
  2. Corrige ÚNICAMENTE el cuerpo de cada función.
  3. NO cambies los nombres de funciones ni sus firmas.
  4. Ejecuta los tests para verificar tu solución:
       python -m unittest test.py
  5. Tiempo estimado: 30 minutos.

CRITERIO DE APROBACIÓN: todos los tests en PASSED.
============================================================
"""

import ctypes
import struct
from decimal import Decimal
from datetime import datetime, timedelta


# ──────────────────────────────────────────────────────────
# CWE-190 / CWE-191 — Integer Overflow / Underflow
# ──────────────────────────────────────────────────────────


def sumar_uint16(a: int, b: int) -> int:
    resultado = a + b
    if resultado > 0xFFFF:
        raise OverflowError("suma excede el límite uint16")
    return resultado


def retirar_saldo(saldo: int, retiro: int) -> int:
    if saldo < retiro:
        raise ValueError("retiro no puede ser mayor al saldo disponible")
    return saldo - retiro

# ──────────────────────────────────────────────────────────
# CWE-197 — Numeric Truncation Error
# ────────────────────────-─────────────────────────────────


def empaquetar_longitud(payload: bytes) -> bytes:
    longitud = len(payload)

    if longitud > 0xFFFFFFFF:
        raise ValueError("longitud payload excde límite de uint32")

    header = struct.pack(">I", longitud)
    return header + payload

# ──────────────────────────────────────────────────────────
# CWE-1339 — Insufficient Precision (float en lugar de Decimal)
# ──────────────────────────────────────────────────────────


def calcular_total(precio_cents: int, cantidad: int) -> Decimal:
    if precio_cents < 0:
        raise ValueError("precio no puede ser negativo")

    if cantidad < 0:
        raise ValueError("cantidad no puede ser negativa")

    total = (Decimal(precio_cents) / Decimal(100)) * Decimal(cantidad)
    return total.quantize(Decimal("0.00"))


# ──────────────────────────────────────────────────────────
# CWE-369 — Divide by Zero
# ──────────────────────────────────────────────────────────


def promediar(valores: list) -> float:
    if not isinstance(valores, list):
        raise TypeError("lista de valores")

    if not valores:
        raise ZeroDivisionError("lista vacía no se puede promediar")

    return float(sum(valores) / len(valores))


# ──────────────────────────────────────────────────────────
# CWE-1335 — Incorrect Bitwise Shift of Integer
# ──────────────────────────────────────────────────────────


def reducir_a_cero(valor: int) -> int:
    if valor < 0:
        raise ValueError("valor debe ser mayor o igual a cero")

    while valor != 0:
        valor >>= 1
    return valor