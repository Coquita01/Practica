/*
 * vulnerable_examen.c — Código NO CONFORME
 * =============================================================================
 * Programación Segura — Desbordamiento de Buffer
 * Maestría en Ciencias y Tecnologías de Seguridad — INAOE
 * =============================================================================
 *
 * INSTRUCCIONES PARA EL ALUMNO
 * ─────────────────────────────
 *   1. Lee cada función y localiza la vulnerabilidad indicada en el comentario.
 *   2. Copia este archivo como secure_examen.c y corrige cada función.
 *   3. Compila y ejecuta los tests:
 *        gcc -Wall -Wextra -g -o tests tests.c secure_examen.c
 *        ./tests
 *   4. Todos los casos deben reportar [PASS].
 *   5. Tiempo estimado: 30 minutos.
 *
 * COMPILAR CÓDIGO VULNERABLE (para ver el comportamiento inseguro):
 *   gcc -Wall -g -o tests_vuln tests.c vulnerable_examen.c
 *   ./tests_vuln
 *
 * CRITERIO DE APROBACIÓN: todos los tests en [PASS].
 * =============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ─────────────────────────────────────────────────────────────────────────────
 * CWE-120 — Buffer Copy without Checking Size of Input
 * ───────────────────────────────────────────────────────────────────────────*/

#define NOMBRE_MAX 16

void copia_segura(const char *entrada, char *out) {
  strncpy(out, entrada, NOMBRE_MAX - 1);
  out[NOMBRE_MAX - 1] = '\0';
}

void concat_segura(char *base, size_t base_cap, const char *sufijo) {
  size_t len = strlen(base);

  if (len >= base_cap - 1)
    return;

  strncat(base, sufijo, base_cap - len - 1);
  base[base_cap - 1] = '\0';
}

/* ─────────────────────────────────────────────────────────────────────────────
 * CWE-119 — Improper Restriction of Operations within the Bounds of a Buffer
 * ───────────────────────────────────────────────────────────────────────────*/

int leer_elemento(const int *arreglo, int size, int indice) {
  if (indice < 0 || indice >= size)
    return -1;

  return arreglo[indice];
}


int escribir_elemento(int *arreglo, int size, int indice, int valor) {
  if (indice < 0 || indice >= size)
    return -1;

  arreglo[indice] = valor;
  return 0;
}

/* ─────────────────────────────────────────────────────────────────────────────
 * CWE-122 — Heap-based Buffer Overflow
 * ───────────────────────────────────────────────────────────────────────────*/

char *duplicar_cadena(const char *entrada) {
  if (!entrada)
    return NULL;
  
  size_t n = strlen(entrada) + 1;
  char *buf = malloc(n);
  
  if (!buf)
    return NULL;
    memcpy(buf, entrada, n);
  return buf;
}

char *construir_etiqueta(const char *dato) {
  if (!dato)
    return NULL;

  size_t n = 4 + strlen(dato) + 1;
  char *msg = malloc(n);
  
  if (!msg)
    return NULL;
  snprintf(msg, n, "TAG:%s", dato);
  return msg;
}
