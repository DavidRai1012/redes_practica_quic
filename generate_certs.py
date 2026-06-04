#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
generate_certs.py — Generador de certificados TLS autofirmados para el laboratorio QUIC.

Genera una clave privada EC (SECP256R1) y un certificado X.509 autofirmado
con Subject Alternative Names para localhost, 127.0.0.1 y ::1.
Los archivos resultantes se guardan en el directorio 'certs/'.

Autor: Laboratorio QUIC
"""

import sys
import os
import datetime
from pathlib import Path

# ──────────────────────────────────────────────
# Códigos de color ANSI para salida enriquecida
# ──────────────────────────────────────────────
GREEN  = '\033[92m'
CYAN   = '\033[96m'
YELLOW = '\033[93m'
BOLD   = '\033[1m'
RESET  = '\033[0m'


def imprimir_banner() -> None:
    """Imprime el banner inicial del generador de certificados."""
    print(f"\n{BOLD}{CYAN}{'═' * 62}{RESET}")
    print(f"{BOLD}{CYAN}  🔐  Generador de Certificados TLS — Laboratorio QUIC{RESET}")
    print(f"{BOLD}{CYAN}{'═' * 62}{RESET}\n")


def generar_clave_privada():
    """
    Genera una clave privada de curva elíptica (SECP256R1).

    Retorna:
        ec.EllipticCurvePrivateKey: La clave privada generada.
    """
    from cryptography.hazmat.primitives.asymmetric import ec

    print(f"{YELLOW}[Paso 1/4]{RESET} {GREEN}Generando clave privada EC (SECP256R1)...{RESET}")
    print(f"  {CYAN}ℹ  La curva SECP256R1 (también llamada P-256 o prime256v1) es la{RESET}")
    print(f"  {CYAN}   curva elíptica más utilizada en TLS 1.3 y QUIC.{RESET}")
    print(f"  {CYAN}   Ofrece ~128 bits de seguridad con claves mucho más cortas que RSA.{RESET}")

    clave_privada = ec.generate_private_key(ec.SECP256R1())

    print(f"  {GREEN}✔  Clave privada EC generada correctamente.{RESET}\n")
    return clave_privada


def crear_certificado(clave_privada):
    """
    Crea un certificado X.509 autofirmado con SANs para localhost.

    Parámetros:
        clave_privada: La clave privada EC para firmar el certificado.

    Retorna:
        x509.Certificate: El certificado X.509 autofirmado.
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    import ipaddress

    print(f"{YELLOW}[Paso 2/4]{RESET} {GREEN}Creando certificado X.509 autofirmado...{RESET}")
    print(f"  {CYAN}ℹ  El certificado incluirá Subject Alternative Names (SANs):{RESET}")
    print(f"  {CYAN}     • DNS:localhost{RESET}")
    print(f"  {CYAN}     • IP:127.0.0.1  (IPv4 loopback){RESET}")
    print(f"  {CYAN}     • IP:::1        (IPv6 loopback){RESET}")
    print(f"  {CYAN}   Esto permite que el servidor QUIC acepte conexiones en cualquiera{RESET}")
    print(f"  {CYAN}   de estas direcciones sin errores de verificación de certificado.{RESET}")

    # ── Nombre del sujeto y del emisor (autofirmado → son iguales) ──
    nombre_sujeto = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "MX"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Laboratorio"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "QUIC Lab"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])

    ahora = datetime.datetime.now(datetime.timezone.utc)

    # ── Construir el certificado ──
    certificado = (
        x509.CertificateBuilder()
        .subject_name(nombre_sujeto)
        .issuer_name(nombre_sujeto)  # Autofirmado: emisor = sujeto
        .public_key(clave_privada.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(ahora)
        .not_valid_after(ahora + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                x509.IPAddress(ipaddress.IPv6Address("::1")),
            ]),
            critical=False,
        )
        .sign(clave_privada, hashes.SHA256())
    )

    print(f"  {GREEN}✔  Certificado X.509 creado exitosamente.{RESET}")
    print(f"  {CYAN}   Válido desde : {ahora.strftime('%Y-%m-%d %H:%M:%S UTC')}{RESET}")
    print(f"  {CYAN}   Válido hasta : {(ahora + datetime.timedelta(days=365)).strftime('%Y-%m-%d %H:%M:%S UTC')}{RESET}")
    print(f"  {CYAN}   Algoritmo    : ECDSA con SHA-256{RESET}\n")

    return certificado


def guardar_archivos(clave_privada, certificado, directorio_certs: str = "certs"):
    """
    Guarda la clave privada y el certificado en archivos PEM.

    Parámetros:
        clave_privada: La clave privada EC.
        certificado: El certificado X.509 autofirmado.
        directorio_certs: Ruta al directorio donde se guardarán los archivos.

    Retorna:
        tuple[Path, Path]: Rutas absolutas del certificado y la clave.
    """
    from cryptography.hazmat.primitives import serialization

    print(f"{YELLOW}[Paso 3/4]{RESET} {GREEN}Guardando archivos en '{directorio_certs}/'...{RESET}")

    # ── Crear el directorio si no existe ──
    ruta_certs = Path(directorio_certs)
    ruta_certs.mkdir(parents=True, exist_ok=True)
    print(f"  {CYAN}ℹ  Directorio '{ruta_certs.resolve()}' verificado/creado.{RESET}")

    # ── Guardar la clave privada ──
    ruta_clave = ruta_certs / "server_key.pem"
    clave_pem = clave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    ruta_clave.write_bytes(clave_pem)
    print(f"  {GREEN}✔  Clave privada guardada en: {ruta_clave.resolve()}{RESET}")

    # ── Guardar el certificado ──
    ruta_cert = ruta_certs / "server_cert.pem"
    cert_pem = certificado.public_bytes(serialization.Encoding.PEM)
    ruta_cert.write_bytes(cert_pem)
    print(f"  {GREEN}✔  Certificado guardado en:   {ruta_cert.resolve()}{RESET}\n")

    return ruta_cert.resolve(), ruta_clave.resolve()


def imprimir_resumen(ruta_cert, ruta_clave) -> None:
    """Imprime un resumen final con las rutas de los archivos generados."""
    print(f"{YELLOW}[Paso 4/4]{RESET} {GREEN}Resumen de archivos generados:{RESET}")
    print(f"{BOLD}{CYAN}{'─' * 62}{RESET}")
    print(f"  {BOLD}📄 Certificado :{RESET} {CYAN}{ruta_cert}{RESET}")
    print(f"  {BOLD}🔑 Clave privada:{RESET} {CYAN}{ruta_clave}{RESET}")
    print(f"{BOLD}{CYAN}{'─' * 62}{RESET}")
    print()
    print(f"  {YELLOW}⚠  La clave privada NO está cifrada (sin contraseña).{RESET}")
    print(f"  {YELLOW}   Esto es apropiado para un entorno de laboratorio local,{RESET}")
    print(f"  {YELLOW}   pero NUNCA uses claves sin cifrar en producción.{RESET}")
    print()
    print(f"  {GREEN}💡 Usa estos archivos al iniciar el servidor QUIC:{RESET}")
    print(f"  {CYAN}   --certfile {ruta_cert}{RESET}")
    print(f"  {CYAN}   --keyfile  {ruta_clave}{RESET}")
    print()
    print(f"{BOLD}{GREEN}  ✅  ¡Certificados generados con éxito!{RESET}\n")


def main() -> None:
    """Punto de entrada principal del generador de certificados."""
    # Habilitar secuencias ANSI en la terminal de Windows
    if sys.platform == "win32":
        os.system("")
        sys.stdout.reconfigure(encoding='utf-8')

    imprimir_banner()

    try:
        # Paso 1: Generar la clave privada EC
        clave_privada = generar_clave_privada()

        # Paso 2: Crear el certificado autofirmado
        certificado = crear_certificado(clave_privada)

        # Paso 3: Guardar los archivos PEM
        ruta_cert, ruta_clave = guardar_archivos(clave_privada, certificado)

        # Paso 4: Mostrar el resumen
        imprimir_resumen(ruta_cert, ruta_clave)

    except ImportError as e:
        print(f"\n  {BOLD}\033[91m❌  Error de importación:{RESET} {e}")
        print(f"  {YELLOW}   Asegúrate de instalar la biblioteca 'cryptography':{RESET}")
        print(f"  {CYAN}   pip install cryptography{RESET}\n")
        sys.exit(1)

    except PermissionError as e:
        print(f"\n  {BOLD}\033[91m❌  Error de permisos:{RESET} {e}")
        print(f"  {YELLOW}   No se pudo escribir en el directorio de certificados.{RESET}")
        print(f"  {YELLOW}   Verifica los permisos del directorio 'certs/'.{RESET}\n")
        sys.exit(1)

    except Exception as e:
        print(f"\n  {BOLD}\033[91m❌  Error inesperado:{RESET} {e}")
        print(f"  {YELLOW}   Tipo: {type(e).__name__}{RESET}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
