#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import time
import json
import argparse
from collections import defaultdict
from shodan import Shodan
from shodan.exception import APIError

def build_query(user_query: str) -> str:
    q = user_query.strip() if user_query else ""
    # Prohibir explícitamente el uso de org:
    lowered = q.lower()
    if " org:" in f" {lowered}" or lowered.startswith("org:") or " org : " in lowered:
        raise ValueError("El uso de filtros por organización (org:) está prohibido por los requisitos.")
    # Añadir country:"GT" si no lo trae
    if 'country:"gt"' not in lowered and "country:gt" not in lowered:
        if q:
            q = f'({q}) country:"GT"'
        else:
            q = 'country:"GT"'
    return q

def page_iter(api: Shodan, query: str, max_pages: int | None):
    """
    Itera por todas las páginas de resultados de Shodan.search.
    Respeta max_pages si se especifica; por defecto recorre todas.
    """
    page = 1
    total = None
    while True:
        try:
            data = api.search(query, page=page)
        except APIError as e:
            raise RuntimeError(f"Error de Shodan en la página {page}: {e}")

        if total is None:
            total = data.get("total", 0)

        matches = data.get("matches", []) or []
        if not matches:
            break

        yield page, total, matches

        # Cálculo del total de páginas asumiendo 100 resultados por página
        results_fetched = min(page * 100, total)
        total_pages = (total + 99) // 100

        if max_pages is not None and page >= max_pages:
            break
        if page >= total_pages:
            break

        page += 1
        # Evita disparar rate-limits si tu plan es estricto
        time.sleep(1)

def print_result(item: dict, show_banner: bool):
    ip = item.get("ip_str") or item.get("ip")
    port = item.get("port")
    transport = item.get("_shodan", {}).get("module")
    ts = item.get("timestamp")
    hostnames = item.get("hostnames") or []
    org = item.get("org")
    asn = item.get("asn")
    loc = item.get("location") or {}
    city = loc.get("city")
    region = loc.get("region_code") or loc.get("region")
    lat = loc.get("latitude")
    lon = loc.get("longitude")
    product = item.get("product")
    cpe = item.get("cpe") or []
    ssl_info = item.get("ssl") is not None

    print("=" * 80)
    print(f"IP: {ip}  |  Puerto: {port}  |  Transporte/Módulo: {transport}  |  Fecha: {ts}")
    if hostnames:
        print("Hostnames: " + ", ".join(hostnames))
    print(f"Ubicación: {city or '-'}, {region or '-'}  (lat: {lat}, lon: {lon})")
    print(f"ASN: {asn or '-'}  |  Org (si aplica): {org or '-'}  |  SSL/TLS: {'sí' if ssl_info else 'no'}")
    if product:
        print(f"Producto/Servicio: {product}")
    if cpe:
        print("CPEs: " + ", ".join(cpe))

    if show_banner:
        banner = item.get("data")
        if banner:
            print("-" * 80)
            try:
                # Evita imprimir binarios raros; limita el tamaño
                text = banner if isinstance(banner, str) else json.dumps(banner, ensure_ascii=False)
                if len(text) > 4000:
                    text = text[:4000] + "\n...[truncado]..."
                print(text)
            except Exception:
                print("[No se pudo decodificar el banner]")

def main():
    parser = argparse.ArgumentParser(
        description="Consulta Shodan en Guatemala con filtros adicionales (sin org:)."
    )
    parser.add_argument("--query", "-q", type=str, default="",
                        help="Filtro(s) de Shodan, p.ej. 'city:\"Jalapa\" port:3389 has_screenshot:true'. 'country:\"GT\"' se añade automáticamente si no está.")
    parser.add_argument("--api-key", type=str, default=os.getenv("SHODAN_API_KEY"),
                        help="API Key de Shodan (o variable de entorno SHODAN_API_KEY).")
    parser.add_argument("--max-pages", type=int, default=None,
                        help="Límite opcional de páginas para acotar la descarga (cada página ~100 resultados).")
    parser.add_argument("--show-banner", action="store_true",
                        help="Imprime el banner/datos completos de cada servicio (muy verboso).")
    parser.add_argument("--json", action="store_true",
                        help="Imprime el JSON crudo de cada match (equivalente a --show-banner pero en JSON).")
    # Datos del estudiante en salida
    parser.add_argument("--carnet", required=True, help="Número de carnet del estudiante.")
    parser.add_argument("--nombre", required=True, help="Nombre completo del estudiante.")
    parser.add_argument("--curso", required=True, help="Curso.")
    parser.add_argument("--seccion", required=True, help="Sección.")

    args = parser.parse_args()

    if not args.api_key:
        print("ERROR: Debes proporcionar --api-key o definir SHODAN_API_KEY en el entorno.", file=sys.stderr)
        sys.exit(2)

    try:
        query = build_query(args.query)
    except ValueError as ve:
        print(f"ERROR DE VALIDACIÓN DE CONSULTA: {ve}", file=sys.stderr)
        sys.exit(2)

    print("#" * 80)
    print("CONSULTA SHODAN - ENFOQUE GUATEMALA")
    print("#" * 80)
    print(f"Alumno: {args.nombre} | Carnet: {args.carnet} | Curso: {args.curso} | Sección: {args.seccion}")
    print(f"Consulta aplicada: {query}")
    print("#" * 80)

    api = Shodan(args.api_key)

    unique_ips = set()
    # Para conteo de IPs por puerto: usamos un set por puerto para contar IPs únicas
    ips_por_puerto = defaultdict(set)
    total_matches = 0

    try:
        for page, total, matches in page_iter(api, query, args.max_pages):
            print(f"\n--- Página {page} --- (total reportado: {total})")
            for item in matches:
                total_matches += 1
                ip = item.get("ip_str") or item.get("ip")
                port = item.get("port")

                if ip:
                    unique_ips.add(ip)
                    if port is not None:
                        ips_por_puerto[port].add(ip)

                if args.json:
                    # JSON crudo del match
                    try:
                        print(json.dumps(item, ensure_ascii=False))
                    except Exception:
                        print("[No se pudo imprimir JSON del match]")
                else:
                    print_result(item, args.show_banner)

        # Resumen
        print("\n" + "#" * 80)
        print("RESUMEN")
        print("#" * 80)
        print(f"Alumno: {args.nombre} | Carnet: {args.carnet} | Curso: {args.curso} | Sección: {args.seccion}")
        print(f"Total de servicios (matches) recibidos: {total_matches}")
        print(f"Total de direcciones IP identificadas (únicas): {len(unique_ips)}")
        print("\nTotal de IPs por puerto abierto:")
        if not ips_por_puerto:
            print("  (No se encontraron puertos en los resultados.)")
        else:
            # Ordenar por cantidad descendente
            for port, ipset in sorted(ips_por_puerto.items(), key=lambda kv: len(kv[1]), reverse=True):
                print(f"  Puerto {port}: {len(ipset)} IPs")
        print("#" * 80)

    except RuntimeError as re:
        print(f"ERROR: {re}", file=sys.stderr)
        sys.exit(1)
    except APIError as ae:
        print(f"ERROR API SHODAN: {ae}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nCancelado por el usuario.", file=sys.stderr)
        sys.exit(130)

if __name__ == "__main__":
    main()
