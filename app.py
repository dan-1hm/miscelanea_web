from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from email.message import EmailMessage
from functools import wraps
import json
import os
import re
import smtplib
import uuid
from dotenv import load_dotenv

load_dotenv()

import dns.exception
import dns.resolver
from email_validator import EmailNotValidError, validate_email
from flask import jsonify
from google import genai
from google.genai import types
import secrets

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
    Response,
)
from flask_wtf import CSRFProtect
import pymysql
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import Config
from db import get_db_connection
import csv
import io

app = Flask(__name__)
app.config.from_object(Config)
csrf = CSRFProtect(app)


@app.template_filter("cant")
def formatear_cantidad(valor):
    """Muestra enteros sin .00 (ej. 25) y conserva decimales reales (ej. 1.50)."""
    d = Decimal(str(valor))
    if d == d.to_integral_value():
        return str(int(d))
    return f"{d:.2f}"


# =========================================================
# DECORADORES DE SEGURIDAD Y ROLES
# =========================================================


def login_requerido(f):
    """Protege las rutas internas del POS para empleados autenticados."""

    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "empleado_id" not in session:
            flash(
                "Inicia sesión con tu cuenta de empleado para acceder al POS.",
                "warning",
            )
            return redirect(url_for("pos_login"))
        return f(*args, **kwargs)

    return decorated_function


def rol_requerido(*roles):
    """Restringe el acceso únicamente a empleados con alguno de los roles permitidos."""

    def decorador(f):
        @wraps(f)
        def envoltura(*args, **kwargs):
            if "empleado_id" not in session:
                flash("Inicia sesión para acceder al POS.", "warning")
                return redirect(url_for("pos_login"))
            if session.get("empleado_rol") not in roles:
                flash("No tienes permiso para acceder a esta sección.", "danger")
                return redirect(url_for("pos_caja"))
            return f(*args, **kwargs)

        return envoltura

    return decorador


def cliente_login_requerido(f):
    """Protege rutas exclusivas de clientes autenticados en la tienda web."""

    @wraps(f)
    def envoltura(*args, **kwargs):
        if "cliente_id" not in session:
            flash(
                "Inicia sesión con tu cuenta de cliente para continuar.",
                "warning",
            )
            return redirect(url_for("cuenta_login", next=request.path))
        return f(*args, **kwargs)

    return envoltura


# =========================================================
# VALIDACIÓN ESTRICTA DE CORREO REAL (FORMATO + MX + SMTP)
# Y TELÉFONO A 10 DÍGITOS
# =========================================================

EMAIL_STRICT_REGEX = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)
TELEFONO_10_REGEX = re.compile(r"^\d{10}$")

# Dominios ficticios o desechables comunes que se rechazan explícitamente
DOMINIOS_CORREO_BLOQUEADOS = {
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "test.org",
    "test.local",
    "localhost",
    "invalid",
    "fake.com",
    "falso.com",
    "correo.com",
    "mailinator.com",
    "10minutemail.com",
    "guerrillamail.com",
    "yopmail.com",
    "tempmail.com",
    "trashmail.com",
}


def validar_telefono_10(telefono_raw):
    """Valida que el teléfono contenga exactamente 10 dígitos numéricos."""
    telefono = (telefono_raw or "").strip()
    if not TELEFONO_10_REGEX.match(telefono):
        return (
            False,
            None,
            "El número telefónico debe contener exactamente 10 dígitos numéricos (sin espacios ni guiones).",
        )
    return True, telefono, None


def validar_correo_real(correo_raw):
    """Valida formato estricto de correo electrónico y registros MX activos del dominio.

    Retorna (es_valido, correo_normalizado, mensaje_error).
    """
    correo = (correo_raw or "").strip().lower()
    if not correo or len(correo) > 160:
        return False, None, "Ingresa un correo electrónico válido."

    if " " in correo or ".." in correo or not EMAIL_STRICT_REGEX.match(correo):
        return (
            False,
            None,
            "El formato del correo electrónico no es válido. Ejemplo: nombre@dominio.com.",
        )

    try:
        resultado = validate_email(correo, check_deliverability=False)
        correo_norm = resultado.normalized.lower()
        dominio = resultado.domain.lower()
    except EmailNotValidError:
        return (
            False,
            None,
            "El formato del correo electrónico no es válido. Verifica que esté bien escrito.",
        )

    if "." not in dominio or len(dominio.rsplit(".", 1)[-1]) < 2:
        return (
            False,
            None,
            "El dominio del correo electrónico no es válido.",
        )

    if dominio in DOMINIOS_CORREO_BLOQUEADOS:
        return (
            False,
            None,
            f"El dominio '{dominio}' no está permitido. Utiliza un correo electrónico real.",
        )

    # Verificación en DNS de que el dominio exista y cuente con registros MX reales
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2.5
        resolver.lifetime = 4.0
        respuestas_mx = resolver.resolve(dominio, "MX")
        registros_validos = [
            str(r.exchange).strip().rstrip(".")
            for r in respuestas_mx
            if getattr(r, "exchange", None)
            and str(r.exchange).strip() not in {"", "."}
        ]
        if not registros_validos:
            return (
                False,
                None,
                f"El dominio '{dominio}' no acepta correos electrónicos (sin registros MX válidos).",
            )
    except dns.resolver.NXDOMAIN:
        return (
            False,
            None,
            f"El dominio '{dominio}' no existe. Ingresa una dirección de correo real.",
        )
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return (
            False,
            None,
            f"El dominio '{dominio}' no tiene registros MX válidos para recibir correos.",
        )
    except dns.exception.Timeout:
        return (
            False,
            None,
            f"No se pudo verificar el dominio '{dominio}' en este momento. Comprueba que sea un correo real e intenta de nuevo.",
        )
    except Exception:
        app.logger.exception("Error inesperado validando registros MX para %s", dominio)
        return (
            False,
            None,
            f"No fue posible validar el dominio '{dominio}'. Verifica tu correo electrónico.",
        )

    return True, correo_norm, None


def smtp_esta_configurado():
    """Indica si existen credenciales SMTP configuradas para enviar correos de verificación."""
    return bool(
        app.config.get("SMTP_HOST")
        and app.config.get("SMTP_USER")
        and app.config.get("SMTP_PASSWORD")
    )


def enviar_correo_verificacion(correo_destino, nombre_cliente, enlace_verificacion):
    """Envía el correo de verificación de cuenta cuando SMTP está configurado.

    Retorna (enviado: bool, error_msg: str | None).
    """
    if not smtp_esta_configurado():
        return False, "SMTP no configurado."

    remitente = app.config.get("SMTP_FROM") or app.config.get("SMTP_USER")
    msg = EmailMessage()
    msg["Subject"] = "Verifica tu cuenta en NÓRIA · Club NÓRIA"
    msg["From"] = remitente
    msg["To"] = correo_destino
    msg.set_content(
        f"Hola {nombre_cliente},\n\n"
        f"Gracias por registrarte en NÓRIA y unirte a Club NÓRIA.\n"
        f"Para activar tu cuenta, abre el siguiente enlace (válido por 24 horas):\n\n"
        f"{enlace_verificacion}\n\n"
        f"Si no solicitaste esta cuenta, puedes ignorar este correo.\n\n"
        f"NÓRIA — Todo cerca. Todo mejor.\n"
    )

    try:
        host = app.config["SMTP_HOST"]
        port = int(app.config["SMTP_PORT"])
        with smtplib.SMTP(host, port, timeout=10) as server:
            if app.config.get("SMTP_USE_TLS", True):
                server.starttls()
            server.login(app.config["SMTP_USER"], app.config["SMTP_PASSWORD"])
            server.send_message(msg)
        return True, None
    except Exception:
        app.logger.exception("Error al enviar correo de verificación SMTP a %s", correo_destino)
        return (
            False,
            "No fue posible enviar el correo de verificación en este momento. Intenta de nuevo más tarde.",
        )


def _es_redireccion_segura(destino):
    """Evita redirecciones abiertas validando que el destino sea una ruta local."""
    return bool(
        destino
        and destino.startswith("/")
        and not destino.startswith("//")
        and not destino.startswith("/pos")
    )


# =========================================================
# LÓGICA DE MEMBRESÍA PARA CLIENTES FRECUENTES (CLUB NÓRIA)
# =========================================================

CLUB_NORIA_PESOS_POR_PUNTO = Decimal("10.00")

CLUB_NORIA_NIVELES = [
    {
        "nombre": "Básico",
        "min_puntos": 0,
        "descuento": 0,
        "resumen": "Tu punto de partida en Club NÓRIA.",
        "beneficios": [
            "Acumula 1 punto automático por cada $10 MXN en tus Pedidos Express",
            "Datos guardados para confirmar tu Canasta Express más rápido",
            "Ascenso automático a nivel Preferencial al alcanzar 100 puntos",
        ],
    },
    {
        "nombre": "Preferencial",
        "min_puntos": 100,
        "descuento": 5,
        "resumen": "Ahorro automático en cada pedido web.",
        "beneficios": [
            "5% de descuento automático en el resumen del carrito y checkout",
            "Acumulación continua de 1 punto por cada $10 MXN de compra",
            "Prioridad en preparación de Pedidos Express en sucursal",
        ],
    },
    {
        "nombre": "VIP",
        "min_puntos": 300,
        "descuento": 10,
        "resumen": "El máximo nivel de recompensas de NÓRIA.",
        "beneficios": [
            "10% de descuento permanente en todos tus Pedidos Express",
            "Acumulación continua de 1 punto por cada $10 MXN de compra",
            "Preparación preferente de tu canasta y avisos de surtido especial",
            "Beneficios exclusivos de temporada para clientes VIP",
        ],
    },
]


def obtener_info_membresia(puntos_raw):
    """Calcula nivel actual, descuento activo y progreso hacia el siguiente nivel."""
    try:
        puntos = max(0, int(puntos_raw or 0))
    except (TypeError, ValueError):
        puntos = 0

    nivel_actual = CLUB_NORIA_NIVELES[0]
    siguiente_nivel = CLUB_NORIA_NIVELES[1]

    for idx, nivel in enumerate(CLUB_NORIA_NIVELES):
        if puntos >= nivel["min_puntos"]:
            nivel_actual = nivel
            siguiente_nivel = (
                CLUB_NORIA_NIVELES[idx + 1]
                if idx + 1 < len(CLUB_NORIA_NIVELES)
                else None
            )

    if siguiente_nivel:
        piso = nivel_actual["min_puntos"]
        meta = siguiente_nivel["min_puntos"]
        rango = max(1, meta - piso)
        progreso_pct = min(100, max(0, int(round(((puntos - piso) / rango) * 100))))
        puntos_faltantes = max(0, meta - puntos)
    else:
        meta = nivel_actual["min_puntos"]
        progreso_pct = 100
        puntos_faltantes = 0

    return {
        "puntos": puntos,
        "nivel": nivel_actual["nombre"],
        "descuento": nivel_actual["descuento"],
        "resumen": nivel_actual["resumen"],
        "beneficios": nivel_actual["beneficios"],
        "siguiente_nivel": siguiente_nivel["nombre"] if siguiente_nivel else None,
        "siguiente_descuento": siguiente_nivel["descuento"] if siguiente_nivel else None,
        "meta_siguiente": meta,
        "puntos_faltantes": puntos_faltantes,
        "progreso_pct": progreso_pct,
        "es_maximo": siguiente_nivel is None,
    }


def calcular_puntos_por_compra(monto_pagado):
    """Calcula puntos ganados a razón de 1 punto por cada $10 MXN pagados."""
    monto = Decimal(str(monto_pagado or "0.00"))
    if monto <= 0:
        return 0
    return int(monto // CLUB_NORIA_PESOS_POR_PUNTO)


def calcular_descuento_membresia(subtotal, porcentaje_descuento):
    """Calcula el monto descontado y el total final a pagar según el porcentaje activo."""
    subtotal_dec = Decimal(str(subtotal or "0.00")).quantize(Decimal("0.01"))
    pct = max(0, min(100, int(porcentaje_descuento or 0)))
    if pct == 0 or subtotal_dec <= 0:
        return Decimal("0.00"), subtotal_dec
    descuento = (subtotal_dec * Decimal(pct) / Decimal("100")).quantize(Decimal("0.01"))
    total_final = max(Decimal("0.00"), (subtotal_dec - descuento).quantize(Decimal("0.01")))
    return descuento, total_final


def obtener_cliente_actual(conn=None):
    """Obtiene el cliente autenticado en sesión junto con el cálculo actualizado de su membresía."""
    cliente_id = session.get("cliente_id")
    if not cliente_id:
        return None

    cerrar_conn = False
    if conn is None:
        try:
            conn = get_db_connection()
            cerrar_conn = True
        except pymysql.MySQLError:
            return None

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_cliente, nombre_completo, correo, telefono,
                       puntos, nivel_membresia, correo_verificado, activo, creado_en
                FROM clientes
                WHERE id_cliente = %s AND activo = 1
                LIMIT 1
                """,
                (cliente_id,),
            )
            cliente = cursor.fetchone()
    except pymysql.MySQLError:
        return None
    finally:
        if cerrar_conn:
            conn.close()

    if not cliente:
        session.pop("cliente_id", None)
        session.pop("cliente_nombre", None)
        session.pop("cliente_correo", None)
        return None

    info = obtener_info_membresia(cliente.get("puntos", 0))
    cliente["nivel_membresia"] = info["nivel"]
    cliente["membresia"] = info
    return cliente


@app.context_processor
def inject_pos_globals():
    """Inyecta contadores de pedidos express activos y alertas de stock bajo."""
    if "empleado_id" not in session:
        return {"pedidos_activos_count": 0, "stock_bajo_count": 0}

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT COUNT(*) AS total
                FROM ventas
                WHERE canal = 'express' AND estado_pedido IN ('pendiente', 'listo_recoger')
            """)
            ped_row = cursor.fetchone()

            cursor.execute("""
                SELECT COUNT(*) AS total
                FROM productos
                WHERE activo = 1 AND stock_actual <= stock_minimo
            """)
            stock_row = cursor.fetchone()

            return {
                "pedidos_activos_count": ped_row["total"] if ped_row else 0,
                "stock_bajo_count": stock_row["total"] if stock_row else 0,
            }
    finally:
        conn.close()


def calcular_resumen_lista(carrito_dict):
    """Calcula partidas y total a partir de un diccionario de carrito en sesión."""
    items = []
    total = Decimal("0.00")

    for prod_id, datos in carrito_dict.items():
        cantidad = Decimal(str(datos["cantidad"]))
        precio = Decimal(str(datos["precio_venta"]))
        subtotal = (cantidad * precio).quantize(Decimal("0.01"))
        total += subtotal
        items.append(
            {
                "id_producto": int(prod_id),
                "codigo_barras": datos.get("codigo_barras", ""),
                "nombre": datos["nombre"],
                "precio_venta": precio,
                "cantidad": cantidad,
                "subtotal": subtotal,
            }
        )

    return items, total.quantize(Decimal("0.01"))


@app.context_processor
def inject_carrito_publico():
    """Inyecta el resumen de la Canasta Express y el estado del cliente/membresía en vistas públicas."""
    items, subtotal = calcular_resumen_lista(session.get("carrito_express", {}))
    total_unidades = sum((item["cantidad"] for item in items), Decimal("0"))
    unidades_fmt = (
        int(total_unidades)
        if total_unidades == total_unidades.to_integral_value()
        else float(total_unidades)
    )

    cliente_actual = (
        obtener_cliente_actual()
        if not request.path.startswith("/pos") and session.get("cliente_id")
        else None
    )
    porcentaje_desc = (
        cliente_actual["membresia"]["descuento"] if cliente_actual else 0
    )
    descuento_membresia, total_final = calcular_descuento_membresia(
        subtotal, porcentaje_desc
    )
    puntos_estimados = calcular_puntos_por_compra(total_final)

    return {
        "cliente_actual": cliente_actual,
        "club_noria_niveles": CLUB_NORIA_NIVELES,
        "carrito_nav_count": len(items),
        "carrito_nav_unidades": unidades_fmt,
        "carrito_nav_subtotal": subtotal,
        "carrito_nav_descuento": descuento_membresia,
        "carrito_nav_porcentaje_descuento": porcentaje_desc,
        "carrito_nav_total": total_final,
        "carrito_nav_puntos_estimados": puntos_estimados,
    }


def resumen_carrito_express_dict():
    """Devuelve el estado actual de session['carrito_express'] con descuento de membresía en formato JSON."""
    items, subtotal = calcular_resumen_lista(session.get("carrito_express", {}))
    total_unidades = sum((item["cantidad"] for item in items), Decimal("0"))
    unidades_fmt = (
        int(total_unidades)
        if total_unidades == total_unidades.to_integral_value()
        else float(total_unidades)
    )
    cliente_actual = obtener_cliente_actual() if session.get("cliente_id") else None
    porcentaje_desc = (
        cliente_actual["membresia"]["descuento"] if cliente_actual else 0
    )
    descuento_membresia, total_final = calcular_descuento_membresia(
        subtotal, porcentaje_desc
    )
    puntos_estimados = calcular_puntos_por_compra(total_final)

    return {
        "items": [
            {
                "id_producto": item["id_producto"],
                "nombre": item["nombre"],
                "precio_venta": float(item["precio_venta"]),
                "cantidad": (
                    int(item["cantidad"])
                    if item["cantidad"] == item["cantidad"].to_integral_value()
                    else float(item["cantidad"])
                ),
                "subtotal": float(item["subtotal"]),
            }
            for item in items
        ],
        "count": len(items),
        "total_unidades": unidades_fmt,
        "subtotal": float(subtotal),
        "descuento_membresia": float(descuento_membresia),
        "porcentaje_descuento": porcentaje_desc,
        "nivel_membresia": (
            cliente_actual["nivel_membresia"] if cliente_actual else None
        ),
        "cliente_autenticado": bool(cliente_actual),
        "cliente_nombre": (
            cliente_actual["nombre_completo"] if cliente_actual else ""
        ),
        "cliente_telefono": (cliente_actual["telefono"] if cliente_actual else ""),
        "puntos_estimados": puntos_estimados,
        "total": float(total_final),
    }


def carrito_express_agregar_item(conn, id_producto, cantidad):
    """Agrega un producto a session['carrito_express'] validando existencia, estado activo y stock en MySQL."""
    try:
        id_prod_int = int(id_producto)
        cant_dec = Decimal(str(cantidad))
        if cant_dec <= 0:
            raise ValueError()
    except (TypeError, ValueError, InvalidOperation):
        return False, "Cantidad no válida.", None

    with conn.cursor() as cursor:
        cursor.execute(
            "SELECT id_producto, nombre, precio_venta, stock_actual FROM productos WHERE id_producto = %s AND activo = 1",
            (id_prod_int,),
        )
        producto = cursor.fetchone()

    if not producto:
        return False, "El producto no está disponible.", None

    carrito = session.get("carrito_express", {})
    key = str(producto["id_producto"])
    cantidad_actual = (
        Decimal(str(carrito[key]["cantidad"])) if key in carrito else Decimal("0.00")
    )
    nueva_cantidad = cantidad_actual + cant_dec

    if nueva_cantidad > Decimal(str(producto["stock_actual"])):
        stock_fmt = formatear_cantidad(producto["stock_actual"])
        return (
            False,
            f"Solo hay {stock_fmt} unidades disponibles de {producto['nombre']}.",
            producto,
        )

    carrito[key] = {
        "nombre": producto["nombre"],
        "precio_venta": str(producto["precio_venta"]),
        "cantidad": str(nueva_cantidad),
    }
    session["carrito_express"] = carrito
    session.modified = True
    return True, f"Agregado: {producto['nombre']}", producto


def carrito_express_quitar_item(id_producto, cantidad=None):
    """Quita un producto del carrito o resta una cantidad específica."""
    carrito = session.get("carrito_express", {})
    key = str(id_producto)
    if key not in carrito:
        return False, "Ese producto no está en tu carrito."

    nombre = carrito[key]["nombre"]
    if cantidad is None:
        carrito.pop(key, None)
        session["carrito_express"] = carrito
        session.modified = True
        return True, f"Se quitó {nombre} de tu carrito."

    try:
        cant_restar = Decimal(str(cantidad))
        if cant_restar <= 0:
            raise ValueError()
    except (TypeError, ValueError, InvalidOperation):
        return False, "Cantidad a quitar no válida."

    cant_actual = Decimal(str(carrito[key]["cantidad"]))
    nueva_cant = cant_actual - cant_restar
    if nueva_cant <= 0:
        carrito.pop(key, None)
        msg = f"Se quitó {nombre} de tu carrito."
    else:
        carrito[key]["cantidad"] = str(nueva_cant)
        msg = f"Se redujo {nombre} a {formatear_cantidad(nueva_cant)}."

    session["carrito_express"] = carrito
    session.modified = True
    return True, msg


def carrito_express_vaciar():
    """Vacía por completo session['carrito_express']."""
    session.pop("carrito_express", None)
    session.modified = True


# =========================================================
# MÓDULO PÚBLICO: TIENDA MULTIPÁGINA Y PEDIDOS EXPRESS
# =========================================================


@app.route("/")
def inicio():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT c.id_categoria, c.nombre, COUNT(p.id_producto) AS total_productos
                FROM categorias c
                LEFT JOIN productos p
                    ON p.id_categoria = c.id_categoria
                   AND p.activo = 1
                   AND p.stock_actual > 0
                GROUP BY c.id_categoria, c.nombre
                ORDER BY c.nombre ASC
            """)
            categorias = cursor.fetchall()

            cursor.execute("""
                SELECT p.id_producto, p.nombre, p.descripcion, p.imagen_url,
                       p.precio_venta, p.stock_actual, c.nombre AS categoria
                FROM productos p
                INNER JOIN categorias c ON p.id_categoria = c.id_categoria
                WHERE p.activo = 1 AND p.stock_actual > 0
                ORDER BY p.id_producto DESC
                LIMIT 8
            """)
            productos_destacados = cursor.fetchall()

            cursor.execute("""
                SELECT cliente_nombre, calificacion, comentario, fecha_hora
                FROM resenas
                WHERE visible = 1
                ORDER BY fecha_hora DESC
                LIMIT 3
            """)
            resenas_recientes = cursor.fetchall()

        items_carrito, subtotal_carrito = calcular_resumen_lista(
            session.get("carrito_express", {})
        )
        cliente_sesion = obtener_cliente_actual(conn) if session.get("cliente_id") else None
        pct_desc = cliente_sesion["membresia"]["descuento"] if cliente_sesion else 0
        descuento_carrito, total_carrito = calcular_descuento_membresia(
            subtotal_carrito, pct_desc
        )

        return render_template(
            "tienda/inicio.html",
            categorias=categorias,
            productos_destacados=productos_destacados,
            resenas_recientes=resenas_recientes,
            items_carrito=items_carrito,
            subtotal_carrito=subtotal_carrito,
            descuento_carrito=descuento_carrito,
            porcentaje_descuento=pct_desc,
            total_carrito=total_carrito,
        )
    finally:
        conn.close()


@app.route("/productos")
def catalogo():
    categoria_id = request.args.get("categoria", type=int)
    busqueda = request.args.get("q", "").strip()

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id_categoria, nombre FROM categorias ORDER BY nombre ASC"
            )
            categorias = cursor.fetchall()

            sql = """
                SELECT p.id_producto, p.nombre, p.descripcion, p.imagen_url,
                       p.precio_venta, p.stock_actual, c.nombre AS categoria
                FROM productos p
                INNER JOIN categorias c ON p.id_categoria = c.id_categoria
                WHERE p.activo = 1 AND p.stock_actual > 0
            """
            params = []

            if categoria_id:
                sql += " AND p.id_categoria = %s"
                params.append(categoria_id)

            if busqueda:
                sql += " AND (p.nombre LIKE %s OR p.descripcion LIKE %s)"
                like_param = f"%{busqueda}%"
                params.extend([like_param, like_param])

            sql += " ORDER BY c.nombre ASC, p.nombre ASC"
            cursor.execute(sql, params)
            productos = cursor.fetchall()

        items_carrito, subtotal_carrito = calcular_resumen_lista(
            session.get("carrito_express", {})
        )
        cliente_sesion = obtener_cliente_actual(conn) if session.get("cliente_id") else None
        pct_desc = cliente_sesion["membresia"]["descuento"] if cliente_sesion else 0
        descuento_carrito, total_carrito = calcular_descuento_membresia(
            subtotal_carrito, pct_desc
        )
        puntos_estimados = calcular_puntos_por_compra(total_carrito)

        return render_template(
            "tienda/productos.html",
            productos=productos,
            categorias=categorias,
            categoria_activa=categoria_id,
            busqueda=busqueda,
            items_carrito=items_carrito,
            subtotal_carrito=subtotal_carrito,
            descuento_carrito=descuento_carrito,
            porcentaje_descuento=pct_desc,
            puntos_estimados=puntos_estimados,
            total_carrito=total_carrito,
        )
    finally:
        conn.close()


@app.route("/resenas")
def resenas():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT cliente_nombre, calificacion, comentario, fecha_hora
                FROM resenas
                WHERE visible = 1
                ORDER BY fecha_hora DESC
                LIMIT 24
            """)
            lista_resenas = cursor.fetchall()

        promedio = (
            round(
                sum(r["calificacion"] for r in lista_resenas) / len(lista_resenas), 1
            )
            if lista_resenas
            else 5.0
        )

        return render_template(
            "tienda/resenas.html",
            resenas=lista_resenas,
            promedio_calificacion=promedio,
        )
    finally:
        conn.close()


@app.route("/contacto")
def contacto():
    return render_template("tienda/contacto.html")


@app.route("/carrito/agregar", methods=["POST"])
def carrito_agregar():
    id_producto = request.form.get("id_producto") or request.args.get("id_producto")
    cantidad_str = request.form.get("cantidad", "1")

    try:
        cantidad = Decimal(cantidad_str)
        if cantidad <= 0:
            raise ValueError()
    except (ValueError, InvalidOperation):
        flash("Cantidad no válida.", "danger")
        return redirect(url_for("catalogo"))

    conn = get_db_connection()
    try:
        ok, msg, _ = carrito_express_agregar_item(conn, id_producto, cantidad)
        flash(msg, "success" if ok else "warning")
    finally:
        conn.close()

    return redirect(url_for("catalogo"))


@app.route("/carrito/quitar/<int:id_producto>", methods=["POST"])
def carrito_quitar(id_producto):
    ok, _ = carrito_express_quitar_item(id_producto)
    if ok:
        flash("Producto eliminado de tu canasta.", "info")
    return redirect(url_for("catalogo"))


@app.route("/carrito/eliminar/<int:id_producto>", methods=["POST"])
def carrito_eliminar(id_producto):
    ok, _ = carrito_express_quitar_item(id_producto)
    if ok:
        flash("Artículo retirado del carrito.", "info")
    return redirect(url_for("catalogo"))


@app.route("/carrito/vaciar", methods=["POST"])
def carrito_vaciar():
    carrito_express_vaciar()
    flash("Carrito vaciado.", "info")
    return redirect(url_for("catalogo"))


@app.route("/pedido-express/confirmar", methods=["POST"])
def confirmar_pedido_express():
    cliente_nombre = request.form.get("cliente_express", "").strip()
    telefono_raw = request.form.get("telefono_express", "").strip()
    metodo_pago = request.form.get("metodo_pago", "Efectivo").strip()

    if metodo_pago not in {"Efectivo", "Transferencia", "Tarjeta"}:
        flash("Método de pago no válido.", "danger")
        return redirect(url_for("catalogo"))

    items_carrito, _ = calcular_resumen_lista(session.get("carrito_express", {}))

    if not items_carrito:
        flash("Tu canasta está vacía.", "warning")
        return redirect(url_for("catalogo"))

    if not cliente_nombre or not telefono_raw:
        flash(
            "Por favor ingresa tu nombre y teléfono para avisarte cuando esté listo.",
            "warning",
        )
        return redirect(url_for("catalogo"))

    tel_ok, telefono, tel_error = validar_telefono_10(telefono_raw)
    if not tel_ok:
        flash(tel_error, "warning")
        return redirect(url_for("catalogo") + "#abrir-canasta")

    cliente_id = session.get("cliente_id")
    puntos_ganados = 0
    subio_de_nivel = None

    conn = get_db_connection()
    try:
        conn.begin()
        with conn.cursor() as cursor:
            subtotal_verificado = Decimal("0.00")
            lineas_validadas = []

            for item in sorted(items_carrito, key=lambda x: x["id_producto"]):
                cursor.execute(
                    "SELECT id_producto, nombre, precio_venta, stock_actual FROM productos WHERE id_producto = %s FOR UPDATE",
                    (item["id_producto"],),
                )
                prod_db = cursor.fetchone()

                if not prod_db or prod_db["stock_actual"] < item["cantidad"]:
                    conn.rollback()
                    nombre_err = prod_db["nombre"] if prod_db else "un producto"
                    flash(
                        f"Inventario insuficiente para {nombre_err}. Revisa tu canasta.",
                        "danger",
                    )
                    return redirect(url_for("catalogo"))

                precio_real = prod_db["precio_venta"]
                subtotal = (precio_real * item["cantidad"]).quantize(Decimal("0.01"))
                subtotal_verificado += subtotal

                lineas_validadas.append(
                    {
                        "id_producto": prod_db["id_producto"],
                        "cantidad": item["cantidad"],
                        "precio_unitario": precio_real,
                        "subtotal": subtotal,
                    }
                )

            # Aplicar descuento de membresía Club NÓRIA si el cliente inició sesión
            cliente_db = None
            porcentaje_descuento = 0
            descuento_membresia = Decimal("0.00")
            total_final = subtotal_verificado

            if cliente_id:
                cursor.execute(
                    """
                    SELECT id_cliente, nombre_completo, puntos, nivel_membresia
                    FROM clientes
                    WHERE id_cliente = %s AND activo = 1
                    FOR UPDATE
                    """,
                    (cliente_id,),
                )
                cliente_db = cursor.fetchone()
                if cliente_db:
                    info_actual = obtener_info_membresia(cliente_db["puntos"])
                    porcentaje_descuento = info_actual["descuento"]
                    descuento_membresia, total_final = calcular_descuento_membresia(
                        subtotal_verificado, porcentaje_descuento
                    )
                    puntos_ganados = calcular_puntos_por_compra(total_final)

            token = secrets.token_urlsafe(8)
            if cliente_db:
                cursor.execute(
                    """
                    INSERT INTO ventas (
                        id_empleado, id_afiliado, id_cliente, canal, estado_pedido,
                        cliente_express, telefono_express, subtotal_original,
                        descuento_membresia, porcentaje_descuento, puntos_ganados,
                        total, metodo_pago, token_publico
                    )
                    VALUES (NULL, NULL, %s, 'express', 'pendiente', %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        cliente_db["id_cliente"],
                        cliente_nombre,
                        telefono,
                        subtotal_verificado,
                        descuento_membresia,
                        porcentaje_descuento,
                        puntos_ganados,
                        total_final,
                        metodo_pago,
                        token,
                    ),
                )
            else:
                cursor.execute(
                    """
                    INSERT INTO ventas (id_empleado, id_afiliado, canal, estado_pedido,
                                        cliente_express, telefono_express, total, metodo_pago, token_publico)
                    VALUES (NULL, NULL, 'express', 'pendiente', %s, %s, %s, %s, %s)
                    """,
                    (cliente_nombre, telefono, total_final, metodo_pago, token),
                )

            id_venta = cursor.lastrowid
            codigo_recoleccion = f"EXP-{id_venta:04d}"

            cursor.execute(
                "UPDATE ventas SET codigo_recoleccion = %s WHERE id_venta = %s",
                (codigo_recoleccion, id_venta),
            )

            for linea in lineas_validadas:
                cursor.execute(
                    """
                    INSERT INTO detalle_ventas (id_venta, id_producto, cantidad, precio_unitario, subtotal)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        id_venta,
                        linea["id_producto"],
                        linea["cantidad"],
                        linea["precio_unitario"],
                        linea["subtotal"],
                    ),
                )

                cursor.execute(
                    """
                    UPDATE productos
                    SET stock_actual = stock_actual - %s
                    WHERE id_producto = %s
                    """,
                    (linea["cantidad"], linea["id_producto"]),
                )

            # Acumulación automática de puntos y ascenso de nivel en Club NÓRIA
            if cliente_db:
                nivel_anterior = obtener_info_membresia(cliente_db["puntos"])["nivel"]
                nuevos_puntos = int(cliente_db["puntos"] or 0) + puntos_ganados
                info_nueva = obtener_info_membresia(nuevos_puntos)
                nuevo_nivel = info_nueva["nivel"]

                cursor.execute(
                    """
                    UPDATE clientes
                    SET puntos = %s, nivel_membresia = %s
                    WHERE id_cliente = %s
                    """,
                    (nuevos_puntos, nuevo_nivel, cliente_db["id_cliente"]),
                )

                if puntos_ganados > 0 or descuento_membresia > 0:
                    desc_mov = f"Compra Pedido Express {codigo_recoleccion}"
                    if porcentaje_descuento > 0:
                        desc_mov += f" (descuento {porcentaje_descuento}% aplicado)"
                    cursor.execute(
                        """
                        INSERT INTO movimientos_puntos (
                            id_cliente, id_venta, tipo, puntos,
                            monto_compra, descuento_aplicado, descripcion
                        )
                        VALUES (%s, %s, 'acumulacion', %s, %s, %s, %s)
                        """,
                        (
                            cliente_db["id_cliente"],
                            id_venta,
                            puntos_ganados,
                            total_final,
                            descuento_membresia,
                            desc_mov,
                        ),
                    )

                if nuevo_nivel != nivel_anterior:
                    subio_de_nivel = (nuevo_nivel, info_nueva["descuento"])

        conn.commit()
        session.pop("carrito_express", None)
        if subio_de_nivel:
            flash(
                f"Ganaste {puntos_ganados} puntos en Club NÓRIA y subiste al nivel {subio_de_nivel[0]} "
                f"con {subio_de_nivel[1]}% de descuento en tus próximas compras.",
                "success",
            )
        elif cliente_db and puntos_ganados > 0:
            flash(
                f"Pedido confirmado. Sumaste +{puntos_ganados} puntos a tu cuenta Club NÓRIA.",
                "success",
            )
        return redirect(url_for("ver_ticket_express", token=token))

    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al confirmar pedido express")
        flash(
            "No se pudo procesar tu pedido en este momento. Intenta de nuevo.", "danger"
        )
        return redirect(url_for("catalogo"))
    finally:
        conn.close()


@app.route("/pedido-express/<token>")
def ver_ticket_express(token):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            try:
                cursor.execute(
                    """
                    SELECT id_venta, codigo_recoleccion, cliente_express, telefono_express,
                           estado_pedido, fecha_hora, total, metodo_pago,
                           subtotal_original, descuento_membresia, porcentaje_descuento, puntos_ganados
                    FROM ventas
                    WHERE token_publico = %s AND canal = 'express'
                    """,
                    (token,),
                )
                pedido = cursor.fetchone()
            except pymysql.MySQLError:
                # Compatibilidad previa a ejecutar la migración SQL de Club NÓRIA
                cursor.execute(
                    """
                    SELECT id_venta, codigo_recoleccion, cliente_express, telefono_express,
                           estado_pedido, fecha_hora, total, metodo_pago
                    FROM ventas
                    WHERE token_publico = %s AND canal = 'express'
                    """,
                    (token,),
                )
                pedido = cursor.fetchone()

            if not pedido:
                flash("No se encontró el pedido solicitado.", "warning")
                return redirect(url_for("catalogo"))

            cursor.execute(
                """
                SELECT d.cantidad, d.precio_unitario, d.subtotal, p.nombre
                FROM detalle_ventas d
                INNER JOIN productos p ON d.id_producto = p.id_producto
                WHERE d.id_venta = %s
                """,
                (pedido["id_venta"],),
            )
            detalles = cursor.fetchall()

        return render_template(
            "tienda/ticket_express.html", pedido=pedido, detalles=detalles
        )
    finally:
        conn.close()


# =========================================================
# MÓDULO PÚBLICO: CUENTAS DE CLIENTES Y MEMBRESÍA CLUB NÓRIA
# =========================================================


@app.route("/cuenta/registro", methods=["GET", "POST"])
def cuenta_registro():
    if session.get("cliente_id"):
        return redirect(url_for("membresia"))

    form_data = {"nombre_completo": "", "correo": "", "telefono": ""}
    next_url = request.args.get("next") or request.form.get("next") or ""

    if request.method == "POST":
        nombre = request.form.get("nombre_completo", "").strip()
        correo_raw = request.form.get("correo", "").strip()
        telefono_raw = request.form.get("telefono", "").strip()
        password = request.form.get("password", "")
        confirmar_password = request.form.get("confirmar_password", "")

        form_data = {
            "nombre_completo": nombre,
            "correo": correo_raw,
            "telefono": telefono_raw,
        }

        if not nombre or len(nombre) < 3 or len(nombre) > 120:
            flash("Ingresa tu nombre completo (entre 3 y 120 caracteres).", "warning")
            return render_template(
                "tienda/cuenta_registro.html", form_data=form_data, next_url=next_url
            )

        correo_ok, correo_norm, correo_error = validar_correo_real(correo_raw)
        if not correo_ok:
            flash(correo_error, "danger")
            return render_template(
                "tienda/cuenta_registro.html", form_data=form_data, next_url=next_url
            )

        tel_ok, telefono, tel_error = validar_telefono_10(telefono_raw)
        if not tel_ok:
            flash(tel_error, "danger")
            return render_template(
                "tienda/cuenta_registro.html", form_data=form_data, next_url=next_url
            )

        if len(password) < 6:
            flash("La contraseña debe tener al menos 6 caracteres.", "warning")
            return render_template(
                "tienda/cuenta_registro.html", form_data=form_data, next_url=next_url
            )

        if password != confirmar_password:
            flash("Las contraseñas no coinciden.", "warning")
            return render_template(
                "tienda/cuenta_registro.html", form_data=form_data, next_url=next_url
            )

        usa_smtp = smtp_esta_configurado()
        token_verif = secrets.token_urlsafe(32) if usa_smtp else None
        expira_verif = (
            (datetime.now() + timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
            if usa_smtp
            else None
        )
        correo_verificado = 0 if usa_smtp else 1
        password_hash = generate_password_hash(password)

        conn = get_db_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT id_cliente FROM clientes WHERE correo = %s LIMIT 1",
                    (correo_norm,),
                )
                if cursor.fetchone():
                    flash(
                        "Ya existe una cuenta registrada con ese correo electrónico. Inicia sesión para continuar.",
                        "warning",
                    )
                    return render_template(
                        "tienda/cuenta_registro.html",
                        form_data=form_data,
                        next_url=next_url,
                    )

                cursor.execute(
                    """
                    INSERT INTO clientes (
                        nombre_completo, correo, telefono, password_hash,
                        puntos, nivel_membresia, correo_verificado,
                        token_verificacion, token_verificacion_expira, activo
                    )
                    VALUES (%s, %s, %s, %s, 0, 'Básico', %s, %s, %s, 1)
                    """,
                    (
                        nombre,
                        correo_norm,
                        telefono,
                        password_hash,
                        correo_verificado,
                        token_verif,
                        expira_verif,
                    ),
                )
                nuevo_id = cursor.lastrowid
            conn.commit()
        except pymysql.MySQLError:
            conn.rollback()
            app.logger.exception("Error al registrar cuenta de cliente")
            flash(
                "No se pudo completar tu registro en este momento. Verifica que las tablas de Club NÓRIA estén actualizadas.",
                "danger",
            )
            return render_template(
                "tienda/cuenta_registro.html", form_data=form_data, next_url=next_url
            )
        finally:
            conn.close()

        if usa_smtp and token_verif:
            enlace = url_for("cuenta_verificar", token=token_verif, _external=True)
            enviado, err_smtp = enviar_correo_verificacion(correo_norm, nombre, enlace)
            if enviado:
                flash(
                    "Cuenta creada. Te enviamos un enlace de verificación a tu correo para activarla antes de iniciar sesión.",
                    "success",
                )
            else:
                flash(
                    f"Cuenta creada, pero {err_smtp}",
                    "warning",
                )
            return redirect(url_for("cuenta_login"))

        session["cliente_id"] = nuevo_id
        session["cliente_nombre"] = nombre
        session["cliente_correo"] = correo_norm
        flash(
            f"Bienvenido a Club NÓRIA, {nombre}. Ya acumulas puntos en cada Pedido Express.",
            "success",
        )
        if _es_redireccion_segura(next_url):
            return redirect(next_url)
        return redirect(url_for("membresia"))

    return render_template(
        "tienda/cuenta_registro.html", form_data=form_data, next_url=next_url
    )


@app.route("/cuenta/verificar/<token>")
def cuenta_verificar(token):
    token_limpio = (token or "").strip()
    if not token_limpio:
        flash("Enlace de verificación no válido.", "danger")
        return redirect(url_for("cuenta_login"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_cliente, nombre_completo, correo_verificado, token_verificacion_expira
                FROM clientes
                WHERE token_verificacion = %s AND activo = 1
                LIMIT 1
                """,
                (token_limpio,),
            )
            cliente = cursor.fetchone()

            if not cliente:
                flash("El enlace de verificación no es válido o ya fue utilizado.", "warning")
                return redirect(url_for("cuenta_login"))

            expira = cliente.get("token_verificacion_expira")
            if expira and expira < datetime.now():
                flash(
                    "El enlace de verificación expiró. Solicita un nuevo registro o contacta a soporte.",
                    "warning",
                )
                return redirect(url_for("cuenta_login"))

            cursor.execute(
                """
                UPDATE clientes
                SET correo_verificado = 1,
                    token_verificacion = NULL,
                    token_verificacion_expira = NULL
                WHERE id_cliente = %s
                """,
                (cliente["id_cliente"],),
            )
        conn.commit()
        flash(
            f"Correo verificado correctamente. Ya puedes iniciar sesión, {cliente['nombre_completo']}.",
            "success",
        )
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al verificar cuenta de cliente")
        flash("No fue posible verificar tu cuenta en este momento.", "danger")
    finally:
        conn.close()

    return redirect(url_for("cuenta_login"))


@app.route("/cuenta/login", methods=["GET", "POST"])
def cuenta_login():
    if session.get("cliente_id"):
        return redirect(url_for("membresia"))

    correo_previo = ""
    next_url = request.args.get("next") or request.form.get("next") or ""

    if request.method == "POST":
        correo_raw = request.form.get("correo", "").strip()
        password = request.form.get("password", "")
        correo_previo = correo_raw

        correo_ok, correo_norm, correo_error = validar_correo_real(correo_raw)
        if not correo_ok:
            flash(correo_error, "danger")
            return render_template(
                "tienda/cuenta_login.html",
                correo_previo=correo_previo,
                next_url=next_url,
            )

        if not password:
            flash("Ingresa tu contraseña.", "warning")
            return render_template(
                "tienda/cuenta_login.html",
                correo_previo=correo_previo,
                next_url=next_url,
            )

        conn = get_db_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT id_cliente, nombre_completo, correo, password_hash,
                           correo_verificado, activo
                    FROM clientes
                    WHERE correo = %s
                    LIMIT 1
                    """,
                    (correo_norm,),
                )
                cliente = cursor.fetchone()
        except pymysql.MySQLError:
            app.logger.exception("Error al consultar cliente en login")
            flash(
                "No se pudo iniciar sesión en este momento. Verifica la conexión a la base de datos.",
                "danger",
            )
            return render_template(
                "tienda/cuenta_login.html",
                correo_previo=correo_previo,
                next_url=next_url,
            )
        finally:
            conn.close()

        if (
            not cliente
            or not cliente.get("activo")
            or not check_password_hash(cliente["password_hash"], password)
        ):
            flash("Correo o contraseña incorrectos.", "danger")
            return render_template(
                "tienda/cuenta_login.html",
                correo_previo=correo_previo,
                next_url=next_url,
            )

        if smtp_esta_configurado() and not cliente.get("correo_verificado"):
            flash(
                "Tu cuenta aún no ha sido activada. Revisa tu bandeja de entrada y abre el enlace de verificación.",
                "warning",
            )
            return render_template(
                "tienda/cuenta_login.html",
                correo_previo=correo_previo,
                next_url=next_url,
            )

        session["cliente_id"] = cliente["id_cliente"]
        session["cliente_nombre"] = cliente["nombre_completo"]
        session["cliente_correo"] = cliente["correo"]
        flash(f"Hola de nuevo, {cliente['nombre_completo']}.", "success")

        if _es_redireccion_segura(next_url):
            return redirect(next_url)
        return redirect(url_for("membresia"))

    return render_template(
        "tienda/cuenta_login.html",
        correo_previo=correo_previo,
        next_url=next_url,
    )


@app.route("/cuenta/logout")
def cuenta_logout():
    session.pop("cliente_id", None)
    session.pop("cliente_nombre", None)
    session.pop("cliente_correo", None)
    flash("Has cerrado tu sesión de cliente.", "info")
    return redirect(url_for("inicio"))


@app.route("/cuenta/perfil", methods=["GET", "POST"])
@cliente_login_requerido
def cuenta_perfil():
    conn = get_db_connection()
    try:
        cliente = obtener_cliente_actual(conn)
        if not cliente:
            flash("Tu sesión ha expirado. Inicia sesión nuevamente.", "warning")
            return redirect(url_for("cuenta_login"))

        if request.method == "POST":
            nombre = request.form.get("nombre_completo", "").strip()
            correo_raw = request.form.get("correo", "").strip()
            telefono_raw = request.form.get("telefono", "").strip()
            nueva_password = request.form.get("nueva_password", "")
            confirmar_password = request.form.get("confirmar_password", "")

            if not nombre or len(nombre) < 3 or len(nombre) > 120:
                flash("Ingresa tu nombre completo (entre 3 y 120 caracteres).", "warning")
                return redirect(url_for("cuenta_perfil"))

            correo_ok, correo_norm, correo_error = validar_correo_real(correo_raw)
            if not correo_ok:
                flash(correo_error, "danger")
                return redirect(url_for("cuenta_perfil"))

            tel_ok, telefono, tel_error = validar_telefono_10(telefono_raw)
            if not tel_ok:
                flash(tel_error, "danger")
                return redirect(url_for("cuenta_perfil"))

            if nueva_password:
                if len(nueva_password) < 6:
                    flash("La nueva contraseña debe tener al menos 6 caracteres.", "warning")
                    return redirect(url_for("cuenta_perfil"))
                if nueva_password != confirmar_password:
                    flash("Las contraseñas nuevas no coinciden.", "warning")
                    return redirect(url_for("cuenta_perfil"))

            try:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT id_cliente FROM clientes WHERE correo = %s AND id_cliente != %s LIMIT 1",
                        (correo_norm, cliente["id_cliente"]),
                    )
                    if cursor.fetchone():
                        flash(
                            "Ese correo ya está registrado por otra cuenta.",
                            "warning",
                        )
                        return redirect(url_for("cuenta_perfil"))

                    if nueva_password:
                        hash_pwd = generate_password_hash(nueva_password)
                        cursor.execute(
                            """
                            UPDATE clientes
                            SET nombre_completo = %s, correo = %s, telefono = %s, password_hash = %s
                            WHERE id_cliente = %s
                            """,
                            (
                                nombre,
                                correo_norm,
                                telefono,
                                hash_pwd,
                                cliente["id_cliente"],
                            ),
                        )
                    else:
                        cursor.execute(
                            """
                            UPDATE clientes
                            SET nombre_completo = %s, correo = %s, telefono = %s
                            WHERE id_cliente = %s
                            """,
                            (nombre, correo_norm, telefono, cliente["id_cliente"]),
                        )
                conn.commit()
                session["cliente_nombre"] = nombre
                session["cliente_correo"] = correo_norm
                flash("Tus datos de perfil fueron actualizados correctamente.", "success")
                return redirect(url_for("cuenta_perfil"))
            except pymysql.MySQLError:
                conn.rollback()
                app.logger.exception("Error al actualizar perfil del cliente")
                flash("No se pudieron guardar los cambios en tu perfil.", "danger")
                return redirect(url_for("cuenta_perfil"))

        # Consultar últimos pedidos express del cliente
        pedidos_recientes = []
        try:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT id_venta, codigo_recoleccion, estado_pedido, fecha_hora,
                           subtotal_original, descuento_membresia, porcentaje_descuento,
                           puntos_ganados, total, metodo_pago, token_publico
                    FROM ventas
                    WHERE id_cliente = %s AND canal = 'express'
                    ORDER BY fecha_hora DESC
                    LIMIT 10
                    """,
                    (cliente["id_cliente"],),
                )
                pedidos_recientes = cursor.fetchall()
        except pymysql.MySQLError:
            pedidos_recientes = []

        return render_template(
            "tienda/cuenta_perfil.html",
            cliente=cliente,
            pedidos_recientes=pedidos_recientes,
        )
    finally:
        conn.close()


@app.route("/membresia")
def membresia():
    cliente = None
    movimientos = []
    ahorro_acumulado = Decimal("0.00")

    if session.get("cliente_id"):
        conn = get_db_connection()
        try:
            cliente = obtener_cliente_actual(conn)
            if cliente:
                with conn.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT id_movimiento, id_venta, tipo, puntos,
                               monto_compra, descuento_aplicado, descripcion, fecha_hora
                        FROM movimientos_puntos
                        WHERE id_cliente = %s
                        ORDER BY fecha_hora DESC, id_movimiento DESC
                        LIMIT 20
                        """,
                        (cliente["id_cliente"],),
                    )
                    movimientos = cursor.fetchall()

                    cursor.execute(
                        """
                        SELECT COALESCE(SUM(descuento_aplicado), 0.00) AS total_ahorro
                        FROM movimientos_puntos
                        WHERE id_cliente = %s
                        """,
                        (cliente["id_cliente"],),
                    )
                    row_ahorro = cursor.fetchone()
                    if row_ahorro and row_ahorro.get("total_ahorro") is not None:
                        ahorro_acumulado = Decimal(str(row_ahorro["total_ahorro"]))
        except pymysql.MySQLError:
            movimientos = []
        finally:
            conn.close()

    return render_template(
        "tienda/membresia.html",
        cliente=cliente,
        niveles=CLUB_NORIA_NIVELES,
        movimientos=movimientos,
        ahorro_acumulado=ahorro_acumulado,
        smtp_activo=smtp_esta_configurado(),
    )


# =========================================================
# MÓDULO PRIVADO POS: AUTENTICACIÓN DE EMPLEADOS
# =========================================================


@app.route("/pos/setup", methods=["GET", "POST"])
def pos_setup():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) AS total FROM empleados WHERE password_hash IS NOT NULL AND password_hash != ''"
            )
            if cursor.fetchone()["total"] > 0:
                return redirect(url_for("pos_login"))

            if request.method == "POST":
                id_empleado = request.form.get("id_empleado", type=int)
                correo = request.form.get("correo", "").strip().lower()
                password = request.form.get("password", "")

                if not id_empleado or not correo or len(password) < 4:
                    flash(
                        "Selecciona un empleado, ingresa un correo válido y una contraseña de al menos 4 caracteres.",
                        "warning",
                    )
                else:
                    hash_pwd = generate_password_hash(password)
                    cursor.execute(
                        """
                        UPDATE empleados
                        SET correo = %s, password_hash = %s, rol = 'Admin'
                        WHERE id_empleado = %s
                    """,
                        (correo, hash_pwd, id_empleado),
                    )
                    conn.commit()
                    flash(
                        "Credenciales configuradas correctamente. Ya puedes iniciar sesión.",
                        "success",
                    )
                    return redirect(url_for("pos_login"))

            cursor.execute(
                "SELECT id_empleado, nombre_completo, rol FROM empleados WHERE estado = 1"
            )
            empleados = cursor.fetchall()
            return render_template("pos/setup.html", empleados=empleados)
    finally:
        conn.close()


@app.route("/pos/login", methods=["GET", "POST"])
def pos_login():
    if "empleado_id" in session:
        return redirect(url_for("pos_caja"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) AS total FROM empleados WHERE password_hash IS NOT NULL AND password_hash != ''"
            )
            if cursor.fetchone()["total"] == 0:
                return redirect(url_for("pos_setup"))

            if request.method == "POST":
                correo = request.form.get("correo", "").strip().lower()
                password = request.form.get("password", "")

                cursor.execute(
                    """
                    SELECT id_empleado, nombre_completo, correo, password_hash, rol
                    FROM empleados
                    WHERE correo = %s AND estado = 1
                """,
                    (correo,),
                )
                empleado = cursor.fetchone()

                if (
                    empleado
                    and empleado["password_hash"]
                    and check_password_hash(empleado["password_hash"], password)
                ):
                    session["empleado_id"] = empleado["id_empleado"]
                    session["empleado_nombre"] = empleado["nombre_completo"]
                    session["empleado_rol"] = empleado["rol"]
                    flash(f"Bienvenido, {empleado['nombre_completo']}.", "success")
                    return redirect(url_for("pos_caja"))

                flash("Correo o contraseña incorrectos, o cuenta inactiva.", "danger")

        return render_template("pos/login.html")
    finally:
        conn.close()


@app.route("/pos/logout")
def pos_logout():
    session.pop("empleado_id", None)
    session.pop("empleado_nombre", None)
    session.pop("empleado_rol", None)
    session.pop("carrito_pos", None)
    flash("Sesión cerrada.", "info")
    return redirect(url_for("catalogo"))


# =========================================================
# MÓDULO PRIVADO POS: CAJA RÁPIDA EN MOSTRADOR
# =========================================================


@app.route("/pos/caja")
@login_requerido
def pos_caja():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT id_producto, codigo_barras, nombre, precio_venta, stock_actual
                FROM productos
                WHERE activo = 1 AND stock_actual > 0
                ORDER BY nombre ASC
            """)
            productos = cursor.fetchall()

            cursor.execute("""
                SELECT id_afiliado, nombre_completo, limite_credito, saldo_deudor
                FROM afiliados
                ORDER BY nombre_completo ASC
            """)
            afiliados = cursor.fetchall()

        items_ticket, total_ticket = calcular_resumen_lista(
            session.get("carrito_pos", {})
        )

        return render_template(
            "pos/caja.html",
            productos=productos,
            afiliados=afiliados,
            items_ticket=items_ticket,
            total_ticket=total_ticket,
        )
    finally:
        conn.close()


@app.route("/pos/caja/agregar", methods=["POST"])
@login_requerido
def pos_caja_agregar():
    termino = request.form.get("termino", "").strip()
    cantidad_str = request.form.get("cantidad", "1")

    if not termino:
        return redirect(url_for("pos_caja"))

    try:
        cantidad = Decimal(cantidad_str)
        if cantidad <= 0:
            raise ValueError()
    except (ValueError, InvalidOperation):
        flash("Cantidad inválida.", "danger")
        return redirect(url_for("pos_caja"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_producto, codigo_barras, nombre, precio_venta, stock_actual
                FROM productos
                WHERE activo = 1 AND (codigo_barras = %s OR CAST(id_producto AS CHAR) = %s)
                LIMIT 1
            """,
                (termino, termino),
            )
            producto = cursor.fetchone()

            if not producto:
                cursor.execute(
                    """
                    SELECT id_producto, codigo_barras, nombre, precio_venta, stock_actual
                    FROM productos
                    WHERE activo = 1 AND nombre LIKE %s
                    ORDER BY nombre ASC
                    LIMIT 1
                """,
                    (f"%{termino}%",),
                )
                producto = cursor.fetchone()

        if not producto:
            flash(f'No se encontró ningún producto activo con "{termino}".', "warning")
            return redirect(url_for("pos_caja"))

        carrito = session.get("carrito_pos", {})
        key = str(producto["id_producto"])
        cant_actual = (
            Decimal(str(carrito[key]["cantidad"]))
            if key in carrito
            else Decimal("0.00")
        )
        nueva_cant = cant_actual + cantidad

        if nueva_cant > producto["stock_actual"]:
            flash(
                f"Stock insuficiente para {producto['nombre']} (Disponible: {producto['stock_actual']}).",
                "warning",
            )
            return redirect(url_for("pos_caja"))

        carrito[key] = {
            "codigo_barras": producto["codigo_barras"] or "",
            "nombre": producto["nombre"],
            "precio_venta": str(producto["precio_venta"]),
            "cantidad": str(nueva_cant),
        }
        session["carrito_pos"] = carrito
        session.modified = True
    finally:
        conn.close()

    return redirect(url_for("pos_caja"))


@app.route("/pos/caja/restar/<int:id_producto>", methods=["POST"])
@login_requerido
def pos_caja_restar(id_producto):
    carrito = session.get("carrito_pos", {})
    key = str(id_producto)
    if key in carrito:
        cant_actual = Decimal(str(carrito[key]["cantidad"]))
        nueva_cant = cant_actual - Decimal("1")
        if nueva_cant <= 0:
            del carrito[key]
        else:
            carrito[key]["cantidad"] = str(nueva_cant)
        session["carrito_pos"] = carrito
        session.modified = True
    return redirect(url_for("pos_caja"))


@app.route("/pos/caja/eliminar/<int:id_producto>", methods=["POST"])
@login_requerido
def pos_caja_eliminar(id_producto):
    carrito = session.get("carrito_pos", {})
    key = str(id_producto)
    if key in carrito:
        del carrito[key]
        session["carrito_pos"] = carrito
        session.modified = True
    return redirect(url_for("pos_caja"))


@app.route("/pos/caja/vaciar", methods=["POST"])
@login_requerido
def pos_caja_vaciar():
    session.pop("carrito_pos", None)
    return redirect(url_for("pos_caja"))


@app.route("/pos/caja/cobrar", methods=["POST"])
@login_requerido
def pos_caja_cobrar():
    metodo_pago = request.form.get("metodo_pago", "Efectivo").strip()
    id_afiliado = request.form.get("id_afiliado", type=int)

    if metodo_pago not in {"Efectivo", "Transferencia", "Tarjeta", "Credito"}:
        flash("Método de pago no válido.", "danger")
        return redirect(url_for("pos_caja"))

    items_ticket, _ = calcular_resumen_lista(session.get("carrito_pos", {}))

    if not items_ticket:
        flash("Agrega al menos un producto al ticket antes de cobrar.", "warning")
        return redirect(url_for("pos_caja"))

    if metodo_pago == "Credito" and not id_afiliado:
        flash(
            "Selecciona un cliente afiliado para registrar una venta a crédito.",
            "warning",
        )
        return redirect(url_for("pos_caja"))

    conn = get_db_connection()
    try:
        conn.begin()
        with conn.cursor() as cursor:
            total_verificado = Decimal("0.00")
            lineas = []

            for item in sorted(items_ticket, key=lambda x: x["id_producto"]):
                cursor.execute(
                    "SELECT id_producto, nombre, precio_venta, stock_actual FROM productos WHERE id_producto = %s FOR UPDATE",
                    (item["id_producto"],),
                )
                prod_db = cursor.fetchone()

                if not prod_db or prod_db["stock_actual"] < item["cantidad"]:
                    conn.rollback()
                    flash(f"Existencia insuficiente para {item['nombre']}.", "danger")
                    return redirect(url_for("pos_caja"))

                subtotal = (prod_db["precio_venta"] * item["cantidad"]).quantize(
                    Decimal("0.01")
                )
                total_verificado += subtotal
                lineas.append(
                    {
                        "id_producto": prod_db["id_producto"],
                        "cantidad": item["cantidad"],
                        "precio_unitario": prod_db["precio_venta"],
                        "subtotal": subtotal,
                    }
                )

            afiliado_valido = None
            if metodo_pago == "Credito":
                cursor.execute(
                    "SELECT id_afiliado, nombre_completo, limite_credito, saldo_deudor FROM afiliados WHERE id_afiliado = %s FOR UPDATE",
                    (id_afiliado,),
                )
                afil = cursor.fetchone()
                if not afil:
                    conn.rollback()
                    flash("El afiliado seleccionado no existe.", "danger")
                    return redirect(url_for("pos_caja"))

                disponible = afil["limite_credito"] - afil["saldo_deudor"]
                if total_verificado > disponible:
                    conn.rollback()
                    flash(
                        f"Crédito insuficiente para {afil['nombre_completo']}. Disponible: ${disponible:.2f}",
                        "danger",
                    )
                    return redirect(url_for("pos_caja"))

                cursor.execute(
                    "UPDATE afiliados SET saldo_deudor = saldo_deudor + %s WHERE id_afiliado = %s",
                    (total_verificado, id_afiliado),
                )
                afiliado_valido = id_afiliado

            cursor.execute(
                """
                INSERT INTO ventas (id_empleado, id_afiliado, canal, estado_pedido, total, metodo_pago)
                VALUES (%s, %s, 'mostrador', 'completado', %s, %s)
            """,
                (
                    session["empleado_id"],
                    afiliado_valido,
                    total_verificado,
                    metodo_pago,
                ),
            )

            id_venta = cursor.lastrowid

            for linea in lineas:
                cursor.execute(
                    """
                    INSERT INTO detalle_ventas (id_venta, id_producto, cantidad, precio_unitario, subtotal)
                    VALUES (%s, %s, %s, %s, %s)
                """,
                    (
                        id_venta,
                        linea["id_producto"],
                        linea["cantidad"],
                        linea["precio_unitario"],
                        linea["subtotal"],
                    ),
                )

                cursor.execute(
                    """
                    UPDATE productos
                    SET stock_actual = stock_actual - %s
                    WHERE id_producto = %s
                """,
                    (linea["cantidad"], linea["id_producto"]),
                )

        conn.commit()
        session.pop("carrito_pos", None)
        flash(
            f"Venta #{id_venta} registrada por ${total_verificado:.2f} ({metodo_pago}).",
            "success",
        )
        return redirect(url_for("pos_ticket", id_venta=id_venta))
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al registrar venta en mostrador")
        flash("No se pudo registrar la venta. Intenta de nuevo.", "danger")
        return redirect(
            url_for("pos_caja")
        )  # <-- usa el nombre de tu ruta de la Caja POS
    finally:
        conn.close()


# =========================================================
# MÓDULO PRIVADO POS: BANDEJA DE PEDIDOS EXPRESS
# =========================================================


@app.route("/pos/pedidos")
@login_requerido
def pos_pedidos():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT v.id_venta, v.codigo_recoleccion, v.cliente_express, v.telefono_express,
                       v.estado_pedido, v.fecha_hora, v.total, v.metodo_pago,
                       e.nombre_completo AS empleado_atendio
                FROM ventas v
                LEFT JOIN empleados e ON v.id_empleado = e.id_empleado
                WHERE v.canal = 'express'
                ORDER BY FIELD(v.estado_pedido, 'pendiente', 'listo_recoger', 'completado', 'cancelado'),
                         v.fecha_hora DESC
                LIMIT 30
            """)
            pedidos = cursor.fetchall()

            for ped in pedidos:
                cursor.execute(
                    """
                    SELECT d.cantidad, d.subtotal, p.nombre
                    FROM detalle_ventas d
                    INNER JOIN productos p ON d.id_producto = p.id_producto
                    WHERE d.id_venta = %s
                """,
                    (ped["id_venta"],),
                )
                ped["items"] = cursor.fetchall()

        return render_template("pos/pedidos.html", pedidos=pedidos)
    finally:
        conn.close()


@app.route("/pos/pedidos/<int:id_venta>/estado", methods=["POST"])
@login_requerido
def pos_pedido_cambiar_estado(id_venta):
    nuevo_estado = request.form.get("estado_pedido", "").strip()
    if nuevo_estado not in {"listo_recoger", "completado", "cancelado"}:
        flash("Estado no permitido.", "danger")
        return redirect(url_for("pos_pedidos"))

    conn = get_db_connection()
    try:
        conn.begin()
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_venta, codigo_recoleccion, estado_pedido
                FROM ventas
                WHERE id_venta = %s AND canal = 'express'
                FOR UPDATE
            """,
                (id_venta,),
            )
            pedido = cursor.fetchone()

            if not pedido:
                conn.rollback()
                flash("Pedido no encontrado.", "warning")
                return redirect(url_for("pos_pedidos"))

            if pedido["estado_pedido"] in ("completado", "cancelado"):
                conn.rollback()
                flash("Este pedido ya fue cerrado previamente.", "info")
                return redirect(url_for("pos_pedidos"))

            if nuevo_estado == "cancelado":
                cursor.execute(
                    "SELECT id_producto, cantidad FROM detalle_ventas WHERE id_venta = %s",
                    (id_venta,),
                )
                for det in cursor.fetchall():
                    cursor.execute(
                        """
                        UPDATE productos
                        SET stock_actual = stock_actual + %s
                        WHERE id_producto = %s
                    """,
                        (det["cantidad"], det["id_producto"]),
                    )

            cursor.execute(
                """
                UPDATE ventas
                SET estado_pedido = %s, id_empleado = %s
                WHERE id_venta = %s
            """,
                (nuevo_estado, session["empleado_id"], id_venta),
            )

        conn.commit()
        flash(
            f"Pedido {pedido['codigo_recoleccion']} actualizado a: {nuevo_estado.upper()}.",
            "success",
        )
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al cambiar estado de pedido express")
        flash("No se pudo actualizar el estado del pedido. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_pedidos"))


# =========================================================
# MÓDULO PRIVADO POS: INVENTARIO Y RESURTIDO (SOLO ADMIN)
# =========================================================

ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
UPLOAD_PRODUCTOS_SUBDIR = os.path.join("static", "img", "productos")


def guardar_imagen_producto(archivo):
    """Valida y guarda una imagen de producto en static/img/productos/.

    Retorna (ruta_web, error_msg):
      - (None, None) si no se seleccionó ningún archivo.
      - ("/static/img/productos/<archivo>", None) si se guardó correctamente.
      - (None, "mensaje") si el archivo tiene un formato no permitido.
    """
    if not archivo or not archivo.filename or not archivo.filename.strip():
        return None, None

    nombre_original = archivo.filename.strip()
    if "." not in nombre_original:
        return (
            None,
            "La imagen debe tener una extensión válida (.png, .jpg, .jpeg o .webp).",
        )

    ext = nombre_original.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        return (
            None,
            "Formato de imagen no permitido. Solo se aceptan .png, .jpg, .jpeg y .webp.",
        )

    nombre_seguro = secure_filename(nombre_original)
    base = nombre_seguro.rsplit(".", 1)[0] if "." in nombre_seguro else "producto"
    base = (base or "producto")[:80]
    nombre_unico = f"{uuid.uuid4().hex[:12]}_{base}.{ext}"

    carpeta_destino = os.path.join(app.root_path, UPLOAD_PRODUCTOS_SUBDIR)
    os.makedirs(carpeta_destino, exist_ok=True)

    ruta_absoluta = os.path.join(carpeta_destino, nombre_unico)
    archivo.save(ruta_absoluta)

    return f"/static/img/productos/{nombre_unico}", None


@app.route("/pos/inventario")
@login_requerido
@rol_requerido("Admin")
def pos_inventario():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT p.id_producto, p.codigo_barras, p.nombre, p.descripcion, p.imagen_url,
                       p.id_categoria, p.id_proveedor,
                       p.precio_compra, p.precio_venta, p.stock_actual, p.stock_minimo, p.activo,
                       c.nombre AS categoria,
                       pr.nombre_empresa AS proveedor, pr.dias_visita
                FROM productos p
                INNER JOIN categorias c ON p.id_categoria = c.id_categoria
                LEFT JOIN proveedores pr ON p.id_proveedor = pr.id_proveedor
                ORDER BY (p.stock_actual <= p.stock_minimo) DESC, p.activo DESC, p.nombre ASC
            """)
            productos = cursor.fetchall()

            cursor.execute(
                "SELECT id_categoria, nombre FROM categorias ORDER BY nombre ASC"
            )
            categorias = cursor.fetchall()

            cursor.execute(
                "SELECT id_proveedor, nombre_empresa, dias_visita FROM proveedores ORDER BY nombre_empresa ASC"
            )
            proveedores = cursor.fetchall()

        return render_template(
            "pos/inventario.html",
            productos=productos,
            categorias=categorias,
            proveedores=proveedores,
        )
    finally:
        conn.close()


@app.route("/pos/inventario/nuevo", methods=["POST"])
@login_requerido
@rol_requerido("Admin")
def pos_inventario_nuevo():
    codigo_barras = request.form.get("codigo_barras", "").strip() or None
    nombre = request.form.get("nombre", "").strip()
    descripcion = request.form.get("descripcion", "").strip() or None
    id_categoria = request.form.get("id_categoria", type=int)
    id_proveedor = request.form.get("id_proveedor", type=int) or None

    try:
        precio_compra = Decimal(request.form.get("precio_compra", "0"))
        precio_venta = Decimal(request.form.get("precio_venta", "0"))
        stock_actual = Decimal(request.form.get("stock_actual", "0"))
        stock_minimo = Decimal(request.form.get("stock_minimo", "5"))
        if (
            not nombre
            or not id_categoria
            or precio_compra < 0
            or precio_venta <= 0
            or stock_actual < 0
            or stock_minimo < 0
        ):
            raise ValueError()
    except (ValueError, InvalidOperation):
        flash("Verifica que el nombre, categoría y precios sean válidos.", "warning")
        return redirect(url_for("pos_inventario"))

    imagen_url, error_img = guardar_imagen_producto(request.files.get("imagen_archivo"))
    if error_img:
        flash(error_img, "warning")
        return redirect(url_for("pos_inventario"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO productos (codigo_barras, nombre, descripcion, imagen_url, id_categoria, id_proveedor,
                                       precio_compra, precio_venta, stock_actual, stock_minimo, activo)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1)
            """,
                (
                    codigo_barras,
                    nombre,
                    descripcion,
                    imagen_url,
                    id_categoria,
                    id_proveedor,
                    precio_compra,
                    precio_venta,
                    stock_actual,
                    stock_minimo,
                ),
            )
        conn.commit()
        flash(f'Producto "{nombre}" agregado al inventario.', "success")
    except pymysql.MySQLError:
        conn.rollback()
        if imagen_url:
            ruta_guardada = os.path.join(app.root_path, imagen_url.lstrip("/"))
            if os.path.exists(ruta_guardada):
                os.remove(ruta_guardada)
        app.logger.exception("Error al crear nuevo producto")
        flash(
            "No se pudo guardar el producto. Verifica que el código de barras no esté duplicado.",
            "danger",
        )
    finally:
        conn.close()

    return redirect(url_for("pos_inventario"))


@app.route("/pos/inventario/editar/<int:id_producto>", methods=["POST"])
@login_requerido
@rol_requerido("Admin")
def pos_inventario_editar(id_producto):
    codigo_barras = request.form.get("codigo_barras", "").strip() or None
    nombre = request.form.get("nombre", "").strip()
    descripcion = request.form.get("descripcion", "").strip() or None
    id_categoria = request.form.get("id_categoria", type=int)
    id_proveedor = request.form.get("id_proveedor", type=int) or None

    try:
        precio_compra = Decimal(request.form.get("precio_compra", "0"))
        precio_venta = Decimal(request.form.get("precio_venta", "0"))
        stock_actual = Decimal(request.form.get("stock_actual", "0"))
        stock_minimo = Decimal(request.form.get("stock_minimo", "5"))
        if (
            not nombre
            or not id_categoria
            or precio_compra < 0
            or precio_venta <= 0
            or stock_actual < 0
            or stock_minimo < 0
        ):
            raise ValueError()
    except (ValueError, InvalidOperation):
        flash("Verifica que el nombre, categoría, precios y existencias sean válidos.", "warning")
        return redirect(url_for("pos_inventario"))

    nueva_imagen_url, error_img = guardar_imagen_producto(
        request.files.get("imagen_archivo")
    )
    if error_img:
        flash(error_img, "warning")
        return redirect(url_for("pos_inventario"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            if nueva_imagen_url is not None:
                cursor.execute(
                    """
                    UPDATE productos
                    SET codigo_barras = %s,
                        nombre = %s,
                        descripcion = %s,
                        imagen_url = %s,
                        id_categoria = %s,
                        id_proveedor = %s,
                        precio_compra = %s,
                        precio_venta = %s,
                        stock_actual = %s,
                        stock_minimo = %s
                    WHERE id_producto = %s
                """,
                    (
                        codigo_barras,
                        nombre,
                        descripcion,
                        nueva_imagen_url,
                        id_categoria,
                        id_proveedor,
                        precio_compra,
                        precio_venta,
                        stock_actual,
                        stock_minimo,
                        id_producto,
                    ),
                )
            else:
                cursor.execute(
                    """
                    UPDATE productos
                    SET codigo_barras = %s,
                        nombre = %s,
                        descripcion = %s,
                        id_categoria = %s,
                        id_proveedor = %s,
                        precio_compra = %s,
                        precio_venta = %s,
                        stock_actual = %s,
                        stock_minimo = %s
                    WHERE id_producto = %s
                """,
                    (
                        codigo_barras,
                        nombre,
                        descripcion,
                        id_categoria,
                        id_proveedor,
                        precio_compra,
                        precio_venta,
                        stock_actual,
                        stock_minimo,
                        id_producto,
                    ),
                )
        conn.commit()
        flash(f'Producto "{nombre}" actualizado correctamente.', "success")
    except pymysql.MySQLError:
        conn.rollback()
        if nueva_imagen_url:
            ruta_guardada = os.path.join(app.root_path, nueva_imagen_url.lstrip("/"))
            if os.path.exists(ruta_guardada):
                os.remove(ruta_guardada)
        app.logger.exception("Error al editar producto")
        flash(
            "No se pudo actualizar el producto. Verifica que el código de barras no esté duplicado.",
            "danger",
        )
    finally:
        conn.close()

    return redirect(url_for("pos_inventario"))


@app.route("/pos/inventario/resurtir/<int:id_producto>", methods=["POST"])
@rol_requerido("Admin")
def pos_inventario_resurtir(id_producto):
    try:
        entrada = Decimal(request.form.get("cantidad_entrada", "0"))
        if entrada <= 0:
            raise ValueError()
    except (ValueError, InvalidOperation):
        flash("Ingresa una cantidad positiva para resurtir.", "warning")
        return redirect(url_for("pos_inventario"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                UPDATE productos
                SET stock_actual = stock_actual + %s
                WHERE id_producto = %s
            """,
                (entrada, id_producto),
            )
        conn.commit()
        flash(f"Se sumaron {entrada} unidades al inventario.", "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al resurtir inventario")
        flash("No se pudo actualizar el inventario. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_inventario"))


@app.route("/pos/inventario/toggle/<int:id_producto>", methods=["POST"])
@rol_requerido("Admin")
def pos_inventario_toggle(id_producto):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE productos SET activo = NOT activo WHERE id_producto = %s",
                (id_producto,),
            )
        conn.commit()
        flash("Visibilidad del producto actualizada.", "info")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al cambiar visibilidad del producto")
        flash("No se pudo cambiar el estado del producto.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_inventario"))


@app.route("/pos/inventario/eliminar/<int:id_producto>", methods=["POST"])
@rol_requerido("Admin")
def pos_inventario_eliminar(id_producto):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT nombre, imagen_url FROM productos WHERE id_producto = %s",
                (id_producto,),
            )
            prod = cursor.fetchone()
            if not prod:
                flash("Producto no encontrado.", "warning")
                return redirect(url_for("pos_inventario"))

            cursor.execute(
                "SELECT COUNT(*) AS total FROM detalle_ventas WHERE id_producto = %s",
                (id_producto,),
            )
            if cursor.fetchone()["total"] > 0:
                flash(
                    f'No se puede eliminar "{prod["nombre"]}" porque tiene ventas en el historial. Puedes ocultarlo con el botón Visible/Oculto.',
                    "warning",
                )
                return redirect(url_for("pos_inventario"))

            cursor.execute(
                "DELETE FROM productos WHERE id_producto = %s", (id_producto,)
            )
        conn.commit()

        img_url = (prod.get("imagen_url") or "").strip()
        if img_url.startswith("/static/img/productos/"):
            ruta_img = os.path.join(app.root_path, img_url.lstrip("/"))
            if os.path.exists(ruta_img):
                try:
                    os.remove(ruta_img)
                except OSError:
                    pass

        flash(f'Producto "{prod["nombre"]}" eliminado permanentemente.', "success")
    except pymysql.IntegrityError:
        conn.rollback()
        flash(
            "No se puede eliminar el producto porque está asociado a registros históricos. Ocúltalo en su lugar.",
            "warning",
        )
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar producto")
        flash("No se pudo eliminar el producto. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_inventario"))


# =========================================================
# MÓDULO PRIVADO POS: CATEGORÍAS Y PROVEEDORES (SOLO ADMIN)
# =========================================================


@app.route("/pos/catalogos")
@rol_requerido("Admin")
def pos_catalogos():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT c.id_categoria, c.nombre, c.descripcion,
                       COUNT(p.id_producto) AS total_productos
                FROM categorias c
                LEFT JOIN productos p ON p.id_categoria = c.id_categoria
                GROUP BY c.id_categoria, c.nombre, c.descripcion
                ORDER BY c.nombre ASC
            """)
            categorias = cursor.fetchall()

            cursor.execute("""
                SELECT pr.id_proveedor, pr.nombre_empresa, pr.nombre_contacto,
                       pr.telefono, pr.dias_visita,
                       COUNT(p.id_producto) AS total_productos
                FROM proveedores pr
                LEFT JOIN productos p ON p.id_proveedor = pr.id_proveedor
                GROUP BY pr.id_proveedor, pr.nombre_empresa, pr.nombre_contacto,
                         pr.telefono, pr.dias_visita
                ORDER BY pr.nombre_empresa ASC
            """)
            proveedores = cursor.fetchall()

        return render_template(
            "pos/catalogos.html",
            categorias=categorias,
            proveedores=proveedores,
        )
    finally:
        conn.close()


@app.route("/pos/categorias/nueva", methods=["POST"])
@rol_requerido("Admin")
def pos_categorias_nueva():
    nombre = request.form.get("nombre", "").strip()
    descripcion = request.form.get("descripcion", "").strip() or None

    if not nombre or len(nombre) > 50:
        flash("Ingresa un nombre de categoría válido (máximo 50 caracteres).", "warning")
        return redirect(url_for("pos_catalogos"))
    if descripcion and len(descripcion) > 255:
        descripcion = descripcion[:255]

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO categorias (nombre, descripcion) VALUES (%s, %s)",
                (nombre, descripcion),
            )
        conn.commit()
        flash(f'Categoría "{nombre}" agregada correctamente.', "success")
    except pymysql.IntegrityError:
        conn.rollback()
        flash(f'Ya existe una categoría llamada "{nombre}".', "warning")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al crear categoría")
        flash("No se pudo guardar la categoría. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_catalogos"))


@app.route("/pos/categorias/editar/<int:id_categoria>", methods=["POST"])
@rol_requerido("Admin")
def pos_categorias_editar(id_categoria):
    nombre = request.form.get("nombre", "").strip()
    descripcion = request.form.get("descripcion", "").strip() or None

    if not nombre or len(nombre) > 50:
        flash("Ingresa un nombre de categoría válido (máximo 50 caracteres).", "warning")
        return redirect(url_for("pos_catalogos"))
    if descripcion and len(descripcion) > 255:
        descripcion = descripcion[:255]

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE categorias SET nombre = %s, descripcion = %s WHERE id_categoria = %s",
                (nombre, descripcion, id_categoria),
            )
        conn.commit()
        flash(f'Categoría "{nombre}" actualizada correctamente.', "success")
    except pymysql.IntegrityError:
        conn.rollback()
        flash(f'Ya existe otra categoría llamada "{nombre}".', "warning")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al editar categoría")
        flash("No se pudo actualizar la categoría.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_catalogos"))


@app.route("/pos/categorias/eliminar/<int:id_categoria>", methods=["POST"])
@rol_requerido("Admin")
def pos_categorias_eliminar(id_categoria):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT nombre FROM categorias WHERE id_categoria = %s", (id_categoria,)
            )
            cat = cursor.fetchone()
            if not cat:
                flash("Categoría no encontrada.", "warning")
                return redirect(url_for("pos_catalogos"))

            cursor.execute(
                "SELECT COUNT(*) AS total FROM productos WHERE id_categoria = %s",
                (id_categoria,),
            )
            total_prods = cursor.fetchone()["total"]
            if total_prods > 0:
                flash(
                    f'No se puede eliminar "{cat["nombre"]}" porque tiene {total_prods} producto(s) asignado(s). Reasígnalos primero en Inventario.',
                    "warning",
                )
                return redirect(url_for("pos_catalogos"))

            cursor.execute(
                "DELETE FROM categorias WHERE id_categoria = %s", (id_categoria,)
            )
        conn.commit()
        flash(f'Categoría "{cat["nombre"]}" eliminada.', "success")
    except pymysql.IntegrityError:
        conn.rollback()
        flash("No se puede eliminar esta categoría porque está en uso.", "warning")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar categoría")
        flash("No se pudo eliminar la categoría.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_catalogos"))


@app.route("/pos/proveedores/nuevo", methods=["POST"])
@rol_requerido("Admin")
def pos_proveedores_nuevo():
    nombre_empresa = request.form.get("nombre_empresa", "").strip()
    nombre_contacto = request.form.get("nombre_contacto", "").strip() or None
    telefono = request.form.get("telefono", "").strip() or None
    dias_visita = request.form.get("dias_visita", "").strip() or None

    if not nombre_empresa or len(nombre_empresa) > 100:
        flash("Ingresa el nombre de la empresa proveedora (máximo 100 caracteres).", "warning")
        return redirect(url_for("pos_catalogos"))

    if nombre_contacto:
        nombre_contacto = nombre_contacto[:100]
    if telefono:
        telefono = telefono[:20]
    if dias_visita:
        dias_visita = dias_visita[:50]

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO proveedores (nombre_empresa, nombre_contacto, telefono, dias_visita)
                VALUES (%s, %s, %s, %s)
                """,
                (nombre_empresa, nombre_contacto, telefono, dias_visita),
            )
        conn.commit()
        flash(f'Proveedor "{nombre_empresa}" registrado correctamente.', "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al crear proveedor")
        flash("No se pudo guardar el proveedor. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_catalogos"))


@app.route("/pos/proveedores/editar/<int:id_proveedor>", methods=["POST"])
@rol_requerido("Admin")
def pos_proveedores_editar(id_proveedor):
    nombre_empresa = request.form.get("nombre_empresa", "").strip()
    nombre_contacto = request.form.get("nombre_contacto", "").strip() or None
    telefono = request.form.get("telefono", "").strip() or None
    dias_visita = request.form.get("dias_visita", "").strip() or None

    if not nombre_empresa or len(nombre_empresa) > 100:
        flash("Ingresa el nombre de la empresa proveedora (máximo 100 caracteres).", "warning")
        return redirect(url_for("pos_catalogos"))

    if nombre_contacto:
        nombre_contacto = nombre_contacto[:100]
    if telefono:
        telefono = telefono[:20]
    if dias_visita:
        dias_visita = dias_visita[:50]

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                UPDATE proveedores
                SET nombre_empresa = %s, nombre_contacto = %s, telefono = %s, dias_visita = %s
                WHERE id_proveedor = %s
                """,
                (nombre_empresa, nombre_contacto, telefono, dias_visita, id_proveedor),
            )
        conn.commit()
        flash(f'Proveedor "{nombre_empresa}" actualizado correctamente.', "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al editar proveedor")
        flash("No se pudo actualizar el proveedor.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_catalogos"))


@app.route("/pos/proveedores/eliminar/<int:id_proveedor>", methods=["POST"])
@rol_requerido("Admin")
def pos_proveedores_eliminar(id_proveedor):
    conn = get_db_connection()
    try:
        conn.begin()
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT nombre_empresa FROM proveedores WHERE id_proveedor = %s FOR UPDATE",
                (id_proveedor,),
            )
            prov = cursor.fetchone()
            if not prov:
                conn.rollback()
                flash("Proveedor no encontrado.", "warning")
                return redirect(url_for("pos_catalogos"))

            cursor.execute(
                "UPDATE productos SET id_proveedor = NULL WHERE id_proveedor = %s",
                (id_proveedor,),
            )
            cursor.execute(
                "DELETE FROM proveedores WHERE id_proveedor = %s", (id_proveedor,)
            )
        conn.commit()
        flash(
            f'Proveedor "{prov["nombre_empresa"]}" eliminado. Los productos asociados quedaron sin proveedor asignado.',
            "success",
        )
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar proveedor")
        flash("No se pudo eliminar el proveedor.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_catalogos"))


# =========================================================
# MÓDULO PRIVADO POS: AFILIADOS, ABONOS Y ESTADO DE CUENTA
# =========================================================


@app.route("/pos/afiliados")
@login_requerido
def pos_afiliados():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT id_afiliado, nombre_completo, telefono, limite_credito, saldo_deudor
                FROM afiliados
                ORDER BY saldo_deudor DESC, nombre_completo ASC
            """)
            afiliados = cursor.fetchall()

            cursor.execute("""
                SELECT ab.id_abono, ab.monto, ab.fecha_hora, ab.observaciones,
                       af.nombre_completo AS afiliado,
                       em.nombre_completo AS empleado
                FROM abonos_afiliados ab
                INNER JOIN afiliados af ON ab.id_afiliado = af.id_afiliado
                INNER JOIN empleados em ON ab.id_empleado = em.id_empleado
                ORDER BY ab.fecha_hora DESC
                LIMIT 15
            """)
            historial_abonos = cursor.fetchall()

        return render_template(
            "pos/afiliados.html", afiliados=afiliados, historial_abonos=historial_abonos
        )
    finally:
        conn.close()


@app.route("/pos/afiliados/<int:id_afiliado>")
@login_requerido
def pos_afiliado_estado(id_afiliado):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_afiliado, nombre_completo, telefono, limite_credito, saldo_deudor
                FROM afiliados
                WHERE id_afiliado = %s
            """,
                (id_afiliado,),
            )
            afiliado = cursor.fetchone()

            if not afiliado:
                flash("Afiliado no encontrado.", "warning")
                return redirect(url_for("pos_afiliados"))

            cursor.execute(
                """
                SELECT fecha_hora AS fecha, 'Cargo (Venta)' AS tipo,
                       CONCAT('Ticket #', id_venta) AS detalle, total AS monto
                FROM ventas
                WHERE id_afiliado = %s AND metodo_pago = 'Credito'
                UNION ALL
                SELECT fecha_hora AS fecha, 'Abono' AS tipo,
                       COALESCE(observaciones, 'Abono en caja') AS detalle, monto
                FROM abonos_afiliados
                WHERE id_afiliado = %s
                ORDER BY fecha DESC
            """,
                (id_afiliado, id_afiliado),
            )
            movimientos = cursor.fetchall()

        return render_template(
            "pos/afiliado_estado.html", afiliado=afiliado, movimientos=movimientos
        )
    finally:
        conn.close()


@app.route("/pos/afiliados/nuevo", methods=["POST"])
@rol_requerido("Admin")
def pos_afiliados_nuevo():
    nombre = request.form.get("nombre_completo", "").strip()
    telefono = request.form.get("telefono", "").strip() or None
    try:
        limite = Decimal(request.form.get("limite_credito", "500"))
        if not nombre or limite < 0:
            raise ValueError()
    except (ValueError, InvalidOperation):
        flash(
            "Ingresa un nombre válido y un límite de crédito mayor o igual a 0.",
            "warning",
        )
        return redirect(url_for("pos_afiliados"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO afiliados (nombre_completo, telefono, limite_credito, saldo_deudor)
                VALUES (%s, %s, %s, 0.00)
            """,
                (nombre, telefono, limite),
            )
        conn.commit()
        flash(f'Afiliado "{nombre}" registrado con límite de ${limite:.2f}.', "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al registrar afiliado")
        flash("No se pudo registrar el afiliado. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_afiliados"))


@app.route("/pos/afiliados/abonar", methods=["POST"])
@login_requerido
def pos_afiliados_abonar():
    id_afiliado = request.form.get("id_afiliado", type=int)
    observaciones = request.form.get("observaciones", "").strip() or None

    try:
        monto = Decimal(request.form.get("monto", "0")).quantize(Decimal("0.01"))
        if not id_afiliado or monto <= 0:
            raise ValueError()
    except (ValueError, InvalidOperation):
        flash("Selecciona un afiliado e ingresa un monto válido mayor a 0.", "warning")
        return redirect(url_for("pos_afiliados"))

    conn = get_db_connection()
    try:
        conn.begin()
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_afiliado, nombre_completo, saldo_deudor
                FROM afiliados
                WHERE id_afiliado = %s
                FOR UPDATE
            """,
                (id_afiliado,),
            )
            afil = cursor.fetchone()

            if not afil:
                conn.rollback()
                flash("Afiliado no encontrado.", "danger")
                return redirect(url_for("pos_afiliados"))

            if monto > afil["saldo_deudor"]:
                conn.rollback()
                flash(
                    f"El abono (${monto:.2f}) supera el saldo deudor actual (${afil['saldo_deudor']:.2f}).",
                    "warning",
                )
                return redirect(url_for("pos_afiliados"))

            cursor.execute(
                """
                INSERT INTO abonos_afiliados (id_afiliado, id_empleado, monto, observaciones)
                VALUES (%s, %s, %s, %s)
            """,
                (id_afiliado, session["empleado_id"], monto, observaciones),
            )

            cursor.execute(
                """
                UPDATE afiliados
                SET saldo_deudor = saldo_deudor - %s
                WHERE id_afiliado = %s
            """,
                (monto, id_afiliado),
            )

        conn.commit()
        flash(f"Abono de ${monto:.2f} aplicado a {afil['nombre_completo']}.", "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al aplicar abono a afiliado")
        flash("No se pudo registrar el abono. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_afiliados"))


@app.route("/pos/afiliados/editar/<int:id_afiliado>", methods=["POST"])
@rol_requerido("Admin")
def pos_afiliados_editar(id_afiliado):
    nombre = request.form.get("nombre_completo", "").strip()
    telefono = request.form.get("telefono", "").strip() or None
    try:
        limite = Decimal(request.form.get("limite_credito", "0")).quantize(
            Decimal("0.01")
        )
        if not nombre or limite < 0:
            raise ValueError()
    except (ValueError, InvalidOperation):
        flash("Ingresa un nombre válido y un límite mayor o igual a 0.", "warning")
        return redirect(url_for("pos_afiliados"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                UPDATE afiliados
                SET nombre_completo = %s, telefono = %s, limite_credito = %s
                WHERE id_afiliado = %s
                """,
                (nombre, telefono, limite, id_afiliado),
            )
        conn.commit()
        flash(f'Afiliado "{nombre}" actualizado correctamente.', "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al editar afiliado")
        flash("No se pudo actualizar el afiliado.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_afiliados"))


@app.route("/pos/afiliados/eliminar/<int:id_afiliado>", methods=["POST"])
@rol_requerido("Admin")
def pos_afiliados_eliminar(id_afiliado):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT nombre_completo, saldo_deudor FROM afiliados WHERE id_afiliado = %s",
                (id_afiliado,),
            )
            afil = cursor.fetchone()
            if not afil:
                flash("Afiliado no encontrado.", "warning")
                return redirect(url_for("pos_afiliados"))

            if Decimal(str(afil["saldo_deudor"])) > 0:
                flash(
                    f'No se puede eliminar a "{afil["nombre_completo"]}" porque tiene un saldo deudor pendiente de ${afil["saldo_deudor"]:.2f}.',
                    "warning",
                )
                return redirect(url_for("pos_afiliados"))

            cursor.execute(
                "SELECT COUNT(*) AS total FROM ventas WHERE id_afiliado = %s",
                (id_afiliado,),
            )
            tiene_ventas = cursor.fetchone()["total"] > 0

            cursor.execute(
                "SELECT COUNT(*) AS total FROM abonos_afiliados WHERE id_afiliado = %s",
                (id_afiliado,),
            )
            tiene_abonos = cursor.fetchone()["total"] > 0

            if tiene_ventas or tiene_abonos:
                flash(
                    f'No se puede eliminar a "{afil["nombre_completo"]}" porque tiene historial de ventas o abonos registrados.',
                    "warning",
                )
                return redirect(url_for("pos_afiliados"))

            cursor.execute(
                "DELETE FROM afiliados WHERE id_afiliado = %s", (id_afiliado,)
            )
        conn.commit()
        flash(f'Afiliado "{afil["nombre_completo"]}" eliminado.', "success")
    except pymysql.IntegrityError:
        conn.rollback()
        flash(
            "No se puede eliminar este afiliado porque tiene movimientos asociados.",
            "warning",
        )
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar afiliado")
        flash("No se pudo eliminar el afiliado.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_afiliados"))


@app.route("/pos/afiliados/abonos/eliminar/<int:id_abono>", methods=["POST"])
@rol_requerido("Admin")
def pos_afiliados_abono_eliminar(id_abono):
    conn = get_db_connection()
    try:
        conn.begin()
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT id_abono, id_afiliado, monto FROM abonos_afiliados WHERE id_abono = %s FOR UPDATE",
                (id_abono,),
            )
            abono = cursor.fetchone()
            if not abono:
                conn.rollback()
                flash("Abono no encontrado.", "warning")
                return redirect(url_for("pos_afiliados"))

            cursor.execute(
                "UPDATE afiliados SET saldo_deudor = saldo_deudor + %s WHERE id_afiliado = %s",
                (abono["monto"], abono["id_afiliado"]),
            )
            cursor.execute(
                "DELETE FROM abonos_afiliados WHERE id_abono = %s", (id_abono,)
            )
        conn.commit()
        flash(
            f"Abono de ${abono['monto']:.2f} eliminado y saldo deudor restaurado.",
            "info",
        )
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar abono")
        flash("No se pudo eliminar el abono.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_afiliados"))

    # =========================================================


# MÓDULO PRIVADO POS: GESTIÓN DE EMPLEADOS (SOLO ADMIN)
# =========================================================


@app.route("/pos/empleados")
@rol_requerido("Admin")
def pos_empleados():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT id_empleado, nombre_completo, correo, rol, estado
                FROM empleados
                ORDER BY estado DESC, rol ASC, nombre_completo ASC
            """)
            empleados = cursor.fetchall()
        return render_template("pos/empleados.html", empleados=empleados)
    finally:
        conn.close()


@app.route("/pos/empleados/nuevo", methods=["POST"])
@rol_requerido("Admin")
def pos_empleados_nuevo():
    nombre = request.form.get("nombre_completo", "").strip()
    correo = request.form.get("correo", "").strip().lower()
    rol = request.form.get("rol", "Cajero").strip()
    password = request.form.get("password", "")

    if rol not in {"Admin", "Cajero"}:
        flash("Rol no válido.", "danger")
        return redirect(url_for("pos_empleados"))

    if not nombre or not correo or len(password) < 4:
        flash(
            "Completa nombre, correo y una contraseña de al menos 4 caracteres.",
            "warning",
        )
        return redirect(url_for("pos_empleados"))

    hash_pwd = generate_password_hash(password)
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO empleados (nombre_completo, correo, password_hash, rol, estado)
                VALUES (%s, %s, %s, %s, 1)
            """,
                (nombre, correo, hash_pwd, rol),
            )
        conn.commit()
        flash(f'Empleado "{nombre}" ({rol}) creado correctamente.', "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al registrar empleado")
        flash(
            "No se pudo crear el empleado. Verifica que el correo no esté repetido.",
            "danger",
        )
    finally:
        conn.close()

    return redirect(url_for("pos_empleados"))


@app.route("/pos/empleados/toggle/<int:id_empleado>", methods=["POST"])
@rol_requerido("Admin")
def pos_empleados_toggle(id_empleado):
    if id_empleado == session.get("empleado_id"):
        flash(
            "No puedes desactivar tu propia cuenta mientras tienes sesión iniciada.",
            "warning",
        )
        return redirect(url_for("pos_empleados"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE empleados SET estado = NOT estado WHERE id_empleado = %s",
                (id_empleado,),
            )
        conn.commit()
        flash("Estado de la cuenta actualizado.", "info")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al cambiar estado de empleado")
        flash("No se pudo actualizar el estado del empleado.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_empleados"))


@app.route("/pos/empleados/editar/<int:id_empleado>", methods=["POST"])
@rol_requerido("Admin")
def pos_empleados_editar(id_empleado):
    nombre = request.form.get("nombre_completo", "").strip()
    correo = request.form.get("correo", "").strip().lower()
    rol = request.form.get("rol", "Cajero").strip()
    password = request.form.get("password", "")

    if rol not in {"Admin", "Cajero"}:
        flash("Rol no válido.", "danger")
        return redirect(url_for("pos_empleados"))

    if not nombre or not correo:
        flash("Completa el nombre y el correo del empleado.", "warning")
        return redirect(url_for("pos_empleados"))

    if password and len(password) < 4:
        flash("La nueva contraseña debe tener al menos 4 caracteres.", "warning")
        return redirect(url_for("pos_empleados"))

    if id_empleado == session.get("empleado_id") and rol != "Admin":
        flash("No puedes quitarte el rol de Admin mientras tienes sesión activa.", "warning")
        return redirect(url_for("pos_empleados"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            if password:
                hash_pwd = generate_password_hash(password)
                cursor.execute(
                    """
                    UPDATE empleados
                    SET nombre_completo = %s, correo = %s, rol = %s, password_hash = %s
                    WHERE id_empleado = %s
                    """,
                    (nombre, correo, rol, hash_pwd, id_empleado),
                )
            else:
                cursor.execute(
                    """
                    UPDATE empleados
                    SET nombre_completo = %s, correo = %s, rol = %s
                    WHERE id_empleado = %s
                    """,
                    (nombre, correo, rol, id_empleado),
                )
        conn.commit()
        if id_empleado == session.get("empleado_id"):
            session["empleado_nombre"] = nombre
            session["empleado_rol"] = rol
        flash(f'Empleado "{nombre}" actualizado correctamente.', "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al editar empleado")
        flash(
            "No se pudo actualizar el empleado. Verifica que el correo no esté repetido.",
            "danger",
        )
    finally:
        conn.close()

    return redirect(url_for("pos_empleados"))


@app.route("/pos/empleados/eliminar/<int:id_empleado>", methods=["POST"])
@rol_requerido("Admin")
def pos_empleados_eliminar(id_empleado):
    if id_empleado == session.get("empleado_id"):
        flash(
            "No puedes eliminar tu propia cuenta mientras tienes sesión iniciada.",
            "warning",
        )
        return redirect(url_for("pos_empleados"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT nombre_completo FROM empleados WHERE id_empleado = %s",
                (id_empleado,),
            )
            emp = cursor.fetchone()
            if not emp:
                flash("Empleado no encontrado.", "warning")
                return redirect(url_for("pos_empleados"))

            cursor.execute(
                "SELECT COUNT(*) AS total FROM ventas WHERE id_empleado = %s",
                (id_empleado,),
            )
            en_ventas = cursor.fetchone()["total"] > 0

            cursor.execute(
                "SELECT COUNT(*) AS total FROM abonos_afiliados WHERE id_empleado = %s",
                (id_empleado,),
            )
            en_abonos = cursor.fetchone()["total"] > 0

            cursor.execute(
                "SELECT COUNT(*) AS total FROM gastos_perdidas WHERE id_empleado = %s",
                (id_empleado,),
            )
            en_gastos = cursor.fetchone()["total"] > 0

            if en_ventas or en_abonos or en_gastos:
                flash(
                    f'No se puede eliminar a "{emp["nombre_completo"]}" porque tiene ventas, abonos o gastos registrados. Puedes desactivar su cuenta en su lugar.',
                    "warning",
                )
                return redirect(url_for("pos_empleados"))

            cursor.execute(
                "DELETE FROM empleados WHERE id_empleado = %s", (id_empleado,)
            )
        conn.commit()
        flash(f'Empleado "{emp["nombre_completo"]}" eliminado.', "success")
    except pymysql.IntegrityError:
        conn.rollback()
        flash(
            "No se puede eliminar este empleado porque tiene registros asociados. Desactívalo en su lugar.",
            "warning",
        )
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar empleado")
        flash("No se pudo eliminar el empleado.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_empleados"))


# =========================================================
# MÓDULO PRIVADO POS: FINANZAS (GANANCIAS Y PÉRDIDAS)
# =========================================================


@app.route("/pos/finanzas")
@rol_requerido("Admin")
def pos_finanzas():
    periodo = request.args.get("periodo", "mes")
    filtro_ventas = ""
    filtro_gastos = ""

    if periodo == "hoy":
        filtro_ventas = " AND DATE(v.fecha_hora) = CURDATE()"
        filtro_gastos = " WHERE DATE(g.fecha_hora) = CURDATE()"
    elif periodo == "semana":
        filtro_ventas = " AND v.fecha_hora >= DATE_SUB(CURDATE(), INTERVAL 7 DAY)"
        filtro_gastos = " WHERE g.fecha_hora >= DATE_SUB(CURDATE(), INTERVAL 7 DAY)"
    elif periodo == "mes":
        filtro_ventas = " AND YEAR(v.fecha_hora) = YEAR(CURDATE()) AND MONTH(v.fecha_hora) = MONTH(CURDATE())"
        filtro_gastos = " WHERE YEAR(g.fecha_hora) = YEAR(CURDATE()) AND MONTH(g.fecha_hora) = MONTH(CURDATE())"

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            # Ingresos, costo estimado y utilidad bruta de ventas completadas
            cursor.execute(f"""
                SELECT
                    COALESCE(SUM(d.subtotal), 0.00) AS ingresos,
                    COALESCE(SUM(d.cantidad * p.precio_compra), 0.00) AS costo_mercancia,
                    COUNT(DISTINCT v.id_venta) AS num_ventas
                FROM ventas v
                INNER JOIN detalle_ventas d ON v.id_venta = d.id_venta
                INNER JOIN productos p ON d.id_producto = p.id_producto
                WHERE v.estado_pedido = 'completado' {filtro_ventas}
            """)
            resumen_ventas = cursor.fetchone()

            # Total de gastos y pérdidas/mermas
            cursor.execute(f"""
                SELECT COALESCE(SUM(g.monto), 0.00) AS total_perdidas
                FROM gastos_perdidas g
                {filtro_gastos}
            """)
            total_perdidas = cursor.fetchone()["total_perdidas"]

            # Listado de gastos y pérdidas recientes
            cursor.execute(f"""
                SELECT g.id_registro, g.tipo, g.concepto, g.monto, g.fecha_hora,
                       e.nombre_completo AS empleado
                FROM gastos_perdidas g
                INNER JOIN empleados e ON g.id_empleado = e.id_empleado
                {filtro_gastos}
                ORDER BY g.fecha_hora DESC
                LIMIT 30
            """)
            registros_gastos = cursor.fetchall()

        ingresos = Decimal(str(resumen_ventas["ingresos"]))
        costo_mercancia = Decimal(str(resumen_ventas["costo_mercancia"]))
        perdidas = Decimal(str(total_perdidas))
        utilidad_bruta = ingresos - costo_mercancia
        utilidad_neta = utilidad_bruta - perdidas

        return render_template(
            "pos/finanzas.html",
            periodo=periodo,
            ingresos=ingresos,
            costo_mercancia=costo_mercancia,
            utilidad_bruta=utilidad_bruta,
            perdidas=perdidas,
            utilidad_neta=utilidad_neta,
            num_ventas=resumen_ventas["num_ventas"],
            registros_gastos=registros_gastos,
        )
    finally:
        conn.close()


@app.route("/pos/finanzas/gasto", methods=["POST"])
@rol_requerido("Admin")
def pos_finanzas_gasto():
    tipo = request.form.get("tipo", "Gasto").strip()
    concepto = request.form.get("concepto", "").strip()

    if tipo not in {"Gasto", "Merma", "Perdida"}:
        flash("Tipo de registro no válido.", "danger")
        return redirect(url_for("pos_finanzas"))

    try:
        monto = Decimal(request.form.get("monto", "0")).quantize(Decimal("0.01"))
        if not concepto or monto <= 0:
            raise ValueError()
    except (ValueError, InvalidOperation):
        flash("Ingresa un concepto y un monto mayor a 0.", "warning")
        return redirect(url_for("pos_finanzas"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO gastos_perdidas (id_empleado, tipo, concepto, monto)
                VALUES (%s, %s, %s, %s)
            """,
                (session["empleado_id"], tipo, concepto, monto),
            )
        conn.commit()
        flash(f"{tipo} registrado por ${monto:.2f}.", "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al registrar gasto/pérdida")
        flash("No se pudo guardar el registro.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_finanzas"))


@app.route("/pos/finanzas/gasto/eliminar/<int:id_registro>", methods=["POST"])
@rol_requerido("Admin")
def pos_finanzas_gasto_eliminar(id_registro):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "DELETE FROM gastos_perdidas WHERE id_registro = %s", (id_registro,)
            )
        conn.commit()
        flash("Registro de gasto/pérdida eliminado.", "info")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar gasto/pérdida")
        flash("No se pudo eliminar el registro.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_finanzas"))


# =========================================================
# MÓDULO PÚBLICO: RESEÑAS Y MENSAJES DE CONTACTO
# =========================================================


@app.route("/resenas/nueva", methods=["POST"])
def resena_nueva():
    cliente_nombre = request.form.get("cliente_nombre", "").strip()
    comentario = request.form.get("comentario", "").strip()
    calificacion = request.form.get("calificacion", type=int)

    if not cliente_nombre or not comentario or calificacion not in {1, 2, 3, 4, 5}:
        flash("Completa tu nombre, calificación (1 a 5) y comentario.", "warning")
        return redirect(url_for("resenas"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO resenas (cliente_nombre, calificacion, comentario, visible)
                VALUES (%s, %s, %s, 1)
            """,
                (cliente_nombre, calificacion, comentario),
            )
        conn.commit()
        flash("¡Gracias por compartir tu experiencia en NÓRIA!", "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al guardar reseña")
        flash("No se pudo publicar tu reseña. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for("resenas"))


@app.route("/contacto/enviar", methods=["POST"])
def contacto_enviar():
    nombre = request.form.get("nombre", "").strip()
    telefono_correo = request.form.get("telefono_correo", "").strip()
    mensaje = request.form.get("mensaje", "").strip()

    if not nombre or not telefono_correo or not mensaje:
        flash("Completa todos los campos para enviarnos tu mensaje.", "warning")
        return redirect(url_for("contacto"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO mensajes_contacto (nombre, telefono_correo, mensaje, leido)
                VALUES (%s, %s, %s, 0)
            """,
                (nombre, telefono_correo, mensaje),
            )
        conn.commit()
        flash("Mensaje enviado. Te responderemos muy pronto.", "success")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al guardar mensaje de contacto")
        flash("No se pudo enviar tu mensaje. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for("contacto"))


# =========================================================
# MÓDULO PRIVADO POS: BANDEJA DE MENSAJES Y RESEÑAS (ADMIN)
# =========================================================


@app.route("/pos/mensajes")
@rol_requerido("Admin")
def pos_mensajes():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT id_mensaje, nombre, telefono_correo, mensaje, leido, fecha_hora
                FROM mensajes_contacto
                ORDER BY leido ASC, fecha_hora DESC
                LIMIT 50
            """)
            mensajes = cursor.fetchall()

            cursor.execute("""
                SELECT id_resena, cliente_nombre, calificacion, comentario, visible, fecha_hora
                FROM resenas
                ORDER BY fecha_hora DESC
                LIMIT 50
            """)
            resenas = cursor.fetchall()

        return render_template("pos/mensajes.html", mensajes=mensajes, resenas=resenas)
    finally:
        conn.close()


@app.route("/pos/mensajes/<int:id_mensaje>/leido", methods=["POST"])
@rol_requerido("Admin")
def pos_mensaje_leido(id_mensaje):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE mensajes_contacto SET leido = NOT leido WHERE id_mensaje = %s",
                (id_mensaje,),
            )
        conn.commit()
        flash("Estado del mensaje actualizado.", "info")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al actualizar mensaje")
        flash("No se pudo actualizar el mensaje.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_mensajes"))


@app.route("/pos/resenas/<int:id_resena>/toggle", methods=["POST"])
@rol_requerido("Admin")
def pos_resena_toggle(id_resena):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE resenas SET visible = NOT visible WHERE id_resena = %s",
                (id_resena,),
            )
        conn.commit()
        flash("Visibilidad de la reseña actualizada.", "info")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al moderar reseña")
        flash("No se pudo actualizar la reseña.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_mensajes"))


@app.route("/pos/mensajes/eliminar/<int:id_mensaje>", methods=["POST"])
@rol_requerido("Admin")
def pos_mensaje_eliminar(id_mensaje):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "DELETE FROM mensajes_contacto WHERE id_mensaje = %s", (id_mensaje,)
            )
        conn.commit()
        flash("Mensaje eliminado.", "info")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar mensaje")
        flash("No se pudo eliminar el mensaje.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_mensajes"))


@app.route("/pos/resenas/eliminar/<int:id_resena>", methods=["POST"])
@rol_requerido("Admin")
def pos_resena_eliminar(id_resena):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "DELETE FROM resenas WHERE id_resena = %s", (id_resena,)
            )
        conn.commit()
        flash("Reseña eliminada.", "info")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar reseña")
        flash("No se pudo eliminar la reseña.", "danger")
    finally:
        conn.close()

    return redirect(url_for("pos_mensajes"))

    # =========================================================


# MÓDULO PÚBLICO: AGENTE DE IA NÓRIA (GEMINI + INVENTARIO)
# =========================================================

# =========================================================
# MÓDULO PÚBLICO: AGENTE DE IA NÓRIA (GEMINI + INVENTARIO)
# =========================================================


def _extraer_presupuesto_mensaje(texto):
    """Detecta un presupuesto numérico explícito en la petición (ej. '$250', 'con 300 pesos')."""
    if not texto:
        return None
    patrones = [
        r"\$\s*(\d+(?:[.,]\d{1,2})?)",
        r"(?:presupuesto\s*(?:de)?|con|hasta|máximo|maximo|de)\s*\$?\s*(\d+(?:[.,]\d{1,2})?)\s*(?:pesos|mxn|\$)?",
        r"(\d+(?:[.,]\d{1,2})?)\s*(?:pesos|mxn)",
    ]
    for pat in patrones:
        m = re.search(pat, texto, flags=re.IGNORECASE)
        if m:
            try:
                val = Decimal(m.group(1).replace(",", "."))
                if val > 0:
                    return val
            except InvalidOperation:
                continue
    return None


def _parsear_json_asistente(texto_crudo):
    """Extrae y parsea el objeto JSON devuelto por el modelo con tolerancia a bloques markdown."""
    limpio = (texto_crudo or "").strip()
    if limpio.startswith("```"):
        limpio = re.sub(r"^```(?:json)?\s*", "", limpio, flags=re.IGNORECASE)
        limpio = re.sub(r"\s*```$", "", limpio)
    try:
        data = json.loads(limpio)
        if isinstance(data, dict):
            return data
    except (ValueError, TypeError):
        pass

    inicio = limpio.find("{")
    fin = limpio.rfind("}")
    if inicio != -1 and fin > inicio:
        try:
            data = json.loads(limpio[inicio : fin + 1])
            if isinstance(data, dict):
                return data
        except (ValueError, TypeError):
            pass

    return {"respuesta": limpio or "No pude generar una respuesta en este momento.", "accion": "none", "items": [], "propuesta": []}


def _verificar_propuesta_contra_inventario(propuesta_raw, productos_por_id, presupuesto_max=None):
    """Valida contra MySQL cada producto propuesto, suma precios reales y respeta el presupuesto."""
    agrupados = {}
    orden = []
    for entry in propuesta_raw or []:
        if not isinstance(entry, dict):
            continue
        try:
            pid = int(entry.get("id_producto"))
            cant = Decimal(str(entry.get("cantidad", 1)))
        except (TypeError, ValueError, InvalidOperation):
            continue
        if pid not in productos_por_id or cant <= 0:
            continue
        if pid not in agrupados:
            orden.append(pid)
            agrupados[pid] = Decimal("0")
        agrupados[pid] += cant

    items_verificados = []
    total = Decimal("0.00")

    for pid in orden:
        prod = productos_por_id[pid]
        stock = Decimal(str(prod["stock_actual"]))
        precio = Decimal(str(prod["precio_venta"]))
        cant = min(agrupados[pid], stock)
        if cant <= 0:
            continue

        # Si hay presupuesto explícito, ajustar cantidad o saltar para no excederlo
        if presupuesto_max is not None:
            restante = presupuesto_max - total
            if restante < precio:
                continue
            if (cant * precio) > restante:
                max_enteras = int(restante // precio)
                if max_enteras <= 0:
                    continue
                cant = Decimal(str(max_enteras))

        subtotal = (cant * precio).quantize(Decimal("0.01"))
        total = (total + subtotal).quantize(Decimal("0.01"))
        items_verificados.append(
            {
                "id_producto": pid,
                "nombre": prod["nombre"],
                "precio_venta": float(precio),
                "cantidad": int(cant) if cant == cant.to_integral_value() else float(cant),
                "subtotal": float(subtotal),
            }
        )

    return items_verificados, total


def _guardar_historial_asistente(pregunta, respuesta):
    historial = session.get("asistente_historial", [])
    historial.append({"role": "usuario", "texto": pregunta[:280]})
    historial.append({"role": "asistente", "texto": respuesta[:420]})
    session["asistente_historial"] = historial[-10:]
    session.modified = True


@app.route("/api/asistente", methods=["POST"])
def api_asistente():
    data = request.get_json(silent=True) or {}
    accion_directa = (data.get("accion_directa") or "").strip()

    # Acción directa desde botón interactivo (ej. confirmar propuesta de despensa o ingredientes faltantes)
    if accion_directa == "confirmar_propuesta":
        propuesta_items = data.get("items") or session.get("asistente_propuesta") or []
        if not propuesta_items:
            return jsonify(
                {
                    "respuesta": "No hay una propuesta pendiente por agregar en este momento.",
                    "accion_ejecutada": "none",
                    "propuesta": None,
                    "carrito": resumen_carrito_express_dict(),
                }
            )

        conn = get_db_connection()
        agregados = []
        avisos = []
        try:
            for item in propuesta_items:
                if not isinstance(item, dict):
                    continue
                ok, msg, prod = carrito_express_agregar_item(
                    conn, item.get("id_producto"), item.get("cantidad", 1)
                )
                if ok and prod:
                    cant_fmt = formatear_cantidad(item.get("cantidad", 1))
                    agregados.append(f"{cant_fmt} × {prod['nombre']}")
                else:
                    avisos.append(msg)
        finally:
            conn.close()

        session.pop("asistente_propuesta", None)
        session.modified = True

        resumen = resumen_carrito_express_dict()
        if agregados:
            texto = (
                f"¡Listo! Agregué a tu carrito: {', '.join(agregados)}. "
                f"Tu total actual es ${resumen['total']:.2f} MXN."
            )
            if avisos:
                texto += " Nota: " + " ".join(avisos)
        else:
            texto = "No se pudieron agregar los productos propuestos. " + " ".join(avisos)

        _guardar_historial_asistente("Confirmar y agregar propuesta al carrito", texto)
        return jsonify(
            {
                "respuesta": texto,
                "accion_ejecutada": "add" if agregados else "none",
                "propuesta": None,
                "carrito": resumen,
            }
        )

    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return jsonify({"respuesta": "El asistente no está configurado todavía."}), 503

    pregunta = (data.get("mensaje") or "").strip()
    if not pregunta:
        return jsonify({"respuesta": "Escribe tu pregunta para poder ayudarte."}), 400
    if len(pregunta) > 400:
        return jsonify(
            {
                "respuesta": "Tu mensaje es demasiado largo. Intenta con una consulta más breve."
            }
        ), 400

    # 1. Consultar inventario real disponible (con IDs para acciones exactas)
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT p.id_producto, p.nombre, p.descripcion, p.precio_venta,
                       p.stock_actual, c.nombre AS categoria
                FROM productos p
                INNER JOIN categorias c ON p.id_categoria = c.id_categoria
                WHERE p.activo = 1 AND p.stock_actual > 0
                ORDER BY c.nombre ASC, p.nombre ASC
                LIMIT 150
            """)
            productos = cursor.fetchall()
    finally:
        conn.close()

    productos_por_id = {int(p["id_producto"]): p for p in productos}

    if productos:
        catalogo_texto = "\n".join(
            f"- [ID:{p['id_producto']}] {p['nombre']} ({p['categoria']}): ${Decimal(str(p['precio_venta'])):.2f} | Stock: {formatear_cantidad(p['stock_actual'])}"
            + (f" | {p['descripcion']}" if p.get("descripcion") else "")
            for p in productos
        )
    else:
        catalogo_texto = "Actualmente no hay productos con stock disponible."

    carrito_actual = resumen_carrito_express_dict()
    if carrito_actual["items"]:
        carrito_texto = "\n".join(
            f"- [ID:{i['id_producto']}] {i['nombre']} × {i['cantidad']} (${i['precio_venta']:.2f} c/u = ${i['subtotal']:.2f})"
            for i in carrito_actual["items"]
        )
        carrito_texto += f"\nTotal actual del carrito: ${carrito_actual['total']:.2f} MXN"
    else:
        carrito_texto = "El carrito está vacío."

    propuesta_pendiente = session.get("asistente_propuesta") or []
    if propuesta_pendiente:
        propuesta_texto = "\n".join(
            f"- [ID:{i['id_producto']}] {i['nombre']} × {i['cantidad']} (${i['precio_venta']:.2f} c/u)"
            for i in propuesta_pendiente
        )
    else:
        propuesta_texto = "Ninguna."

    historial = session.get("asistente_historial", [])[-8:]
    historial_texto = (
        "\n".join(f"{h['role'].upper()}: {h['texto']}" for h in historial)
        if historial
        else "Inicio de conversación."
    )

    instrucciones = f"""
Eres el asistente de compras inteligente de NÓRIA (Despensa Local).
Responde SIEMPRE en español, con trato cálido, claro y conciso.

INFORMACIÓN DE LA TIENDA:
- Horario: Lunes a Domingo de 7:30 a.m. a 9:30 p.m.
- Servicio: Pedido Express desde la web para recoger en sucursal sin filas.

INVENTARIO REAL DISPONIBLE EN MYSQL (ÚNICA FUENTE VÁLIDA):
{catalogo_texto}

CARRITO ACTUAL DEL CLIENTE:
{carrito_texto}

PROPUESTA PENDIENTE DE CONFIRMACIÓN (del turno anterior):
{propuesta_texto}

CONVERSACIÓN RECIENTE:
{historial_texto}

REGLAS ESTRICTAS:
1. NUNCA inventes productos, precios ni stock que no aparezcan en INVENTARIO REAL DISPONIBLE EN MYSQL.
2. Usa SIEMPRE los id_producto exactos ([ID:X]) del inventario o del carrito.
3. Responde ÚNICAMENTE con un objeto JSON válido con esta estructura exacta:
{{
  "respuesta": "Texto claro para el cliente en español (puedes usar saltos de línea \\n y viñetas).",
  "accion": "none" | "add" | "remove" | "clear" | "view",
  "items": [{{"id_producto": 1, "cantidad": 1}}],
  "propuesta": [{{"id_producto": 1, "cantidad": 1}}],
  "etiqueta_propuesta": "Texto corto del botón de confirmación (ej. Agregar despensa al carrito)"
}}

CÓMO USAR CADA CAPACIDAD:
- GESTIÓN DEL CARRITO:
  * "add": cuando el usuario pide explícitamente agregar productos (ej. "agrega 2 leches") O cuando confirma agregar la PROPUESTA PENDIENTE ("sí", "agrégalos", "dale"). Coloca todos los productos con id_producto y cantidad positiva en "items" y deja "propuesta": [].
  * "remove": cuando pide quitar o restar productos del CARRITO ACTUAL. Pon el id_producto en "items": con "cantidad" numérica para restar (ej. 1), o "cantidad": null para eliminar ese producto por completo.
  * "clear": cuando pide vaciar/limpiar el carrito ("items": []).
  * "view": cuando pregunta qué lleva en su carrito ("items": []). Resume lo que hay en CARRITO ACTUAL.
- DESPENSA INTELIGENTE:
  * Cuando pida armar una despensa (por presupuesto ej. "con $250", o por ocasión ej. "desayunos", "básicos de la semana"), NO ejecutes "add" todavía.
  * Usa "accion": "none", elige una combinación lógica SOLO del inventario real respetando stock y el presupuesto (suma real <= presupuesto), lista en "respuesta" los productos con precio y total estimado, y pregunta si desea agregarlos al carrito.
  * Coloca esos mismos productos en "propuesta" y pon "etiqueta_propuesta": "Agregar despensa al carrito".
- RECETAS CON EL CARRITO ACTUAL:
  * Cuando pida ideas de recetas, sugiere 1 o 2 opciones prácticas basadas en CARRITO ACTUAL DEL CLIENTE (si el carrito está vacío, indícalo amablemente y sugiere 2-3 productos reales de NÓRIA para empezar).
  * Si detectas 1 o 2 ingredientes faltantes que SÍ existen con stock en el inventario real, menciónalos con su precio exacto, ofrécelos para agregar en un solo paso, pon "accion": "none", colócalos en "propuesta" y usa "etiqueta_propuesta": "Agregar ingredientes faltantes".
"""

    # 2. Consultar Gemini con respaldo automático y salida JSON estructurada
    try:
        client = genai.Client(
            api_key=api_key, http_options=types.HttpOptions(timeout=15000)
        )
        modelos = [
            "gemini-3.5-flash-lite",
            "gemini-3.7-flash",
            "gemini-3.8-flash",
            "gemini-2.5-flash",
        ]
        response = None
        ultimo_error = None

        for modelo in modelos:
            try:
                response = client.models.generate_content(
                    model=modelo,
                    contents=pregunta,
                    config=types.GenerateContentConfig(
                        system_instruction=instrucciones,
                        temperature=0.3,
                        max_output_tokens=750,
                        response_mime_type="application/json",
                    ),
                )
                break
            except Exception as e:
                ultimo_error = e
                continue

        if response is None:
            raise ultimo_error

        parsed = _parsear_json_asistente(response.text)
    except Exception:
        app.logger.exception("Error al consultar Gemini API")
        return jsonify(
            {
                "respuesta": "El asistente tiene mucha demanda ahorita. Intenta de nuevo en unos segundos.",
                "accion_ejecutada": "none",
                "propuesta": None,
                "carrito": resumen_carrito_express_dict(),
            }
        ), 503

    respuesta_texto = (
        str(parsed.get("respuesta") or "").strip()
        or "No pude generar una respuesta en este momento."
    )
    accion = str(parsed.get("accion") or "none").strip().lower()
    if accion not in {"none", "add", "remove", "clear", "view"}:
        accion = "none"

    items_accion = parsed.get("items") if isinstance(parsed.get("items"), list) else []
    propuesta_raw = (
        parsed.get("propuesta") if isinstance(parsed.get("propuesta"), list) else []
    )
    etiqueta_propuesta = (
        str(parsed.get("etiqueta_propuesta") or "Agregar al carrito").strip()[:50]
    )

    accion_ejecutada = "none"
    propuesta_salida = None

    # 3. Ejecutar acciones reales sobre session['carrito_express'] validando en MySQL
    if accion == "add":
        if not items_accion and propuesta_pendiente:
            items_accion = propuesta_pendiente

        if items_accion:
            conn = get_db_connection()
            agregados = []
            avisos = []
            try:
                for it in items_accion:
                    if not isinstance(it, dict):
                        continue
                    ok, msg, prod = carrito_express_agregar_item(
                        conn, it.get("id_producto"), it.get("cantidad", 1)
                    )
                    if ok and prod:
                        agregados.append(
                            f"{formatear_cantidad(it.get('cantidad', 1))} × {prod['nombre']}"
                        )
                    else:
                        avisos.append(msg)
            finally:
                conn.close()

            if agregados:
                accion_ejecutada = "add"
                session.pop("asistente_propuesta", None)
                session.modified = True
            if avisos:
                respuesta_texto += "\n\nNota de stock: " + " ".join(avisos)
            elif not agregados:
                respuesta_texto = (
                    "No encontré esos productos disponibles en inventario para agregarlos."
                )

    elif accion == "remove":
        quitados = []
        avisos = []
        for it in items_accion:
            if not isinstance(it, dict):
                continue
            pid = it.get("id_producto")
            cant = it.get("cantidad", None)
            if pid is None:
                continue
            ok, msg = carrito_express_quitar_item(pid, cant)
            if ok:
                quitados.append(msg)
            else:
                avisos.append(msg)
        if quitados:
            accion_ejecutada = "remove"
        elif avisos:
            respuesta_texto += "\n\n" + " ".join(avisos)

    elif accion == "clear":
        carrito_express_vaciar()
        session.pop("asistente_propuesta", None)
        session.modified = True
        accion_ejecutada = "clear"

    elif accion == "view":
        accion_ejecutada = "view"
        resumen_actual = resumen_carrito_express_dict()
        if not resumen_actual["items"]:
            respuesta_texto = (
                "Tu carrito está vacío por ahora. Puedes pedirme agregar productos o armarte una despensa."
            )

    # 4. Verificar propuestas (Despensa Inteligente / Ingredientes faltantes) contra MySQL
    if accion == "none" and propuesta_raw:
        presupuesto = _extraer_presupuesto_mensaje(pregunta)
        items_prop, total_prop = _verificar_propuesta_contra_inventario(
            propuesta_raw, productos_por_id, presupuesto_max=presupuesto
        )
        if items_prop:
            session["asistente_propuesta"] = items_prop
            session.modified = True
            propuesta_salida = {
                "etiqueta": etiqueta_propuesta or "Agregar al carrito",
                "items": items_prop,
                "total": float(total_prop),
            }

    carrito_final = resumen_carrito_express_dict()
    _guardar_historial_asistente(pregunta, respuesta_texto)

    return jsonify(
        {
            "respuesta": respuesta_texto,
            "accion_ejecutada": accion_ejecutada,
            "propuesta": propuesta_salida,
            "carrito": carrito_final,
        }
    )


@app.route("/pos/finanzas/datos")
@login_requerido
def pos_finanzas_datos():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            # 1. Ventas por día (últimos 7 días)
            cursor.execute(
                """
                SELECT DATE_FORMAT(fecha_hora, '%d/%m') AS dia,
                       COALESCE(SUM(total), 0) AS total
                FROM ventas
                WHERE fecha_hora >= CURDATE() - INTERVAL 6 DAY
                GROUP BY DATE(fecha_hora), dia
                ORDER BY DATE(fecha_hora) ASC
                """
            )
            ventas_dia = cursor.fetchall()

            # 2. Ventas por método de pago
            cursor.execute(
                """
                SELECT COALESCE(metodo_pago, 'Otro') AS metodo,
                       COALESCE(SUM(total), 0) AS total
                FROM ventas
                GROUP BY metodo
                ORDER BY total DESC
                """
            )
            metodos = cursor.fetchall()

            # 3. Top 5 productos más vendidos
            cursor.execute(
                """
                SELECT p.nombre, COALESCE(SUM(dv.cantidad), 0) AS unidades
                FROM detalle_ventas dv
                INNER JOIN productos p ON dv.id_producto = p.id_producto
                GROUP BY p.id_producto, p.nombre
                ORDER BY unidades DESC
                LIMIT 5
                """
            )
            top_productos = cursor.fetchall()
    finally:
        conn.close()

    return jsonify(
        {
            "dias": [r["dia"] for r in ventas_dia],
            "totales_dia": [float(r["total"]) for r in ventas_dia],
            "metodos": [r["metodo"] for r in metodos],
            "totales_metodo": [float(r["total"]) for r in metodos],
            "top_nombres": [r["nombre"] for r in top_productos],
            "top_unidades": [float(r["unidades"]) for r in top_productos],
        }
    )


@app.context_processor
def inyectar_alertas_stock():
    """Inyecta el conteo y lista de productos con stock bajo (<= 5) en las vistas del POS."""
    if (
        not session.get("empleado_id")
        and not session.get("id_empleado")
        and not session.get("usuario_id")
    ):
        return {"stock_bajo_lista": [], "stock_bajo_total": 0}

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_producto, nombre, stock_actual
                FROM productos
                WHERE activo = 1 AND stock_actual <= 5
                ORDER BY stock_actual ASC
                """
            )
            lista = cursor.fetchall()
            return {"stock_bajo_lista": lista, "stock_bajo_total": len(lista)}
    except Exception:
        return {"stock_bajo_lista": [], "stock_bajo_total": 0}
    finally:
        conn.close()


@app.route("/pos/exportar/ventas")
@login_requerido
def exportar_ventas_csv():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT v.id_venta, v.fecha_hora, v.total, v.metodo_pago,
                       COALESCE(e.nombre_completo, 'Pedido Express') AS cajero
                FROM ventas v
                LEFT JOIN empleados e ON v.id_empleado = e.id_empleado
                ORDER BY v.fecha_hora DESC
                """
            )
            ventas = cursor.fetchall()
    finally:
        conn.close()

    output = io.StringIO()
    output.write("\ufeff")  # BOM para que Excel lea bien acentos y ñ
    writer = csv.writer(output)
    writer.writerow(
        ["ID Venta", "Fecha y Hora", "Total ($)", "Método de Pago", "Cajero"]
    )

    for v in ventas:
        fecha = v["fecha_hora"].strftime("%d/%m/%Y %H:%M") if v["fecha_hora"] else ""
        writer.writerow(
            [
                v["id_venta"],
                fecha,
                f"{float(v['total']):.2f}",
                v["metodo_pago"],
                v["cajero"],
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": "attachment; filename=reporte_ventas_noria.csv"
        },
    )


@app.route("/pos/exportar/inventario")
@login_requerido
def exportar_inventario_csv():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT codigo_barras, nombre, precio_venta, stock_actual
                FROM productos
                WHERE activo = 1
                ORDER BY nombre ASC
                """
            )
            productos = cursor.fetchall()
    finally:
        conn.close()

    output = io.StringIO()
    output.write("\ufeff")
    writer = csv.writer(output)
    writer.writerow(
        ["Código de Barras", "Producto", "Precio Venta ($)", "Stock Actual"]
    )

    for p in productos:
        writer.writerow(
            [
                p["codigo_barras"],
                p["nombre"],
                f"{float(p['precio_venta']):.2f}",
                p["stock_actual"],
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=inventario_noria.csv"},
    )


@app.route("/pos/ventas")
@login_requerido
def pos_ventas():
    periodo = request.args.get("periodo", "todo")
    if periodo not in {"hoy", "semana", "mes", "todo"}:
        periodo = "todo"

    filtro_fecha = ""
    if periodo == "hoy":
        filtro_fecha = "WHERE DATE(v.fecha_hora) = CURDATE()"
    elif periodo == "semana":
        filtro_fecha = "WHERE v.fecha_hora >= DATE_SUB(CURDATE(), INTERVAL 7 DAY)"
    elif periodo == "mes":
        filtro_fecha = (
            "WHERE YEAR(v.fecha_hora) = YEAR(CURDATE()) "
            "AND MONTH(v.fecha_hora) = MONTH(CURDATE())"
        )

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                f"""
                SELECT v.id_venta,
                       v.fecha_hora,
                       v.canal,
                       v.estado_pedido,
                       v.codigo_recoleccion,
                       v.cliente_express,
                       v.total,
                       v.metodo_pago,
                       COALESCE(e.nombre_completo, 'Pedido Express') AS cajero,
                       af.nombre_completo AS afiliado,
                       COUNT(dv.id_producto) AS num_articulos,
                       COALESCE(SUM(dv.cantidad), 0) AS total_unidades
                FROM ventas v
                LEFT JOIN empleados e ON v.id_empleado = e.id_empleado
                LEFT JOIN afiliados af ON v.id_afiliado = af.id_afiliado
                LEFT JOIN detalle_ventas dv ON v.id_venta = dv.id_venta
                {filtro_fecha}
                GROUP BY v.id_venta,
                         v.fecha_hora,
                         v.canal,
                         v.estado_pedido,
                         v.codigo_recoleccion,
                         v.cliente_express,
                         v.total,
                         v.metodo_pago,
                         e.nombre_completo,
                         af.nombre_completo
                ORDER BY v.fecha_hora DESC, v.id_venta DESC
                LIMIT 200
                """
            )
            ventas = cursor.fetchall()
    finally:
        conn.close()

    ventas_validas = [v for v in ventas if v.get("estado_pedido") != "cancelado"]
    monto_total = sum(
        (Decimal(str(v["total"])) for v in ventas_validas), Decimal("0.00")
    )
    num_validas = len(ventas_validas)
    ticket_promedio = (
        (monto_total / num_validas).quantize(Decimal("0.01"))
        if num_validas > 0
        else Decimal("0.00")
    )
    ventas_mostrador = sum(1 for v in ventas if v.get("canal") == "mostrador")
    ventas_express = sum(1 for v in ventas if v.get("canal") == "express")

    return render_template(
        "pos/ventas.html",
        ventas=ventas,
        periodo=periodo,
        total_registros=len(ventas),
        num_validas=num_validas,
        monto_total=monto_total,
        ticket_promedio=ticket_promedio,
        ventas_mostrador=ventas_mostrador,
        ventas_express=ventas_express,
    )


@app.route("/pos/ventas/eliminar/<int:id_venta>", methods=["POST"])
@rol_requerido("Admin")
def pos_ventas_eliminar(id_venta):
    origen = request.form.get("origen", "ventas").strip()
    destino = "pos_pedidos" if origen == "pedidos" else "pos_ventas"

    conn = get_db_connection()
    try:
        conn.begin()
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_venta, id_afiliado, estado_pedido, total, metodo_pago
                FROM ventas
                WHERE id_venta = %s
                FOR UPDATE
                """,
                (id_venta,),
            )
            venta = cursor.fetchone()
            if not venta:
                conn.rollback()
                flash("Venta no encontrada.", "warning")
                return redirect(url_for(destino))

            if venta["estado_pedido"] != "cancelado":
                cursor.execute(
                    "SELECT id_producto, cantidad FROM detalle_ventas WHERE id_venta = %s",
                    (id_venta,),
                )
                for det in cursor.fetchall():
                    cursor.execute(
                        "UPDATE productos SET stock_actual = stock_actual + %s WHERE id_producto = %s",
                        (det["cantidad"], det["id_producto"]),
                    )

                if venta["metodo_pago"] == "Credito" and venta["id_afiliado"]:
                    cursor.execute(
                        """
                        UPDATE afiliados
                        SET saldo_deudor = GREATEST(saldo_deudor - %s, 0.00)
                        WHERE id_afiliado = %s
                        """,
                        (venta["total"], venta["id_afiliado"]),
                    )

            cursor.execute(
                "DELETE FROM detalle_ventas WHERE id_venta = %s", (id_venta,)
            )
            cursor.execute("DELETE FROM ventas WHERE id_venta = %s", (id_venta,))

        conn.commit()
        flash(
            f"Venta #{id_venta:05d} eliminada"
            + (
                " y existencias restauradas."
                if venta["estado_pedido"] != "cancelado"
                else "."
            ),
            "success",
        )
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al eliminar venta")
        flash("No se pudo eliminar la venta. Intenta de nuevo.", "danger")
    finally:
        conn.close()

    return redirect(url_for(destino))


@app.route("/pos/ticket/<int:id_venta>")
@login_requerido
def pos_ticket(id_venta):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT v.id_venta, v.fecha_hora, v.total, v.metodo_pago,
                       COALESCE(e.nombre_completo, 'Caja') AS cajero
                FROM ventas v
                LEFT JOIN empleados e ON v.id_empleado = e.id_empleado
                WHERE v.id_venta = %s
                """,
                (id_venta,),
            )
            venta = cursor.fetchone()

            if not venta:
                flash("Venta no encontrada.", "warning")
                return redirect(url_for("pos_caja"))

            cursor.execute(
                """
                SELECT p.nombre, dv.cantidad, dv.precio_unitario,
                       (dv.cantidad * dv.precio_unitario) AS subtotal
                FROM detalle_ventas dv
                INNER JOIN productos p ON dv.id_producto = p.id_producto
                WHERE dv.id_venta = %s
                """,
                (id_venta,),
            )
            detalles = cursor.fetchall()
    finally:
        conn.close()

    return render_template("pos/ticket.html", venta=venta, detalles=detalles)


# =========================================================
# MÓDULO PRIVADO POS: CLUB NÓRIA / MEMBRESÍAS (SOLO ADMIN)
# =========================================================


@app.route("/pos/club-noria")
@rol_requerido("Admin")
def pos_club_noria():
    busqueda = request.args.get("q", "").strip()
    nivel_filtro = request.args.get("nivel", "").strip()
    if nivel_filtro not in {"Básico", "Preferencial", "VIP"}:
        nivel_filtro = ""

    miembros = []
    movimientos_recientes = []
    resumen = {
        "total_miembros": 0,
        "basico": 0,
        "preferencial": 0,
        "vip": 0,
        "puntos_totales": 0,
        "ahorro_total": Decimal("0.00"),
    }
    migracion_pendiente = False

    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            # KPIs globales de Club NÓRIA (sin filtrar para tener visión total)
            cursor.execute(
                """
                SELECT
                    COUNT(*) AS total_miembros,
                    SUM(CASE WHEN nivel_membresia = 'Básico' THEN 1 ELSE 0 END) AS basico,
                    SUM(CASE WHEN nivel_membresia = 'Preferencial' THEN 1 ELSE 0 END) AS preferencial,
                    SUM(CASE WHEN nivel_membresia = 'VIP' THEN 1 ELSE 0 END) AS vip,
                    COALESCE(SUM(puntos), 0) AS puntos_totales
                FROM clientes
                """
            )
            kpi_row = cursor.fetchone() or {}
            resumen["total_miembros"] = int(kpi_row.get("total_miembros") or 0)
            resumen["basico"] = int(kpi_row.get("basico") or 0)
            resumen["preferencial"] = int(kpi_row.get("preferencial") or 0)
            resumen["vip"] = int(kpi_row.get("vip") or 0)
            resumen["puntos_totales"] = int(kpi_row.get("puntos_totales") or 0)

            cursor.execute(
                "SELECT COALESCE(SUM(descuento_aplicado), 0.00) AS ahorro_total FROM movimientos_puntos"
            )
            ahorro_row = cursor.fetchone()
            if ahorro_row and ahorro_row.get("ahorro_total") is not None:
                resumen["ahorro_total"] = Decimal(str(ahorro_row["ahorro_total"]))

            # Listado de miembros con estadísticas de compras y ahorro
            sql = """
                SELECT
                    c.id_cliente,
                    c.nombre_completo,
                    c.correo,
                    c.telefono,
                    c.puntos,
                    c.nivel_membresia,
                    c.correo_verificado,
                    c.activo,
                    c.creado_en,
                    COALESCE(v_stats.num_pedidos, 0) AS num_pedidos,
                    COALESCE(v_stats.total_compras, 0.00) AS total_compras,
                    COALESCE(m_stats.total_ahorro, 0.00) AS total_ahorro
                FROM clientes c
                LEFT JOIN (
                    SELECT id_cliente,
                           COUNT(*) AS num_pedidos,
                           COALESCE(SUM(total), 0.00) AS total_compras
                    FROM ventas
                    WHERE id_cliente IS NOT NULL AND estado_pedido != 'cancelado'
                    GROUP BY id_cliente
                ) v_stats ON v_stats.id_cliente = c.id_cliente
                LEFT JOIN (
                    SELECT id_cliente,
                           COALESCE(SUM(descuento_aplicado), 0.00) AS total_ahorro
                    FROM movimientos_puntos
                    GROUP BY id_cliente
                ) m_stats ON m_stats.id_cliente = c.id_cliente
                WHERE 1 = 1
            """
            params = []
            if nivel_filtro:
                sql += " AND c.nivel_membresia = %s"
                params.append(nivel_filtro)
            if busqueda:
                sql += (
                    " AND (c.nombre_completo LIKE %s OR c.correo LIKE %s OR c.telefono LIKE %s)"
                )
                like_q = f"%{busqueda}%"
                params.extend([like_q, like_q, like_q])

            sql += " ORDER BY c.puntos DESC, c.creado_en DESC LIMIT 200"
            cursor.execute(sql, params)
            miembros = cursor.fetchall()
            for m in miembros:
                m["membresia"] = obtener_info_membresia(m.get("puntos", 0))

            # Últimos 20 movimientos globales de puntos
            cursor.execute(
                """
                SELECT mp.id_movimiento, mp.id_cliente, mp.tipo, mp.puntos,
                       mp.monto_compra, mp.descuento_aplicado, mp.descripcion, mp.fecha_hora,
                       c.nombre_completo AS cliente_nombre, c.nivel_membresia
                FROM movimientos_puntos mp
                INNER JOIN clientes c ON mp.id_cliente = c.id_cliente
                ORDER BY mp.fecha_hora DESC, mp.id_movimiento DESC
                LIMIT 20
                """
            )
            movimientos_recientes = cursor.fetchall()
    except pymysql.MySQLError:
        migracion_pendiente = True
        app.logger.exception("Tablas de Club NÓRIA no disponibles en pos_club_noria")
    finally:
        conn.close()

    return render_template(
        "pos/club_noria.html",
        miembros=miembros,
        movimientos_recientes=movimientos_recientes,
        resumen=resumen,
        busqueda=busqueda,
        nivel_filtro=nivel_filtro,
        migracion_pendiente=migracion_pendiente,
    )


@app.route("/pos/club-noria/<int:id_cliente>")
@rol_requerido("Admin")
def pos_club_noria_detalle(id_cliente):
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_cliente, nombre_completo, correo, telefono,
                       puntos, nivel_membresia, correo_verificado, activo, creado_en
                FROM clientes
                WHERE id_cliente = %s
                LIMIT 1
                """,
                (id_cliente,),
            )
            miembro = cursor.fetchone()
            if not miembro:
                flash("Miembro de Club NÓRIA no encontrado.", "warning")
                return redirect(url_for("pos_club_noria"))

            miembro["membresia"] = obtener_info_membresia(miembro.get("puntos", 0))

            cursor.execute(
                """
                SELECT id_movimiento, id_venta, tipo, puntos,
                       monto_compra, descuento_aplicado, descripcion, fecha_hora
                FROM movimientos_puntos
                WHERE id_cliente = %s
                ORDER BY fecha_hora DESC, id_movimiento DESC
                LIMIT 50
                """,
                (id_cliente,),
            )
            movimientos = cursor.fetchall()

            cursor.execute(
                """
                SELECT id_venta, codigo_recoleccion, estado_pedido, fecha_hora,
                       subtotal_original, descuento_membresia, porcentaje_descuento,
                       puntos_ganados, total, metodo_pago
                FROM ventas
                WHERE id_cliente = %s AND canal = 'express'
                ORDER BY fecha_hora DESC
                LIMIT 25
                """,
                (id_cliente,),
            )
            pedidos = cursor.fetchall()

            ahorro_total = sum(
                (Decimal(str(m.get("descuento_aplicado") or 0)) for m in movimientos),
                Decimal("0.00"),
            )

        return render_template(
            "pos/club_noria_detalle.html",
            miembro=miembro,
            movimientos=movimientos,
            pedidos=pedidos,
            ahorro_total=ahorro_total,
        )
    except pymysql.MySQLError:
        app.logger.exception("Error al consultar detalle de miembro Club NÓRIA")
        flash(
            "No fue posible consultar el detalle del miembro. Verifica que la migración SQL de Club NÓRIA esté aplicada.",
            "danger",
        )
        return redirect(url_for("pos_club_noria"))
    finally:
        conn.close()


@app.route("/pos/club-noria/<int:id_cliente>/ajustar-puntos", methods=["POST"])
@rol_requerido("Admin")
def pos_club_noria_ajustar_puntos(id_cliente):
    origen = request.form.get("origen", "lista").strip()
    descripcion = request.form.get("descripcion", "").strip()

    try:
        delta = int(request.form.get("puntos_delta", "0").strip())
        if delta == 0:
            raise ValueError()
    except (TypeError, ValueError):
        flash("Ingresa una cantidad de puntos distinta de 0 (positiva o negativa).", "warning")
        return redirect(
            url_for("pos_club_noria_detalle", id_cliente=id_cliente)
            if origen == "detalle"
            else url_for("pos_club_noria")
        )

    if not descripcion:
        descripcion = (
            "Bono manual otorgado por administrador"
            if delta > 0
            else "Ajuste manual realizado por administrador"
        )
    descripcion = f"{descripcion[:200]} (por {session.get('empleado_nombre', 'Admin')})"

    conn = get_db_connection()
    try:
        conn.begin()
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_cliente, nombre_completo, puntos
                FROM clientes
                WHERE id_cliente = %s
                FOR UPDATE
                """,
                (id_cliente,),
            )
            miembro = cursor.fetchone()
            if not miembro:
                conn.rollback()
                flash("Miembro no encontrado.", "warning")
                return redirect(url_for("pos_club_noria"))

            puntos_actuales = int(miembro["puntos"] or 0)
            nuevos_puntos = max(0, puntos_actuales + delta)
            delta_real = nuevos_puntos - puntos_actuales
            nuevo_nivel = obtener_info_membresia(nuevos_puntos)["nivel"]
            tipo_mov = "bono" if delta_real > 0 else "ajuste"

            cursor.execute(
                """
                UPDATE clientes
                SET puntos = %s, nivel_membresia = %s
                WHERE id_cliente = %s
                """,
                (nuevos_puntos, nuevo_nivel, id_cliente),
            )
            cursor.execute(
                """
                INSERT INTO movimientos_puntos (
                    id_cliente, id_venta, tipo, puntos,
                    monto_compra, descuento_aplicado, descripcion
                )
                VALUES (%s, NULL, %s, %s, 0.00, 0.00, %s)
                """,
                (id_cliente, tipo_mov, delta_real, descripcion[:255]),
            )
        conn.commit()
        signo = "+" if delta_real >= 0 else ""
        flash(
            f"Ajuste aplicado a {miembro['nombre_completo']}: {signo}{delta_real} pts "
            f"(Saldo actual: {nuevos_puntos} pts · Nivel {nuevo_nivel}).",
            "success",
        )
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al ajustar puntos de Club NÓRIA")
        flash("No se pudo aplicar el ajuste de puntos.", "danger")
    finally:
        conn.close()

    if origen == "detalle":
        return redirect(url_for("pos_club_noria_detalle", id_cliente=id_cliente))
    return redirect(url_for("pos_club_noria"))


@app.route("/pos/club-noria/<int:id_cliente>/toggle", methods=["POST"])
@rol_requerido("Admin")
def pos_club_noria_toggle(id_cliente):
    origen = request.form.get("origen", "lista").strip()
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "UPDATE clientes SET activo = NOT activo WHERE id_cliente = %s",
                (id_cliente,),
            )
        conn.commit()
        flash("Estado de la cuenta de Club NÓRIA actualizado.", "info")
    except pymysql.MySQLError:
        conn.rollback()
        app.logger.exception("Error al cambiar estado de miembro Club NÓRIA")
        flash("No se pudo actualizar el estado del miembro.", "danger")
    finally:
        conn.close()

    if origen == "detalle":
        return redirect(url_for("pos_club_noria_detalle", id_cliente=id_cliente))
    return redirect(url_for("pos_club_noria"))


@app.route("/pos/exportar/club-noria")
@rol_requerido("Admin")
def exportar_club_noria_csv():
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_cliente, nombre_completo, correo, telefono,
                       nivel_membresia, puntos, activo, creado_en
                FROM clientes
                ORDER BY puntos DESC, creado_en DESC
                """
            )
            miembros = cursor.fetchall()
    except pymysql.MySQLError:
        flash(
            "No fue posible exportar Club NÓRIA. Verifica que la migración SQL esté aplicada.",
            "warning",
        )
        return redirect(url_for("pos_club_noria"))
    finally:
        conn.close()

    output = io.StringIO()
    output.write("\ufeff")
    writer = csv.writer(output)
    writer.writerow(
        [
            "ID Cliente",
            "Nombre Completo",
            "Correo",
            "Teléfono",
            "Nivel Membresía",
            "Descuento (%)",
            "Puntos",
            "Estado",
            "Fecha de Registro",
        ]
    )

    for m in miembros:
        info = obtener_info_membresia(m.get("puntos", 0))
        fecha = m["creado_en"].strftime("%d/%m/%Y %H:%M") if m.get("creado_en") else ""
        writer.writerow(
            [
                m["id_cliente"],
                m["nombre_completo"],
                m["correo"],
                m["telefono"],
                info["nivel"],
                f"{info['descuento']}%",
                m["puntos"],
                "Activo" if m.get("activo") else "Inactivo",
                fecha,
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": "attachment; filename=miembros_club_noria.csv"
        },
    )


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
