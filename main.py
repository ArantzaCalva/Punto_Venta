import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from psycopg2 import sql

from database import get_connection
from schemas import InventoryMovement, LoginRequest, ReturnCreate, SaleCreate

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
SECRET_KEY = os.getenv("APP_SECRET", "CAMBIA_ESTA_CLAVE_EN_ENV")

app = FastAPI(title="Sistema de Inventario y Ventas", version="2.0")

# Las columnas que el ADMIN puede administrar.
# No se exponen columnas generadas automáticamente como IDs, fechas y subtotal.
TABLES = {
    "roles": {
        "pk": "id_rol",
        "columns": ["nombre"],
        "labels": {"nombre": "Nombre"},
    },
    "usuarios": {
        "pk": "id_usuario",
        "columns": ["nombre", "username", "password", "id_rol", "activo"],
        "labels": {
            "nombre": "Nombre",
            "username": "Usuario",
            "password": "Contraseña",
            "id_rol": "ID Rol",
            "activo": "Activo",
        },
    },
    "categorias": {
        "pk": "id_categoria",
        "columns": ["nombre"],
        "labels": {"nombre": "Nombre"},
    },
    "proveedores": {
        "pk": "id_proveedor",
        "columns": ["nombre_empresa", "contacto_nombre", "telefono", "email", "direccion"],
        "labels": {
            "nombre_empresa": "Empresa",
            "contacto_nombre": "Contacto",
            "telefono": "Teléfono",
            "email": "Correo",
            "direccion": "Dirección",
        },
    },
    "productos": {
        "pk": "id_producto",
        "columns": [
            "codigo_barras", "nombre", "descripcion", "id_categoria", "id_proveedor",
            "precio_compra", "precio_venta", "stock_actual", "stock_minimo", "activo",
        ],
        "labels": {
            "codigo_barras": "Código de barras",
            "nombre": "Nombre",
            "descripcion": "Descripción",
            "id_categoria": "ID Categoría",
            "id_proveedor": "ID Proveedor",
            "precio_compra": "Precio compra",
            "precio_venta": "Precio venta",
            "stock_actual": "Stock actual",
            "stock_minimo": "Stock mínimo",
            "activo": "Activo",
        },
    },
    "historial_inventario": {
        "pk": "id_movimiento",
        "columns": [
            "id_producto", "tipo_movimiento", "cantidad", "motivo", "id_usuario",
            "stock_anterior", "stock_nuevo",
        ],
        "labels": {
            "id_producto": "ID Producto",
            "tipo_movimiento": "Tipo",
            "cantidad": "Cantidad",
            "motivo": "Motivo",
            "id_usuario": "ID Usuario",
            "stock_anterior": "Stock anterior",
            "stock_nuevo": "Stock nuevo",
        },
    },
    "ventas": {
        "pk": "id_venta",
        "columns": ["id_usuario", "nombre_cliente", "total"],
        "labels": {
            "id_usuario": "ID Usuario",
            "nombre_cliente": "Cliente",
            "total": "Total",
        },
    },
    "detalle_venta": {
        "pk": "id_detalle_venta",
        "columns": ["id_venta", "id_producto", "cantidad", "precio_unitario"],
        "labels": {
            "id_venta": "ID Venta",
            "id_producto": "ID Producto",
            "cantidad": "Cantidad",
            "precio_unitario": "Precio unitario",
        },
    },
    "devoluciones": {
        "pk": "id_devolucion",
        "columns": ["id_venta", "id_usuario", "motivo", "total_reembolso"],
        "labels": {
            "id_venta": "ID Venta",
            "id_usuario": "ID Usuario",
            "motivo": "Motivo",
            "total_reembolso": "Total reembolso",
        },
    },
    "detalle_devolucion": {
        "pk": "id_detalle_devolucion",
        "columns": ["id_devolucion", "id_detalle_venta", "id_producto", "cantidad", "precio_unitario"],
        "labels": {
            "id_devolucion": "ID Devolución",
            "id_detalle_venta": "ID Detalle Venta",
            "id_producto": "ID Producto",
            "cantidad": "Cantidad",
            "precio_unitario": "Precio unitario",
        },
    },
}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def create_token(user_id: int, username: str, role: str) -> str:
    payload = {
        "id_usuario": user_id,
        "username": username,
        "role": role,
        "exp": int(datetime.now(timezone.utc).timestamp()) + 8 * 60 * 60,
    }
    raw = b64(json.dumps(payload, separators=(",", ":")).encode())
    signature = b64(hmac.new(SECRET_KEY.encode(), raw.encode(), hashlib.sha256).digest())
    return f"{raw}.{signature}"


def decode_token(token: str) -> dict:
    try:
        raw, signature = token.split(".", 1)
        expected = b64(hmac.new(SECRET_KEY.encode(), raw.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            raise ValueError("Firma inválida")
        payload = json.loads(unb64(raw))
        if payload["exp"] < int(datetime.now(timezone.utc).timestamp()):
            raise ValueError("Token expirado")
        return payload
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Sesión inválida o expirada") from exc


def current_user(authorization: str = Header(default="")) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Debes iniciar sesión")
    return decode_token(authorization[7:].strip())


def require_role(*roles: str):
    def dependency(user=Depends(current_user)):
        if user["role"] not in roles:
            raise HTTPException(status_code=403, detail="No tienes permisos para esta operación")
        return user
    return dependency


def rows_to_dicts(cursor):
    columns = [desc[0] for desc in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def validate_table(table: str):
    if table not in TABLES:
        raise HTTPException(status_code=404, detail="Tabla no permitida")
    return TABLES[table]


# ----------------------------- PAGINAS -----------------------------

@app.get("/", include_in_schema=False)
def root():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/login.html", include_in_schema=False)
def login_page():
    return FileResponse(STATIC_DIR / "login.html")


@app.get("/admin.html", include_in_schema=False)
def admin_page():
    return FileResponse(STATIC_DIR / "admin.html")


@app.get("/almacenista.html", include_in_schema=False)
def almacenista_page():
    return FileResponse(STATIC_DIR / "almacenista.html")


@app.get("/vendedor.html", include_in_schema=False)
def vendedor_page():
    return FileResponse(STATIC_DIR / "vendedor.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# ----------------------------- LOGIN -----------------------------

@app.get("/api/health")
def health():
    return {"ok": True, "message": "API funcionando"}


@app.post("/api/login")
def login(data: LoginRequest):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.id_usuario, u.nombre, u.username, r.nombre AS rol
                FROM usuarios u
                JOIN roles r ON r.id_rol = u.id_rol
                WHERE u.username = %s
                  AND u.password_hash = crypt(%s, u.password_hash)
                  AND u.activo = TRUE
                """,
                (data.username, data.password),
            )
            user = cur.fetchone()

    if not user:
        raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos")

    token = create_token(user[0], user[2], user[3])
    return {
        "token": token,
        "user": {
            "id_usuario": user[0],
            "nombre": user[1],
            "username": user[2],
            "rol": user[3],
        },
    }


@app.get("/api/me")
def me(user=Depends(current_user)):
    return user


# ----------------------------- PRODUCTOS -----------------------------

@app.get("/api/productos")
def get_productos(user=Depends(current_user)):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT p.id_producto, p.codigo_barras, p.nombre, p.descripcion,
                       p.id_categoria, c.nombre AS categoria,
                       p.id_proveedor, pr.nombre_empresa AS proveedor,
                       p.precio_compra, p.precio_venta,
                       p.stock_actual, p.stock_minimo, p.activo
                FROM productos p
                LEFT JOIN categorias c ON c.id_categoria = p.id_categoria
                LEFT JOIN proveedores pr ON pr.id_proveedor = p.id_proveedor
                ORDER BY p.id_producto
                """
            )
            return rows_to_dicts(cur)


# ----------------------------- VENTAS -----------------------------

@app.get("/api/ventas")
def get_ventas(user=Depends(require_role("ADMIN", "VENDEDOR"))):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT v.id_venta, v.id_usuario, u.nombre AS vendedor,
                       v.nombre_cliente, v.fecha_venta, v.total
                FROM ventas v
                JOIN usuarios u ON u.id_usuario = v.id_usuario
                ORDER BY v.fecha_venta DESC
                """
            )
            return rows_to_dicts(cur)


@app.get("/api/ventas/{id_venta}/detalles")
def get_detalles_venta(id_venta: int, user=Depends(require_role("ADMIN", "VENDEDOR"))):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT d.id_detalle_venta, d.id_venta, d.id_producto,
                       p.nombre AS producto, d.cantidad, d.precio_unitario,
                       d.subtotal
                FROM detalle_venta d
                JOIN productos p ON p.id_producto = d.id_producto
                WHERE d.id_venta = %s
                ORDER BY d.id_detalle_venta
                """,
                (id_venta,),
            )
            return rows_to_dicts(cur)


@app.post("/api/ventas")
def crear_venta(data: SaleCreate, user=Depends(require_role("VENDEDOR"))):
    with get_connection() as conn:
        with conn.cursor() as cur:
            total = 0
            productos = []

            for item in data.items:
                cur.execute(
                    """
                    SELECT id_producto, nombre, precio_venta, stock_actual
                    FROM productos
                    WHERE id_producto = %s AND activo = TRUE
                    FOR UPDATE
                    """,
                    (item.id_producto,),
                )
                product = cur.fetchone()

                if not product:
                    raise HTTPException(status_code=404, detail=f"Producto {item.id_producto} no existe o está inactivo")

                if product[3] < item.cantidad:
                    raise HTTPException(status_code=400, detail=f"Stock insuficiente para {product[1]}")

                subtotal = item.cantidad * float(product[2])
                total += subtotal
                productos.append((product, item.cantidad))

            cur.execute(
                """
                INSERT INTO ventas (id_usuario, nombre_cliente, total)
                VALUES (%s, %s, %s)
                RETURNING id_venta
                """,
                (user["id_usuario"], data.nombre_cliente, total),
            )
            id_venta = cur.fetchone()[0]

            for product, cantidad in productos:
                old_stock = product[3]
                new_stock = old_stock - cantidad

                cur.execute(
                    """
                    INSERT INTO detalle_venta
                        (id_venta, id_producto, cantidad, precio_unitario)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (id_venta, product[0], cantidad, product[2]),
                )

                cur.execute(
                    "UPDATE productos SET stock_actual = %s WHERE id_producto = %s",
                    (new_stock, product[0]),
                )

                cur.execute(
                    """
                    INSERT INTO historial_inventario
                        (id_producto, tipo_movimiento, cantidad, motivo,
                         id_usuario, stock_anterior, stock_nuevo)
                    VALUES (%s, 'VENTA', %s, %s, %s, %s, %s)
                    """,
                    (
                        product[0], cantidad, f"Venta #{id_venta}",
                        user["id_usuario"], old_stock, new_stock,
                    ),
                )

            return {"message": "Venta registrada", "id_venta": id_venta, "total": total}


# ----------------------------- DEVOLUCIONES -----------------------------

@app.post("/api/devoluciones")
def crear_devolucion(data: ReturnCreate, user=Depends(require_role("VENDEDOR"))):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id_venta FROM ventas WHERE id_venta = %s", (data.id_venta,))
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="La venta no existe")

            prepared = []
            total = 0

            for item in data.items:
                cur.execute(
                    """
                    SELECT d.id_detalle_venta, d.id_venta, d.id_producto,
                           p.nombre, d.cantidad, d.precio_unitario,
                           p.stock_actual
                    FROM detalle_venta d
                    JOIN productos p ON p.id_producto = d.id_producto
                    WHERE d.id_detalle_venta = %s
                      AND d.id_venta = %s
                    FOR UPDATE
                    """,
                    (item.id_detalle_venta, data.id_venta),
                )
                detail = cur.fetchone()

                if not detail:
                    raise HTTPException(
                        status_code=404,
                        detail=f"Detalle {item.id_detalle_venta} no pertenece a esa venta",
                    )

                cur.execute(
                    """
                    SELECT COALESCE(SUM(cantidad), 0)
                    FROM detalle_devolucion
                    WHERE id_detalle_venta = %s
                    """,
                    (item.id_detalle_venta,),
                )
                already_returned = cur.fetchone()[0]
                available = detail[4] - already_returned

                if item.cantidad > available:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Solo puedes devolver {available} unidad(es) de {detail[3]}",
                    )

                total += item.cantidad * float(detail[5])
                prepared.append((detail, item.cantidad))

            cur.execute(
                """
                INSERT INTO devoluciones
                    (id_venta, id_usuario, motivo, total_reembolso)
                VALUES (%s, %s, %s, %s)
                RETURNING id_devolucion
                """,
                (data.id_venta, user["id_usuario"], data.motivo, total),
            )
            id_devolucion = cur.fetchone()[0]

            for detail, cantidad in prepared:
                old_stock = detail[6]
                new_stock = old_stock + cantidad

                cur.execute(
                    """
                    INSERT INTO detalle_devolucion
                        (id_devolucion, id_detalle_venta, id_producto,
                         cantidad, precio_unitario)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (id_devolucion, detail[0], detail[2], cantidad, detail[5]),
                )

                cur.execute(
                    "UPDATE productos SET stock_actual = %s WHERE id_producto = %s",
                    (new_stock, detail[2]),
                )

                cur.execute(
                    """
                    INSERT INTO historial_inventario
                        (id_producto, tipo_movimiento, cantidad, motivo,
                         id_usuario, stock_anterior, stock_nuevo)
                    VALUES (%s, 'DEVOLUCION', %s, %s, %s, %s, %s)
                    """,
                    (
                        detail[2], cantidad, f"Devolución #{id_devolucion}",
                        user["id_usuario"], old_stock, new_stock,
                    ),
                )

            return {
                "message": "Devolución registrada",
                "id_devolucion": id_devolucion,
                "total_reembolso": total,
            }


# ----------------------------- ALMACENISTA -----------------------------

@app.post("/api/inventario/movimiento")
def movimiento_inventario(
    data: InventoryMovement,
    user=Depends(require_role("ALMACENISTA")),
):
    tipo = data.tipo_movimiento.upper()

    if tipo not in {"ENTRADA", "SALIDA", "AJUSTE"}:
        raise HTTPException(
            status_code=400,
            detail="El movimiento debe ser ENTRADA, SALIDA o AJUSTE",
        )

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id_producto, nombre, stock_actual
                FROM productos
                WHERE id_producto = %s
                FOR UPDATE
                """,
                (data.id_producto,),
            )
            product = cur.fetchone()

            if not product:
                raise HTTPException(status_code=404, detail="Producto no encontrado")

            old_stock = product[2]

            if tipo == "ENTRADA":
                if data.cantidad <= 0:
                    raise HTTPException(status_code=400, detail="La entrada debe ser mayor que 0")
                new_stock = old_stock + data.cantidad

            elif tipo == "SALIDA":
                if data.cantidad <= 0:
                    raise HTTPException(status_code=400, detail="La salida debe ser mayor que 0")
                new_stock = old_stock - data.cantidad
                if new_stock < 0:
                    raise HTTPException(status_code=400, detail="La salida dejaría el stock en negativo")

            else:
                # Para AJUSTE, cantidad representa el nuevo stock absoluto.
                new_stock = data.cantidad

            cur.execute(
                "UPDATE productos SET stock_actual = %s WHERE id_producto = %s",
                (new_stock, data.id_producto),
            )

            cur.execute(
                """
                INSERT INTO historial_inventario
                    (id_producto, tipo_movimiento, cantidad, motivo,
                     id_usuario, stock_anterior, stock_nuevo)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    data.id_producto, tipo, data.cantidad, data.motivo,
                    user["id_usuario"], old_stock, new_stock,
                ),
            )

    return {
        "message": "Movimiento registrado",
        "stock_anterior": old_stock,
        "stock_nuevo": new_stock,
    }


# ----------------------------- ADMIN CRUD -----------------------------

@app.get("/api/admin/tables")
def admin_tables(user=Depends(require_role("ADMIN"))):
    return {
        name: {
            "pk": config["pk"],
            "columns": config["columns"],
            "labels": config["labels"],
        }
        for name, config in TABLES.items()
    }


@app.get("/api/admin/{table}")
def admin_get(table: str, user=Depends(require_role("ADMIN"))):
    config = validate_table(table)

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql.SQL("SELECT * FROM {} ORDER BY {} DESC").format(
                    sql.Identifier(table),
                    sql.Identifier(config["pk"]),
                )
            )
            return rows_to_dicts(cur)


@app.post("/api/admin/{table}")
def admin_create(table: str, data: dict[str, Any], user=Depends(require_role("ADMIN"))):
    config = validate_table(table)
    allowed = set(config["columns"])
    data = {k: v for k, v in data.items() if k in allowed}

    if table == "usuarios":
        password = data.pop("password", None)
        if not password:
            raise HTTPException(status_code=400, detail="La contraseña es obligatoria")
        data["password_hash"] = password

    if not data:
        raise HTTPException(status_code=400, detail="No hay datos para insertar")

    columns = list(data.keys())
    values = list(data.values())
    placeholders = [sql.Placeholder() for _ in values]

    if table == "usuarios":
        expressions = []
        for column, placeholder in zip(columns, placeholders):
            if column == "password_hash":
                expressions.append(sql.SQL("crypt({}, gen_salt('bf'))").format(placeholder))
            else:
                expressions.append(placeholder)

        query = sql.SQL(
            "INSERT INTO usuarios ({}) VALUES ({}) RETURNING *"
        ).format(
            sql.SQL(", ").join(map(sql.Identifier, columns)),
            sql.SQL(", ").join(expressions),
        )
    else:
        query = sql.SQL(
            "INSERT INTO {} ({}) VALUES ({}) RETURNING *"
        ).format(
            sql.Identifier(table),
            sql.SQL(", ").join(map(sql.Identifier, columns)),
            sql.SQL(", ").join(placeholders),
        )

    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(query, values)
                return rows_to_dicts(cur)[0]
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.put("/api/admin/{table}/{record_id}")
def admin_update(
    table: str,
    record_id: int,
    data: dict[str, Any],
    user=Depends(require_role("ADMIN")),
):
    config = validate_table(table)
    allowed = set(config["columns"])
    data = {k: v for k, v in data.items() if k in allowed}

    if table == "usuarios" and "password" in data:
        data["password_hash"] = data.pop("password")

    if not data:
        raise HTTPException(status_code=400, detail="No hay datos para actualizar")

    assignments = []
    values = []

    for column, value in data.items():
        if table == "usuarios" and column == "password_hash":
            assignments.append(
                sql.SQL("{} = crypt(%s, gen_salt('bf'))").format(sql.Identifier(column))
            )
            values.append(value)
        else:
            assignments.append(sql.SQL("{} = %s").format(sql.Identifier(column)))
            values.append(value)

    values.append(record_id)

    query = sql.SQL(
        "UPDATE {} SET {} WHERE {} = %s RETURNING *"
    ).format(
        sql.Identifier(table),
        sql.SQL(", ").join(assignments),
        sql.Identifier(config["pk"]),
    )

    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(query, values)
                row = cur.fetchone()
                if not row:
                    raise HTTPException(status_code=404, detail="Registro no encontrado")
                return rows_to_dicts(cur)[0]
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/admin/{table}/{record_id}")
def admin_delete(
    table: str,
    record_id: int,
    user=Depends(require_role("ADMIN")),
):
    config = validate_table(table)

    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    sql.SQL("DELETE FROM {} WHERE {} = %s RETURNING {}")
                    .format(
                        sql.Identifier(table),
                        sql.Identifier(config["pk"]),
                        sql.Identifier(config["pk"]),
                    ),
                    (record_id,),
                )
                deleted = cur.fetchone()
                if not deleted:
                    raise HTTPException(status_code=404, detail="Registro no encontrado")

        return {"message": "Registro eliminado", "id": record_id}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="No se puede eliminar este registro. Puede estar relacionado con otras tablas.",
        ) from exc
